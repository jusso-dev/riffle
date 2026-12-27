using System.Buffers.Binary;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Riffle.Connectors;

/// <summary>A refusal from SQL Server, by its number. The text of it can hold data, so it is never kept.</summary>
internal sealed class TdsException(int number) : IOException($"SQL Server refused the question (error {number}).")
{
    public int Number { get; } = number;
}

/// <summary>
/// Asks SQL Server questions, from the published protocol, [MS-TDS]. It does only what Riffle needs: an encrypted
/// sign-in with a name and password, and questions whose answers are all text. Microsoft's own driver does much
/// more, and cannot yet be built into a program that has no .NET runtime.
/// </summary>
internal sealed class TdsConnection : IAsyncDisposable
{
    private const int HeaderLength = 8;
    private const int PacketLength = 4096;
    private const int LargestValue = 16 * 1024 * 1024; // More than a file of 3 MB takes, at four bytes for each of its own.
    private const int MostRedirections = 3;

    private const byte Batch = 1, Answer = 4, SignIn = 16, Start = 18;
    private const byte EndOfMessage = 1;

    private readonly TcpClient _client;
    private Stream _stream;
    private byte[] _packet = [];
    private int _at;
    private bool _isLast;
    private (string Host, int Port)? _goTo;

    private TdsConnection(TcpClient client)
    {
        _client = client;
        _stream = client.GetStream();
    }

    /// <summary>The version of SQL Server, such as "16.0.4135".</summary>
    public string Version { get; private set; } = string.Empty;

    /// <param name="isThisComputer">True when the server is on this computer. Nothing then crosses a network, so its certificate can be one it made for itself.</param>
    /// <exception cref="NotSupportedException">The server offers no encryption, so nothing was sent to it.</exception>
    /// <exception cref="TdsException">The server refused the sign-in.</exception>
    public static async Task<TdsConnection> OpenAsync(string host, int port, bool isThisComputer, string user, string password, string? database, CancellationToken cancellationToken)
    {
        for (var moves = 0; ; moves++)
        {
            TdsConnection connection;
            try
            {
                connection = await ConnectAsync(host, port, isThisComputer, isStrict: false, cancellationToken);
            }
            catch (Exception ex) when (ex is EndOfStreamException || ex is IOException { InnerException: SocketException { SocketErrorCode: SocketError.ConnectionReset } })
            {
                // From SQL Server 2022, a server can be set to hang up on anyone who does not start with encryption.
                connection = await ConnectAsync(host, port, isThisComputer, isStrict: true, cancellationToken);
            }

            try
            {
                await connection.SignInAsync(host, user, password, database, cancellationToken);
            }
            catch
            {
                await connection.DisposeAsync();
                throw;
            }

            // Azure can answer from one address and keep the database at another.
            if (connection._goTo is not { } next) return connection;
            await connection.DisposeAsync();
            if (moves == MostRedirections) throw new IOException("The server kept sending Riffle somewhere else.");
            (host, port) = next;
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _stream.DisposeAsync();
        _client.Dispose();
    }

    // ─── Connecting ──────────────────────────────────────────────────────────

    private static async Task<TdsConnection> ConnectAsync(string host, int port, bool isThisComputer, bool isStrict, CancellationToken cancellationToken)
    {
        var client = new TcpClient { NoDelay = true };
        try
        {
            await client.ConnectAsync(host, port, cancellationToken);
            var connection = new TdsConnection(client);
            if (isStrict) await connection.EncryptAsync(host, isThisComputer, isStrict, cancellationToken);

            // Which options there are and where each is, then the options: a version, and that everything has to be encrypted.
            await connection.SendAsync(Start, new byte[] { 0, 0, 11, 0, 6, 1, 0, 17, 0, 1, 0xFF, 1, 0, 0, 0, 0, 0, 1 }, cancellationToken);
            var answer = await connection.ReadMessageAsync(cancellationToken);
            if (!isStrict)
            {
                if (Option(answer, 1) is not ([1, ..] or [3, ..])) throw new NotSupportedException("The server offers no encryption.");
                await connection.EncryptAsync(host, isThisComputer, isStrict, cancellationToken);
            }

            return connection;
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    private static byte[] Option(byte[] answer, byte wanted)
    {
        for (var at = 0; at + 5 <= answer.Length && answer[at] != 0xFF; at += 5)
        {
            int start = BinaryPrimitives.ReadUInt16BigEndian(answer.AsSpan(at + 1)), length = BinaryPrimitives.ReadUInt16BigEndian(answer.AsSpan(at + 3));
            if (answer[at] == wanted && start + length <= answer.Length) return answer[start..(start + length)];
        }

        return [];
    }

    private async Task EncryptAsync(string host, bool isThisComputer, bool isStrict, CancellationToken cancellationToken)
    {
        var wrapped = isStrict ? null : new Wrapped(_stream);
        var encrypted = new SslStream(wrapped ?? _stream);
        await encrypted.AuthenticateAsClientAsync(
            new SslClientAuthenticationOptions
            {
                TargetHost = host,

                // Version 1.3 goes on with its handshake later, which the older way of wrapping it has no place for.
                EnabledSslProtocols = isStrict ? SslProtocols.None : SslProtocols.Tls12,
                ApplicationProtocols = isStrict ? [new SslApplicationProtocol("tds/8.0")] : null,
                RemoteCertificateValidationCallback = isThisComputer ? AcceptFromThisComputer : null,
            },
            cancellationToken);
        if (wrapped is not null) wrapped.IsDone = true;
        _stream = encrypted;
    }

    /// <summary>SQL Server makes a certificate for itself when it is given none. That is enough only where nothing crosses a network.</summary>
    private static bool AcceptFromThisComputer(object sender, X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors) => certificate is not null;

    private async Task SignInAsync(string host, string user, string password, string? database, CancellationToken cancellationToken)
    {
        // Each letter of the password is stirred, which hides it from nobody. The encryption around it does that.
        var stirred = Encoding.Unicode.GetBytes(password).Select(static b => (byte)(((b << 4) | (b >> 4)) ^ 0xA5)).ToArray();
        byte[][] texts = [Encoding.Unicode.GetBytes("riffle"), Encoding.Unicode.GetBytes(user), stirred, "R\0i\0f\0f\0l\0e\0"u8.ToArray(), Encoding.Unicode.GetBytes(host), [], "R\0i\0f\0f\0l\0e\0"u8.ToArray(), [], Encoding.Unicode.GetBytes(database ?? string.Empty)];

        const int fixedLength = 94;
        var message = new byte[fixedLength + texts.Sum(static t => t.Length)];
        var at = message.AsSpan();
        BinaryPrimitives.WriteInt32LittleEndian(at, message.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(at[4..], 0x74000004); // Version 7.4, for SQL Server 2012 and later.
        BinaryPrimitives.WriteInt32LittleEndian(at[8..], PacketLength);
        BinaryPrimitives.WriteInt32LittleEndian(at[12..], 1);
        BinaryPrimitives.WriteInt32LittleEndian(at[16..], Environment.ProcessId);
        at[24] = 0xE0; // The database that is asked for has to be there.
        at[25] = 0x03;
        at[26] = 0x20; // Riffle only reads, so a copy of the database will do.
        BinaryPrimitives.WriteInt32LittleEndian(at[32..], 0x0409);
        var place = fixedLength;
        for (var i = 0; i < texts.Length; i++)
        {
            BinaryPrimitives.WriteUInt16LittleEndian(at[(36 + (i * 4))..], (ushort)place);
            BinaryPrimitives.WriteUInt16LittleEndian(at[(38 + (i * 4))..], (ushort)(texts[i].Length / 2));
            texts[i].CopyTo(message, place);
            place += texts[i].Length;
        }

        foreach (var unused in (int[])[78, 82, 86]) BinaryPrimitives.WriteUInt16LittleEndian(at[unused..], (ushort)place);
        await SendAsync(SignIn, message, cancellationToken);

        var isIn = false;
        await foreach (var _ in ReadAnswerAsync(() => isIn = true, cancellationToken))
        {
            // Signing in has no rows.
        }

        if (!isIn) throw new IOException("The server did not finish the sign-in.");
    }

    // ─── Questions ───────────────────────────────────────────────────────────

    /// <summary>Asks a question. Every column of the answer has to be of the type nvarchar.</summary>
    public async IAsyncEnumerable<string?[]> AskAsync(string sql, [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        // In front of the question goes one header, which says that it is part of no transaction.
        byte[] header = [22, 0, 0, 0, 18, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0];
        await SendAsync(Batch, (byte[])[.. header, .. Encoding.Unicode.GetBytes(sql)], cancellationToken);
        await foreach (var row in ReadAnswerAsync(null, cancellationToken)) yield return row;
    }

    private async IAsyncEnumerable<string?[]> ReadAnswerAsync(Action? signedIn, [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        var isLong = Array.Empty<bool>();
        TdsException? refusal = null;
        (_at, _packet, _isLast) = (0, [], false);
        while (await HasMoreAsync(cancellationToken))
        {
            var token = (await TakeAsync(1, cancellationToken)).Span[0];
            switch (token)
            {
                case 0x81:
                    isLong = await ReadColumnsAsync(cancellationToken);
                    break;
                case 0xD1 or 0xD2:
                    var empty = token == 0xD2 ? (await TakeAsync((isLong.Length + 7) / 8, cancellationToken)).ToArray() : null;
                    var row = new string?[isLong.Length];
                    for (var i = 0; i < row.Length; i++)
                    {
                        if (empty is null || (empty[i / 8] >> (i % 8) & 1) == 0) row[i] = await ReadValueAsync(isLong[i], cancellationToken);
                    }

                    yield return row;
                    break;
                case 0xFD or 0xFE or 0xFF: // The end of an answer, of which there can be several.
                    await TakeAsync(12, cancellationToken);
                    break;
                case 0x79:
                    await TakeAsync(4, cancellationToken);
                    break;
                case 0xAA:
                    // The first refusal says why. Those after it follow from it.
                    var why = await TakeCountedAsync(cancellationToken);
                    refusal ??= new TdsException(BinaryPrimitives.ReadInt32LittleEndian(why.Span));
                    break;
                case 0xAD:
                    var welcome = await TakeCountedAsync(cancellationToken);
                    var v = welcome[^4..].Span;
                    Version = $"{v[0]}.{v[1]}.{(v[2] << 8) | v[3]}";
                    signedIn?.Invoke();
                    break;
                case 0xE3:
                    ReadChange((await TakeCountedAsync(cancellationToken)).Span);
                    break;
                case 0xA4 or 0xA5 or 0xA9 or 0xAB:
                    await TakeCountedAsync(cancellationToken);
                    break;
                case 0xE4:
                    await TakeAsync(BinaryPrimitives.ReadInt32LittleEndian((await TakeAsync(4, cancellationToken)).Span), cancellationToken);
                    break;
                default:
                    throw new InvalidDataException($"The server sent something that Riffle does not know (0x{token:X2}).");
            }
        }

        if (refusal is not null) throw refusal;
    }

    /// <summary>Something about the connection changed. Riffle only needs to know when it has to go somewhere else.</summary>
    private void ReadChange(ReadOnlySpan<byte> change)
    {
        const byte routing = 20, routingToADatabase = 21;
        if (change.Length < 8 || change[0] is not (routing or routingToADatabase) || change[3] != 0) return;
        var port = BinaryPrimitives.ReadUInt16LittleEndian(change[4..]);
        var length = BinaryPrimitives.ReadUInt16LittleEndian(change[6..]) * 2;
        if (length > 0 && 8 + length <= change.Length) _goTo = (Encoding.Unicode.GetString(change.Slice(8, length)), port);
    }

    /// <summary>What the columns are. Gives, for each, whether its values are sent in pieces.</summary>
    private async Task<bool[]> ReadColumnsAsync(CancellationToken cancellationToken)
    {
        var count = BinaryPrimitives.ReadUInt16LittleEndian((await TakeAsync(2, cancellationToken)).Span);
        var isLong = new bool[count == 0xFFFF ? 0 : count];
        for (var i = 0; i < isLong.Length; i++)
        {
            var column = (await TakeAsync(7, cancellationToken)).ToArray();
            if (column[6] != 0xE7) throw new InvalidDataException("Riffle's question asked for something other than text.");
            isLong[i] = BinaryPrimitives.ReadUInt16LittleEndian((await TakeAsync(7, cancellationToken)).Span) == 0xFFFF; // Then five bytes for the order of its letters.
            await TakeAsync((await TakeAsync(1, cancellationToken)).Span[0] * 2, cancellationToken);
        }

        return isLong;
    }

    private async Task<string?> ReadValueAsync(bool isLong, CancellationToken cancellationToken)
    {
        if (!isLong)
        {
            var length = BinaryPrimitives.ReadUInt16LittleEndian((await TakeAsync(2, cancellationToken)).Span);
            return length == 0xFFFF ? null : Encoding.Unicode.GetString((await TakeAsync(length, cancellationToken)).Span);
        }

        if (BinaryPrimitives.ReadUInt64LittleEndian((await TakeAsync(8, cancellationToken)).Span) == ulong.MaxValue) return null;
        using var value = new MemoryStream();
        while (BinaryPrimitives.ReadInt32LittleEndian((await TakeAsync(4, cancellationToken)).Span) is not 0 and var piece)
        {
            if (piece < 0 || value.Length + piece > LargestValue) throw new InvalidDataException("The server sent a value that is too long.");
            value.Write((await TakeAsync(piece, cancellationToken)).Span);
        }

        return Encoding.Unicode.GetString(value.GetBuffer(), 0, (int)value.Length);
    }

    // ─── Packets ─────────────────────────────────────────────────────────────

    private async Task SendAsync(byte kind, ReadOnlyMemory<byte> message, CancellationToken cancellationToken)
    {
        // Each packet goes on its own. SQL Server ends the connection when two come in one piece of encrypted data.
        var packets = Packets(kind, message.Span);
        for (var at = 0; at < packets.Length; at += PacketLength)
        {
            await _stream.WriteAsync(packets.AsMemory(at, Math.Min(PacketLength, packets.Length - at)), cancellationToken);
            await _stream.FlushAsync(cancellationToken);
        }
    }

    /// <summary>Splits a message into packets, each with a header, of which the last says that it is.</summary>
    private static byte[] Packets(byte kind, ReadOnlySpan<byte> message)
    {
        const int room = PacketLength - HeaderLength;
        var count = Math.Max(1, (message.Length + room - 1) / room);
        var packets = new byte[message.Length + (count * HeaderLength)];
        for (var i = 0; i < count; i++)
        {
            var part = message.Slice(i * room, Math.Min(room, message.Length - (i * room)));
            var packet = packets.AsSpan(i * PacketLength);
            packet[0] = kind;
            packet[1] = i == count - 1 ? EndOfMessage : (byte)0;
            BinaryPrimitives.WriteUInt16BigEndian(packet[2..], (ushort)(part.Length + HeaderLength));
            packet[6] = (byte)(i + 1);
            part.CopyTo(packet[HeaderLength..]);
        }

        return packets;
    }

    private static async Task<(byte[] Content, bool IsLast)> ReadPacketAsync(Stream stream, CancellationToken cancellationToken)
    {
        var header = new byte[HeaderLength];
        await stream.ReadExactlyAsync(header, cancellationToken);
        var length = BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(2)) - HeaderLength;
        if (length < 0 || header[0] is not (Answer or Start)) throw new InvalidDataException("The server does not speak the language of SQL Server.");
        var content = new byte[length];
        await stream.ReadExactlyAsync(content, cancellationToken);
        return (content, (header[1] & EndOfMessage) != 0);
    }

    private async Task<byte[]> ReadMessageAsync(CancellationToken cancellationToken)
    {
        using var message = new MemoryStream();
        while (true)
        {
            var (content, isLast) = await ReadPacketAsync(_stream, cancellationToken);
            message.Write(content);
            if (isLast) return message.ToArray();
            if (message.Length > 64 * 1024) throw new InvalidDataException("The server does not speak the language of SQL Server.");
        }
    }

    /// <summary>False at the end of the last packet of an answer.</summary>
    private async Task<bool> HasMoreAsync(CancellationToken cancellationToken)
    {
        while (_at == _packet.Length)
        {
            if (_isLast) return false;
            (_packet, _isLast) = await ReadPacketAsync(_stream, cancellationToken);
            _at = 0;
        }

        return true;
    }

    /// <summary>The next bytes of an answer, which can start in one packet and end in another.</summary>
    private async Task<ReadOnlyMemory<byte>> TakeAsync(int count, CancellationToken cancellationToken)
    {
        if (count is < 0 or > LargestValue) throw new InvalidDataException("The server sent a value that is too long.");
        if (_packet.Length - _at >= count) return _packet.AsMemory((_at += count) - count, count);
        var joined = new byte[count];
        for (var filled = 0; filled < count;)
        {
            if (!await HasMoreAsync(cancellationToken)) throw new InvalidDataException("The server's answer ended too soon.");
            var part = Math.Min(count - filled, _packet.Length - _at);
            _packet.AsSpan(_at, part).CopyTo(joined.AsSpan(filled));
            _at += part;
            filled += part;
        }

        return joined;
    }

    private async Task<ReadOnlyMemory<byte>> TakeCountedAsync(CancellationToken cancellationToken) =>
        await TakeAsync(BinaryPrimitives.ReadUInt16LittleEndian((await TakeAsync(2, cancellationToken)).Span), cancellationToken);

    /// <summary>
    /// Up to version 7.4, the messages that set up encryption travel inside packets of the protocol. Once it is
    /// set up, the packets travel inside the encryption.
    /// </summary>
    internal sealed class Wrapped(Stream inner) : Stream
    {
        private byte[] _left = [];
        private int _from;

        public bool IsDone { get; set; }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_from == _left.Length)
            {
                if (IsDone) return await inner.ReadAsync(buffer, cancellationToken);
                (_left, _) = await ReadPacketAsync(inner, cancellationToken);
                _from = 0;
            }

            var count = Math.Min(buffer.Length, _left.Length - _from);
            _left.AsMemory(_from, count).CopyTo(buffer);
            _from += count;
            return count;
        }

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await inner.WriteAsync(IsDone ? buffer : Packets(Start, buffer.Span), cancellationToken);
        }

        public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) => ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) => WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
        public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
        public override void Write(byte[] buffer, int offset, int count) => WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
        public override void Flush() => inner.Flush();
        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing) inner.Dispose();
            base.Dispose(disposing);
        }
    }
}
