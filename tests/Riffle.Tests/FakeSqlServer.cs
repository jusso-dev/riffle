using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Riffle.Tests;

/// <summary>
/// A small server that speaks the language of SQL Server, [MS-TDS], and answers questions with the rows that a test
/// gives. It was also checked by hand with the client of FreeTDS, so that it is not only right about itself.
/// </summary>
internal sealed class FakeSqlServer : IDisposable
{
    public const string Password = "made-up Pässword";

    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly Func<string, string, IEnumerable<string?[]>> _answer;
    private readonly X509Certificate2 _certificate;

    /// <summary>Every question that was asked, with the name of the database in front.</summary>
    public ConcurrentQueue<string> Asked { get; } = new();

    /// <summary>What each client said about itself when it signed in.</summary>
    public ConcurrentQueue<(string User, string Password, string App, string Database, bool ReadsOnly)> SignIns { get; } = new();

    public bool OffersEncryption { get; init; } = true;

    /// <summary>From SQL Server 2022, a server can hang up on anyone who does not start with encryption.</summary>
    public bool IsStrict { get; init; }

    /// <summary>Where to send clients once they have signed in, as Azure does.</summary>
    public (string Host, int Port)? SendsTo { get; init; }

    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    /// <param name="answer">Given the database and the question, the rows of the answer. One row of "refuse" and a number is a refusal.</param>
    public FakeSqlServer(Func<string, string, IEnumerable<string?[]>> answer)
    {
        _answer = answer;
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=SSL_Self_Signed_Fallback", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var made = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        _certificate = X509CertificateLoader.LoadPkcs12(made.Export(X509ContentType.Pkcs12), null, X509KeyStorageFlags.Exportable);
        _listener.Start();
        _ = Task.Run(async () =>
        {
            while (true)
            {
                var client = await _listener.AcceptTcpClientAsync();
                _ = Task.Run(() => ServeAsync(client));
            }
        });
    }

    public void Dispose()
    {
        _listener.Dispose();
        _certificate.Dispose();
    }

    private async Task ServeAsync(TcpClient client)
    {
        using var _ = client;
        try
        {
            Stream stream = client.GetStream();
            if (IsStrict)
            {
                var first = new byte[1];
                if (await client.Client.ReceiveAsync(first, SocketFlags.Peek) == 0 || first[0] != 0x16) return;
                var encrypted = new SslStream(stream);
                await encrypted.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = _certificate, ApplicationProtocols = [new SslApplicationProtocol("tds/8.0")] });
                if (encrypted.NegotiatedApplicationProtocol.ToString() != "tds/8.0") return;
                stream = encrypted;
            }

            // Which options there are, and then the version and whether everything has to be encrypted.
            var (kind, hello) = await TakeAsync(stream);
            if (kind != 18 || hello[0] != 0) return;
            await SendAsync(stream, [0, 0, 11, 0, 6, 1, 0, 17, 0, 1, 0xFF, 16, 0, 0x10, 0x27, 0, 0, (byte)(OffersEncryption ? 1 : 2)]);
            if (!OffersEncryption) return;
            if (!IsStrict)
            {
                var handshake = new Handshake(stream);
                var encrypted = new SslStream(handshake);
                await encrypted.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = _certificate, EnabledSslProtocols = SslProtocols.Tls12 });
                handshake.IsDone = true;
                stream = encrypted;
            }

            (kind, var login) = await TakeAsync(stream);
            if (kind != 16 || BinaryPrimitives.ReadInt32LittleEndian(login) != login.Length) return;
            string Said(int place, bool isStirred = false)
            {
                int from = BinaryPrimitives.ReadUInt16LittleEndian(login.AsSpan(place)), length = BinaryPrimitives.ReadUInt16LittleEndian(login.AsSpan(place + 2)) * 2;
                var text = login.AsSpan(from, length).ToArray();
                return Encoding.Unicode.GetString(isStirred ? [.. text.Select(static b => (byte)(((b ^ 0xA5) << 4) | ((b ^ 0xA5) >> 4)))] : text);
            }

            var database = Said(68) is { Length: > 0 } named ? named : "master";
            SignIns.Enqueue((Said(40), Said(44, isStirred: true), Said(48), database, (login[26] & 0x20) != 0));
            if (SignIns.Last().Password != Password)
            {
                await SendAsync(stream, [.. Error(18456, $"Login failed for user with {SignIns.Last().Password}"), .. Done(2)]);
                return;
            }

            byte[] moved = SendsTo is { } to
                ? Counted(0xE3, [20, .. Two(5 + (to.Host.Length * 2)), 0, .. Two(to.Port), .. Two(to.Host.Length), .. Encoding.Unicode.GetBytes(to.Host), 0, 0])
                : [];
            await SendAsync(
                stream,
                [
                    .. Counted(0xE3, [1, .. Short(database), .. Short("master")]), .. Counted(0xAB, [.. Four(5701), 2, 0, .. Long("Changed database context."), .. Short("FAKE"), .. Short(string.Empty), .. Four(1)]),
                    .. Counted(0xAD, [1, 0x74, 0, 0, 4, .. Short("Microsoft SQL Server"), 16, 0, 0x10, 0x27]), .. moved, .. Counted(0xE3, [4, .. Short("4096"), .. Short("4096")]), .. Done(0),
                ]);

            while (true)
            {
                (kind, var batch) = await TakeAsync(stream);
                if (kind != 1) return;
                var sql = Encoding.Unicode.GetString(batch.AsSpan(BinaryPrimitives.ReadInt32LittleEndian(batch)));
                Asked.Enqueue($"{database}: {sql}");
                var rows = sql.StartsWith("SET ", StringComparison.Ordinal) ? [] : _answer(database, sql).ToList();
                await SendAsync(stream, rows is [["refuse", { } number]] ? [.. Error(int.Parse(number, null), "denied on 123 456 782"), .. Error(8180, "Statement could not be prepared."), .. Done(2)] : Rows(rows));
            }
        }
        catch (Exception ex) when (ex is IOException or SocketException or AuthenticationException or ObjectDisposedException)
        {
            // The other side has gone.
        }
    }

    /// <summary>Every other column holds long values, which are sent in pieces.</summary>
    private static byte[] Rows(List<string?[]> rows)
    {
        if (rows.Count == 0) return Done(0);
        byte[] order = [0x09, 0x04, 0xD0, 0x00, 0x34];
        var answer = new List<byte> { 0x81 };
        answer.AddRange(Two(rows[0].Length));
        for (var i = 0; i < rows[0].Length; i++) answer.AddRange([.. Four(0), 1, 0, 0xE7, .. Two(i % 2 == 0 ? 8000 : 0xFFFF), .. order, .. Short($"c{i}")]);
        foreach (var row in rows)
        {
            // A row with nothing in some of its columns can say so in front.
            var isShort = row.Contains(null) && row.Length > 1;
            answer.Add((byte)(isShort ? 0xD2 : 0xD1));
            if (isShort)
            {
                var empty = new byte[(row.Length + 7) / 8];
                for (var i = 0; i < row.Length; i++) empty[i / 8] |= (byte)(row[i] is null ? 1 << (i % 8) : 0);
                answer.AddRange(empty);
            }

            for (var i = 0; i < row.Length; i++)
            {
                if (row[i] is not { } value)
                {
                    if (!isShort) answer.AddRange(i % 2 == 0 ? [0xFF, 0xFF] : Enumerable.Repeat((byte)0xFF, 8));
                    continue;
                }

                var text = Encoding.Unicode.GetBytes(value);
                if (i % 2 == 0) answer.AddRange([.. Two(text.Length), .. text]);
                else answer.AddRange([0xFE, .. Enumerable.Repeat((byte)0xFF, 7), .. text.Chunk(3_000).SelectMany(static p => (byte[])[.. Four(p.Length), .. p]), .. Four(0)]);
            }
        }

        return [.. answer, .. Done(0x10)];
    }

    // ─── The protocol ────────────────────────────────────────────────────────

    private static async Task<(byte Kind, byte[] Message)> TakeAsync(Stream stream)
    {
        using var message = new MemoryStream();
        var header = new byte[8];
        do
        {
            await stream.ReadExactlyAsync(header);
            var part = new byte[((header[2] << 8) | header[3]) - 8];
            await stream.ReadExactlyAsync(part);
            message.Write(part);
        }
        while ((header[1] & 1) == 0);
        return (header[0], message.ToArray());
    }

    /// <summary>Sends an answer in packets of an awkward size, so that values are cut in half between them.</summary>
    private static async Task SendAsync(Stream stream, byte[] message, byte kind = 4)
    {
        const int size = 509;
        for (var at = 0; at == 0 || at < message.Length; at += size)
        {
            var part = message.AsSpan(at, Math.Min(size, message.Length - at)).ToArray();
            await stream.WriteAsync((byte[])[kind, (byte)(at + size >= message.Length ? 1 : 0), (byte)((part.Length + 8) >> 8), (byte)(part.Length + 8), 0, 51, 1, 0, .. part]);
        }

        await stream.FlushAsync();
    }

    private static byte[] Two(int number) => [(byte)number, (byte)(number >> 8)];

    private static byte[] Four(int number) => BitConverter.GetBytes(number);

    private static byte[] Short(string text) => [(byte)text.Length, .. Encoding.Unicode.GetBytes(text)];

    private static byte[] Long(string text) => [.. Two(text.Length), .. Encoding.Unicode.GetBytes(text)];

    private static byte[] Counted(byte token, byte[] content) => [token, .. Two(content.Length), .. content];

    private static byte[] Done(int status) => [0xFD, .. Two(status), .. Two(0xC1), .. new byte[8]];

    private static byte[] Error(int number, string text) => Counted(0xAA, [.. Four(number), 1, 14, .. Long(text), .. Short("FAKE"), .. Short(string.Empty), .. Four(1)]);

    /// <summary>The messages that set up encryption travel inside packets of the protocol until it is done.</summary>
    private sealed class Handshake(Stream inner) : Stream
    {
        private byte[] _left = [];

        public bool IsDone { get; set; }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_left.Length == 0)
            {
                if (IsDone) return await inner.ReadAsync(buffer, cancellationToken);
                (_, _left) = await TakeAsync(inner);
            }

            var count = Math.Min(buffer.Length, _left.Length);
            _left.AsMemory(0, count).CopyTo(buffer);
            _left = _left[count..];
            return count;
        }

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (IsDone) await inner.WriteAsync(buffer, cancellationToken);
            else await SendAsync(inner, buffer.ToArray(), 18);
        }

        public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);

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
    }
}
