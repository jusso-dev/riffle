using System.Buffers.Binary;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Riffle.Connectors;

/// <summary>A refusal from MongoDB, by its number. The text of it can hold data, so it is never kept.</summary>
internal sealed class MongoException(int number) : IOException($"MongoDB refused the question (error {number}).")
{
    public int Number { get; } = number;
}

/// <summary>
/// Asks MongoDB questions, from its published wire protocol. It does only what Riffle needs: an encrypted
/// connection, a sign-in with a name and password (SCRAM), and commands that read.
/// </summary>
internal sealed class MongoConnection : IAsyncDisposable
{
    private const int Message = 2013;
    private const int LargestReply = 48 * 1024 * 1024;

    private readonly TcpClient _client;
    private readonly Stream _stream;
    private int _asked;

    /// <summary>True once the server has accepted an account.</summary>
    public bool IsSignedIn { get; private set; }

    private MongoConnection(TcpClient client, Stream stream)
    {
        _client = client;
        _stream = stream;
    }

    /// <param name="isThisComputer">True when the server is on this computer. Nothing then crosses a network, so it is not encrypted.</param>
    public static async Task<MongoConnection> OpenAsync(string host, int port, bool isThisComputer, CancellationToken cancellationToken)
    {
        var client = new TcpClient { NoDelay = true };
        try
        {
            await client.ConnectAsync(host, port, cancellationToken);
            if (isThisComputer) return new MongoConnection(client, client.GetStream());
            var encrypted = new SslStream(client.GetStream());
            await encrypted.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = host }, cancellationToken);
            return new MongoConnection(client, encrypted);
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _stream.DisposeAsync();
        _client.Dispose();
    }

    // ─── Signing in ──────────────────────────────────────────────────────────

    /// <summary>
    /// Proves to the server that Riffle knows the password without sending it, and has the server prove the same
    /// (SCRAM, RFC 5802 and 7677).
    /// </summary>
    /// <param name="database">The database that the account belongs to.</param>
    public async Task SignInAsync(string user, string password, string database, CancellationToken cancellationToken)
    {
        // Servers before version 4 only know the older of the two ways.
        var hello = await AskAsync(database, new Bson().Add("hello", 1).Add("saslSupportedMechs", $"{database}.{user}"), cancellationToken);
        var isOlder = hello.Array("saslSupportedMechs").Select(static m => m.GetString()).ToList() is { Count: > 0 } ways && !ways.Contains("SCRAM-SHA-256");
        var hash = isOlder ? HashAlgorithmName.SHA1 : HashAlgorithmName.SHA256;
#pragma warning disable CA5351 // The older way starts from this. What is sent does not depend on it alone.
        if (isOlder) password = Convert.ToHexStringLower(MD5.HashData(Encoding.UTF8.GetBytes($"{user}:mongo:{password}")));
#pragma warning restore CA5351

        var mine = Convert.ToBase64String(RandomNumberGenerator.GetBytes(24));
        var first = $"n={user.Replace("=", "=3D", StringComparison.Ordinal).Replace(",", "=2C", StringComparison.Ordinal)},r={mine}";
        var answer = await AskAsync(
            database,
            new Bson().Add("saslStart", 1).Add("mechanism", isOlder ? "SCRAM-SHA-1" : "SCRAM-SHA-256").Add("payload", Encoding.UTF8.GetBytes($"n,,{first}")).Add("options", new Bson().Add("skipEmptyExchange", true)),
            cancellationToken);
        var challenge = Encoding.UTF8.GetString(Payload(answer));
        var parts = challenge.Split(',').Where(static p => p.Length > 2).ToDictionary(static p => p[0], static p => p[2..]);
        if (!parts.TryGetValue('r', out var nonce) || !nonce.StartsWith(mine, StringComparison.Ordinal) || !parts.TryGetValue('s', out var salt) || !int.TryParse(parts.GetValueOrDefault('i'), out var rounds) || rounds is < 4_096 or > 10_000_000)
        {
            throw new InvalidDataException("The server's part of the sign-in makes no sense.");
        }

        var salted = Rfc2898DeriveBytes.Pbkdf2(password, Convert.FromBase64String(salt), rounds, hash, isOlder ? 20 : 32);
        var last = $"c=biws,r={nonce}";
        var all = Encoding.UTF8.GetBytes($"{first},{challenge},{last}");
        var key = CryptographicOperations.HmacData(hash, salted, "Client Key"u8);
        var signature = CryptographicOperations.HmacData(hash, CryptographicOperations.HashData(hash, key), all);
        var proof = key.Select((b, i) => (byte)(b ^ signature[i])).ToArray();
        answer = await AskAsync(
            database,
            new Bson().Add("saslContinue", 1).Add("conversationId", (int)(answer.Whole("conversationId") ?? 1)).Add("payload", Encoding.UTF8.GetBytes($"{last},p={Convert.ToBase64String(proof)}")),
            cancellationToken);

        // A server that does not know the password cannot make this, whatever else it says.
        var expected = $"v={Convert.ToBase64String(CryptographicOperations.HmacData(hash, CryptographicOperations.HmacData(hash, salted, "Server Key"u8), all))}";
        if (!CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(expected), Payload(answer))) throw new InvalidDataException("The server could not prove that it knows this account.");
        if (!answer.TryGetProperty("done", out var done) || done.ValueKind != JsonValueKind.True) await AskAsync(database, new Bson().Add("saslContinue", 1).Add("conversationId", (int)(answer.Whole("conversationId") ?? 1)).Add("payload", Array.Empty<byte>()), cancellationToken);
        IsSignedIn = true;

        static byte[] Payload(JsonElement answer) => Convert.FromBase64String(answer.Text("payload") ?? string.Empty);
    }

    // ─── Questions ───────────────────────────────────────────────────────────

    /// <summary>Runs one command that reads, and gives the answer as JSON.</summary>
    public async Task<JsonElement> AskAsync(string database, Bson command, CancellationToken cancellationToken)
    {
        var reply = await SendAsync(database, command, cancellationToken);
        using var json = JsonDocument.Parse(BsonReader.ToJson(reply.Span, isAnswer: true, out _));
        var answer = json.RootElement.Clone();
        if (answer.Whole("ok") != 1) throw new MongoException((int)(answer.Whole("code") ?? 0));
        return answer;
    }

    /// <summary>Runs a command that gives documents, and hands over each as it was sent.</summary>
    public async IAsyncEnumerable<ReadOnlyMemory<byte>> DocumentsAsync(string database, Bson command, [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        while (true)
        {
            var reply = await SendAsync(database, command, cancellationToken);
            var (documents, cursor, collection, error) = BsonReader.Batch(reply);
            if (error is { } number) throw new MongoException(number);
            foreach (var document in documents) yield return document;
            if (cursor == 0 || documents.Count == 0) yield break;
            command = new Bson().Add("getMore", cursor).Add("collection", collection[(database.Length + 1)..]);
        }
    }

    private async Task<ReadOnlyMemory<byte>> SendAsync(string database, Bson command, CancellationToken cancellationToken)
    {
        // A copy of the data will do, which leaves the main server to those who need it.
        var body = command.Add("$db", database).Add("$readPreference", new Bson().Add("mode", "secondaryPreferred")).ToArray();
        var message = new byte[21 + body.Length];
        BinaryPrimitives.WriteInt32LittleEndian(message, message.Length);
        BinaryPrimitives.WriteInt32LittleEndian(message.AsSpan(4), ++_asked);
        BinaryPrimitives.WriteInt32LittleEndian(message.AsSpan(12), Message);
        body.CopyTo(message, 21);
        await _stream.WriteAsync(message, cancellationToken);
        await _stream.FlushAsync(cancellationToken);

        var header = new byte[16];
        await _stream.ReadExactlyAsync(header, cancellationToken);
        var length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length is < 26 or > LargestReply || BinaryPrimitives.ReadInt32LittleEndian(header.AsSpan(12)) != Message) throw new InvalidDataException("The server does not speak the language of MongoDB.");
        var reply = new byte[length - 16];
        await _stream.ReadExactlyAsync(reply, cancellationToken);
        return reply[4] == 0 ? reply.AsMemory(5) : throw new InvalidDataException("The server does not speak the language of MongoDB.");
    }
}

/// <summary>Writes a document in the form that MongoDB takes, one named value after another.</summary>
internal sealed class Bson
{
    private readonly List<byte> _bytes = [];

    public Bson Add(string name, int value) => Element(0x10, name, BitConverter.GetBytes(value));

    public Bson Add(string name, long value) => Element(0x12, name, BitConverter.GetBytes(value));

    public Bson Add(string name, bool value) => Element(0x08, name, [(byte)(value ? 1 : 0)]);

    public Bson Add(string name, string value) => Encoding.UTF8.GetBytes(value) is var text ? Element(0x02, name, [.. BitConverter.GetBytes(text.Length + 1), .. text, 0]) : this;

    public Bson Add(string name, byte[] value) => Element(0x05, name, [.. BitConverter.GetBytes(value.Length), 0, .. value]);

    public Bson Add(string name, Bson value) => Element(0x03, name, value.ToArray());

    public Bson Add(string name, IReadOnlyList<Bson> values)
    {
        var list = new Bson();
        for (var i = 0; i < values.Count; i++) list.Add($"{i}", values[i]);
        return Element(0x04, name, list.ToArray());
    }

    /// <summary>A value exactly as the server sent it, such as the number of a document, which can be of any kind.</summary>
    public Bson Add(string name, (byte Kind, ReadOnlyMemory<byte> Value) sent) => Element(sent.Kind, name, sent.Value.Span);

    public byte[] ToArray() => [.. BitConverter.GetBytes(_bytes.Count + 5), .. _bytes, 0];

    private Bson Element(byte kind, string name, ReadOnlySpan<byte> value)
    {
        _bytes.Add(kind);
        _bytes.AddRange(Encoding.UTF8.GetBytes(name));
        _bytes.Add(0);
        _bytes.AddRange(value);
        return this;
    }
}

/// <summary>Reads documents in the form that MongoDB sends (BSON).</summary>
internal static class BsonReader
{
    private const int Deepest = 100;
    private static readonly JsonWriterOptions AsWritten = new() { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping, SkipValidation = true };

    /// <summary>One document as a line of JSON.</summary>
    /// <param name="isAnswer">True for what the server says about itself, where bytes are kept as base64. In data they are files, and are left out.</param>
    /// <param name="isCut">True when a value was too long, or was something other than text.</param>
    public static byte[] ToJson(ReadOnlySpan<byte> document, bool isAnswer, out bool isCut)
    {
        using var line = new MemoryStream();
        isCut = false;
        using (var writer = new Utf8JsonWriter(line, AsWritten)) Write(document, writer, isArray: false, isAnswer, ref isCut, 0);
        return line.ToArray();
    }

    /// <summary>The documents in an answer, the number of the list if there are more of them, and the error if there was one.</summary>
    public static (List<ReadOnlyMemory<byte>> Documents, long Cursor, string Collection, int? Error) Batch(ReadOnlyMemory<byte> reply)
    {
        var documents = new List<ReadOnlyMemory<byte>>();
        var (cursor, collection, code, isRight) = (0L, string.Empty, 0, false);
        foreach (var (kind, name, value) in Elements(reply))
        {
            if (name == "ok") isRight = kind == 0x01 ? BinaryPrimitives.ReadDoubleLittleEndian(value.Span) == 1 : value.Span[0] == 1;
            else if (name == "code" && kind == 0x10) code = BinaryPrimitives.ReadInt32LittleEndian(value.Span);
            else if (name == "cursor" && kind == 0x03)
            {
                foreach (var (innerKind, innerName, inner) in Elements(value))
                {
                    if (innerName == "id" && innerKind == 0x12) cursor = BinaryPrimitives.ReadInt64LittleEndian(inner.Span);
                    else if (innerName == "ns" && innerKind == 0x02) collection = Text(inner.Span);
                    else if (innerName is "firstBatch" or "nextBatch" && innerKind == 0x04) documents.AddRange(Elements(inner).Select(static e => e.Value));
                }
            }
        }

        return (documents, cursor, collection, isRight ? null : code);
    }

    /// <summary>One value of a document, by its name.</summary>
    public static (byte Kind, ReadOnlyMemory<byte> Value)? Find(ReadOnlyMemory<byte> document, string name)
    {
        foreach (var element in Elements(document))
        {
            if (element.Name == name) return (element.Kind, element.Value);
        }

        return null;
    }

    /// <summary>The bytes that a value of that kind holds, or null when it is of another kind.</summary>
    public static ReadOnlyMemory<byte>? Bytes((byte Kind, ReadOnlyMemory<byte> Value)? value) => value is (0x05, var held) ? held[5..] : null;

    public static string? Text((byte Kind, ReadOnlyMemory<byte> Value)? value) => value is (0x02, var held) ? Text(held.Span) : null;

    public static long? Whole((byte Kind, ReadOnlyMemory<byte> Value)? value) => value switch
    {
        (0x10, var held) => BinaryPrimitives.ReadInt32LittleEndian(held.Span),
        (0x12, var held) => BinaryPrimitives.ReadInt64LittleEndian(held.Span),
        (0x01, var held) => (long)BinaryPrimitives.ReadDoubleLittleEndian(held.Span),
        _ => null,
    };

    private static IEnumerable<(byte Kind, string Name, ReadOnlyMemory<byte> Value)> Elements(ReadOnlyMemory<byte> document)
    {
        for (var at = 4; at < document.Length && document.Span[at] != 0;)
        {
            var (kind, name, start, length) = Element(document.Span, at);
            yield return (kind, name, document.Slice(start, length));
            at = start + length;
        }
    }

    private static (byte Kind, string Name, int Start, int Length) Element(ReadOnlySpan<byte> document, int at)
    {
        var kind = document[at++];
        var end = at + document[at..].IndexOf((byte)0);
        if (end < at) throw Damaged();
        var name = Encoding.UTF8.GetString(document[at..end]);
        var start = end + 1;
        var length = Length(kind, document[start..]);
        return length >= 0 && start + (long)length <= document.Length ? (kind, name, start, length) : throw Damaged();
    }

    private static int Length(byte kind, ReadOnlySpan<byte> value)
    {
        int Counted(int more, ReadOnlySpan<byte> from) => BinaryPrimitives.ReadInt32LittleEndian(from) is >= 0 and < int.MaxValue - 64 and var length ? length + more : throw Damaged();
        return kind switch
        {
            0x01 or 0x09 or 0x11 or 0x12 => 8,
            0x02 or 0x0D or 0x0E => Counted(4, value),
            0x03 or 0x04 or 0x0F => Counted(0, value) is >= 5 and var length ? length : throw Damaged(),
            0x05 => Counted(5, value),
            0x06 or 0x0A or 0x7F or 0xFF => 0,
            0x07 => 12,
            0x08 => 1,
            0x0B => value.IndexOf((byte)0) is >= 0 and var first && value[(first + 1)..].IndexOf((byte)0) is >= 0 and var second ? first + second + 2 : throw Damaged(),
            0x0C => Counted(16, value),
            0x10 => 4,
            0x13 => 16,
            _ => throw Damaged(),
        };
    }

    private static InvalidDataException Damaged() => new("The server sent a document that makes no sense.");

    private static string Text(ReadOnlySpan<byte> value) => Encoding.UTF8.GetString(value[4..Math.Max(4, value.Length - 1)]);

    private static void Write(ReadOnlySpan<byte> document, Utf8JsonWriter writer, bool isArray, bool isAnswer, ref bool isCut, int depth)
    {
        if (depth > Deepest) throw Damaged();
        if (isArray) writer.WriteStartArray();
        else writer.WriteStartObject();
        for (var at = 4; at < document.Length && document[at] != 0;)
        {
            var (kind, name, start, length) = Element(document, at);
            var value = document.Slice(start, length);
            at = start + length;
            if (!isArray) writer.WritePropertyName(name);
            switch (kind)
            {
                case 0x01:
                    var number = BinaryPrimitives.ReadDoubleLittleEndian(value);

                    // A long whole number, such as a card number, is written out and never as 4.1E+15.
                    if (!double.IsFinite(number)) writer.WriteStringValue(number.ToString(System.Globalization.CultureInfo.InvariantCulture));
                    else writer.WriteRawValue(number.ToString(number == Math.Truncate(number) && Math.Abs(number) < 1e18 ? "F0" : "R", System.Globalization.CultureInfo.InvariantCulture));
                    break;
                case 0x02 or 0x0D or 0x0E:
                    var text = Text(value);
                    if (!isAnswer && text.Length > DatabaseServer.LongestValue)
                    {
                        text = text[..DatabaseServer.LongestValue];
                        isCut = true;
                    }

                    writer.WriteStringValue(text);
                    break;
                case 0x03 or 0x04:
                    Write(value, writer, kind == 0x04, isAnswer, ref isCut, depth + 1);
                    break;
                case 0x05:
                    var held = value[5..];
                    if (isAnswer) writer.WriteBase64StringValue(held);
                    else if (value[4] is 3 or 4 && held.Length == 16) writer.WriteStringValue(new Guid(held, bigEndian: value[4] == 4).ToString());
                    else if (held.Length <= DatabaseServer.LongestValue && DatabaseServer.Text(held) is { } plain) writer.WriteStringValue(plain);
                    else
                    {
                        writer.WriteNullValue();
                        isCut = true;
                    }

                    break;
                case 0x07: writer.WriteStringValue(Convert.ToHexStringLower(value)); break;
                case 0x08: writer.WriteBooleanValue(value[0] == 1); break;
                case 0x09:
                    var moment = BinaryPrimitives.ReadInt64LittleEndian(value);
                    if (moment is > -62_135_596_800_000 and < 253_402_300_800_000) writer.WriteStringValue(DateTime.UnixEpoch.AddMilliseconds(moment).ToString("yyyy-MM-ddTHH:mm:ssZ", System.Globalization.CultureInfo.InvariantCulture));
                    else writer.WriteNullValue();
                    break;
                case 0x10: writer.WriteNumberValue(BinaryPrimitives.ReadInt32LittleEndian(value)); break;
                case 0x12: writer.WriteNumberValue(BinaryPrimitives.ReadInt64LittleEndian(value)); break;
                case 0x13: writer.WriteStringValue(Decimal(value)); break;
                default: writer.WriteNullValue(); break; // Nothing, and kinds that only MongoDB itself uses.
            }
        }

        if (isArray) writer.WriteEndArray();
        else writer.WriteEndObject();
    }

    /// <summary>A decimal number of up to 34 digits (IEEE 754, in the form that keeps the digits as one whole number).</summary>
    private static string Decimal(ReadOnlySpan<byte> value)
    {
        var (low, high) = (BinaryPrimitives.ReadUInt64LittleEndian(value), BinaryPrimitives.ReadUInt64LittleEndian(value[8..]));
        if (((high >> 58) & 0x1F) >= 0x1E || ((high >> 61) & 3) == 3) return string.Empty; // Not a number, or endless.
        var places = 6176 - (int)((high >> 49) & 0x3FFF);
        var digits = new UInt128(high & 0x1FFFFFFFFFFFF, low).ToString(System.Globalization.CultureInfo.InvariantCulture);
        if (places is > 0 and < 100)
        {
            digits = digits.PadLeft(places + 1, '0');
            digits = $"{digits[..^places]}.{digits[^places..]}";
        }
        else if (places is < 0 and > -40)
        {
            digits += new string('0', -places);
        }

        return (high >> 63) == 1 ? $"-{digits}" : digits;
    }
}
