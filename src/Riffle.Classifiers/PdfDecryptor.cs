using System.Security.Cryptography;

namespace Riffle.Classifiers;

/// <summary>
/// Opens PDFs that anyone can open. Many files are encrypted only to restrict printing or copying,
/// and their user password is blank. A file that needs a real password stays closed.
/// </summary>
internal sealed class PdfDecryptor
{
    private static readonly byte[] Padding =
    [
        0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08,
        0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A,
    ];

    private readonly byte[] _key;
    private readonly bool _aes;
    private readonly bool _perObjectKeys;

    private PdfDecryptor(byte[] key, bool aes, bool perObjectKeys)
    {
        _key = key;
        _aes = aes;
        _perObjectKeys = perObjectKeys;
    }

    /// <summary>Returns null when the file cannot be opened with a blank password.</summary>
    public static PdfDecryptor? TryOpen(Dictionary<string, object?> encrypt, byte[] documentId, Func<object?, object?> resolve)
    {
        object? Get(string name) => resolve(encrypt.GetValueOrDefault(name));
        if (Get("Filter") is not PdfName { Value: "Standard" } || Get("O") is not byte[] owner || Get("U") is not byte[] user) return null;
        var version = (int)(Get("V") as double? ?? 0);
        var revision = (int)(Get("R") as double? ?? 0);

        var aes = version == 5;
        if (version == 4 && Get("CF") is Dictionary<string, object?> filters && Get("StmF") is PdfName filterName &&
            resolve(filters.GetValueOrDefault(filterName.Value)) is Dictionary<string, object?> filter)
        {
            aes = resolve(filter.GetValueOrDefault("CFM")) is PdfName { Value: "AESV2" };
        }

        if (version == 5)
        {
            if (user.Length < 48 || Get("UE") is not byte[] { Length: >= 32 } wrapped) return null;
            if (!Hash(revision, user.AsSpan(32, 8)).AsSpan().SequenceEqual(user.AsSpan(0, 32))) return null;
            return new PdfDecryptor(DecryptCbc(Hash(revision, user.AsSpan(40, 8)), new byte[16], wrapped.AsSpan(0, 32), unpad: false), aes: true, perObjectKeys: false);
        }

        if (version is < 1 or > 4) return null;
        var length = version == 1 ? 5 : Math.Clamp((int)(Get("Length") as double? ?? (version == 4 ? 128 : 40)) / 8, 5, 16);
        var permissions = BitConverter.GetBytes(unchecked((int)(long)(Get("P") as double? ?? 0)));
        var plainMetadata = revision >= 4 && Get("EncryptMetadata") is false;
        var key = MD5.HashData([.. Padding, .. owner.AsSpan(0, Math.Min(32, owner.Length)), .. permissions, .. documentId, .. plainMetadata ? new byte[] { 0xFF, 0xFF, 0xFF, 0xFF } : []]);
        if (revision >= 3)
        {
            for (var i = 0; i < 50; i++) key = MD5.HashData(key.AsSpan(0, length));
        }

        key = key[..length];
        return OpensWith(key, revision, user, documentId) ? new PdfDecryptor(key, aes, perObjectKeys: true) : null;
    }

    private static bool OpensWith(byte[] key, int revision, byte[] user, byte[] documentId)
    {
        if (revision == 2) return Rc4(key, Padding).AsSpan().SequenceEqual(user);
        var check = Rc4(key, MD5.HashData([.. Padding, .. documentId]));
        for (var i = 1; i <= 19; i++) check = Rc4(key.Select(b => (byte)(b ^ i)).ToArray(), check);
        return user.Length >= 16 && check.AsSpan(0, 16).SequenceEqual(user.AsSpan(0, 16));
    }

    public byte[] Decrypt(ReadOnlySpan<byte> data, int number, int generation)
    {
        var key = _key;
        if (_perObjectKeys)
        {
            byte[] seed = [.. _key, (byte)number, (byte)(number >> 8), (byte)(number >> 16), (byte)generation, (byte)(generation >> 8), .. _aes ? "sAlT"u8.ToArray() : []];
            key = MD5.HashData(seed)[..Math.Min(_key.Length + 5, 16)];
        }

        if (!_aes) return Rc4(key, data);
        return data.Length < 32 ? [] : DecryptCbc(key, data[..16].ToArray(), data[16..], unpad: true);
    }

    private static byte[] DecryptCbc(byte[] key, byte[] iv, ReadOnlySpan<byte> data, bool unpad)
    {
        using var aes = Aes.Create();
        aes.Key = key;
        var plain = aes.DecryptCbc(data[..(data.Length / 16 * 16)], iv, PaddingMode.None);
        var padding = unpad && plain.Length > 0 && plain[^1] is >= 1 and <= 16 ? plain[^1] : 0;
        return plain[..^padding];
    }

    /// <summary>Password hash for 256-bit files, where revision 6 adds a deliberately slow loop.</summary>
    private static byte[] Hash(int revision, ReadOnlySpan<byte> salt)
    {
        var hash = SHA256.HashData(salt);
        if (revision < 6) return hash;
        for (var round = 0; ; round++)
        {
            var block = new byte[hash.Length * 64];
            for (var i = 0; i < 64; i++) hash.CopyTo(block, i * hash.Length);
            using var aes = Aes.Create();
            aes.Key = hash[..16];
            var encrypted = aes.EncryptCbc(block, hash.AsSpan(16, 16), PaddingMode.None);
            var selector = 0;
            for (var i = 0; i < 16; i++) selector += encrypted[i];
            hash = (selector % 3) switch
            {
                0 => SHA256.HashData(encrypted),
                1 => SHA384.HashData(encrypted),
                _ => SHA512.HashData(encrypted),
            };
            if (round >= 63 && encrypted[^1] <= round + 1 - 32) return hash[..32];
        }
    }

    private static byte[] Rc4(byte[] key, ReadOnlySpan<byte> data)
    {
        Span<byte> state = stackalloc byte[256];
        for (var i = 0; i < 256; i++) state[i] = (byte)i;
        for (int i = 0, j = 0; i < 256; i++)
        {
            j = (j + state[i] + key[i % key.Length]) & 255;
            (state[i], state[j]) = (state[j], state[i]);
        }

        var output = new byte[data.Length];
        for (int n = 0, i = 0, j = 0; n < data.Length; n++)
        {
            i = (i + 1) & 255;
            j = (j + state[i]) & 255;
            (state[i], state[j]) = (state[j], state[i]);
            output[n] = (byte)(data[n] ^ state[(state[i] + state[j]) & 255]);
        }

        return output;
    }
}
