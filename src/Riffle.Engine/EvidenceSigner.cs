using System.Security.Cryptography;
using System.Text;
using Riffle.Core.Models;
using Riffle.Core.Security;

namespace Riffle.Engine;

/// <summary>
/// Signs evidence, so that a change made after it left Riffle can be proved. A checksum alone does not do
/// that, because whoever changes a file can work out its checksum again. The signature is ECDSA on the
/// P-256 curve with SHA-256, which OpenSSL and most other tools can check.
/// </summary>
public sealed class EvidenceSigner : IDisposable
{
    public const string Algorithm = "ECDSA-P256-SHA256";

    /// <summary>What was signed, so that a signature on one kind of file is no use on another.</summary>
    public const string Evidence = "riffle-evidence";

    public const string AssessorPack = "riffle-assessor-pack";

    private readonly ECDsa _key;
    private readonly Lock _lock = new();

    private EvidenceSigner(ECDsa key)
    {
        _key = key;
        PublicKey = key.ExportSubjectPublicKeyInfoPem();
        Fingerprint = FingerprintOf(key.ExportSubjectPublicKeyInfo());
    }

    /// <summary>The public key, which can be given to anyone.</summary>
    public string PublicKey { get; }

    /// <summary>A short form of the public key for people to compare, such as "3F2A 91BC".</summary>
    public string Fingerprint { get; }

    /// <summary>A key that lasts as long as this object.</summary>
    public static EvidenceSigner Create() => new(ECDsa.Create(ECCurve.NamedCurves.nistP256));

    /// <summary>Reads the private key at a path, or makes one there that only this account can read.</summary>
    public static EvidenceSigner Open(string path, bool create, out bool isNew)
    {
        isNew = create && !File.Exists(path);
        if (isNew)
        {
            using var made = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            if (Path.GetDirectoryName(Path.GetFullPath(path)) is { Length: > 0 } folder) Directory.CreateDirectory(folder);
            var how = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
            if (!OperatingSystem.IsWindows()) how.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            using var file = new StreamWriter(path, how);
            file.WriteLine(made.ExportPkcs8PrivateKeyPem());
        }

        var key = ECDsa.Create();
        try
        {
            key.ImportFromPem(File.ReadAllText(path));
            if (key.KeySize != 256) throw new CryptographicException("The key is not on the P-256 curve.");
            return new EvidenceSigner(key);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            key.Dispose();
            throw new InvalidDataException($"{Path.GetFullPath(path)} does not hold a P-256 private key in PEM form.", ex);
        }
    }

    public EvidenceSignature Sign(string kind, string sha256)
    {
        lock (_lock)
        {
            return new EvidenceSignature(Algorithm, Fingerprint, PublicKey, Convert.ToBase64String(_key.SignData(Statement(kind, sha256), HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence)));
        }
    }

    /// <summary>
    /// Checks a signature. Anyone can sign with a key of their own, so a good signature only means
    /// something once its fingerprint is one the reader trusts.
    /// </summary>
    public static string Check(EvidenceSignature? signature, string kind, string sha256, string? trusted)
    {
        if (signature is null) return SignatureStates.Unsigned;
        try
        {
            using var key = ECDsa.Create();
            key.ImportFromPem(signature.PublicKey);
            var fingerprint = FingerprintOf(key.ExportSubjectPublicKeyInfo());
            if (signature.Algorithm != Algorithm || fingerprint != signature.Fingerprint ||
                !key.VerifyData(Statement(kind, sha256), Convert.FromBase64String(signature.Value), HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))
            {
                return SignatureStates.Broken;
            }

            return trusted is not null && Same(trusted, fingerprint) ? SignatureStates.Trusted : SignatureStates.UnknownKey;
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException or FormatException)
        {
            return SignatureStates.Broken;
        }
    }

    /// <summary>Whether two fingerprints are the same, however they are spaced.</summary>
    public static bool Same(string one, string other) => Plain(one) is { Length: 32 } first && first == Plain(other);

    public void Dispose() => _key.Dispose();

    private static string Plain(string fingerprint) => string.Concat(fingerprint.Where(char.IsAsciiHexDigit)).ToUpperInvariant();

    private static byte[] Statement(string kind, string sha256) => Encoding.ASCII.GetBytes($"{kind}:{sha256}");

    private static string FingerprintOf(byte[] publicKey) =>
        string.Join(' ', SecurityHelpers.Sha256Hex(publicKey)[..32].ToUpperInvariant().Chunk(4).Select(static c => new string(c)));
}
