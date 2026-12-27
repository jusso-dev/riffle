using System.Security.Cryptography;
using System.Text.Json;
using Riffle.Core;
using Riffle.Core.Models;
using Riffle.Core.Security;
using Riffle.Core.Serialization;

namespace Riffle.Engine;

/// <summary>
/// Writes evidence files, and checks them by the exact text they hold. The checksum comes first in the
/// file and the signature last, and the checksum is of everything in between as one JSON object. So
/// anything changed, added or taken out shows, and a file can be checked by any version of Riffle.
/// </summary>
public static class EvidenceFile
{
    private const string Checksum = "manifestSha256";
    private const string Signature = "signature";

    private static readonly HashSet<string> SignatureParts = new(StringComparer.Ordinal) { "algorithm", "fingerprint", "publicKey", "value" };

    /// <summary>The checksum that goes in the file.</summary>
    public static string ChecksumOf(EvidencePackPayload content)
    {
        using var hash = new HashingStream();
        JsonSerializer.Serialize(hash, content, RifflePrettyJsonContext.Default.EvidencePackPayload);
        return hash.Sha256Hex();
    }

    public static void Write(Stream output, SignedEvidencePack pack) => JsonSerializer.Serialize(output, pack, RifflePrettyJsonContext.Default.SignedEvidencePack);

    /// <param name="trusted">The fingerprint of the key it should be signed with, if known.</param>
    /// <param name="name">What to call the file in messages.</param>
    public static EvidenceSignatureVerificationResult Verify(ReadOnlySpan<byte> file, string? trusted = null, string name = "The file")
    {
        if (file.StartsWith("\uFEFF"u8)) file = file[3..]; // Some editors mark a file as UTF-8 this way.
        Parts parts;
        try
        {
            if (file.IsEmpty) return new EvidenceSignatureVerificationResult(false, null, null, null, null, null, 0, $"{name} is empty.");
            parts = Read(file);
        }
        catch (JsonException ex)
        {
            return new EvidenceSignatureVerificationResult(false, null, null, null, null, null, 0, $"{name} cannot be read. {Words.JsonProblem(ex)}");
        }

        if (parts.Checksum is null)
        {
            return new EvidenceSignatureVerificationResult(false, parts.SchemaVersion, null, null, parts.Organisation, parts.ScanId, parts.Findings, $"{name} is not evidence from Riffle. It does not start with a '{Checksum}'.");
        }

        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData("{"u8);
        hash.AppendData(file[parts.Content]);
        hash.AppendData(file[parts.Ending]);
        var actual = Convert.ToHexStringLower(hash.GetCurrentHash());

        var isUnchanged = SecurityHelpers.ConstantTimeEquals(actual, parts.Checksum);
        var state = parts.HasSignature && parts.SignedWith is null ? SignatureStates.Broken : EvidenceSigner.Check(parts.SignedWith, EvidenceSigner.Evidence, parts.Checksum, trusted);
        return new EvidenceSignatureVerificationResult(
            Valid: isUnchanged && state != SignatureStates.Broken,
            SchemaVersion: parts.SchemaVersion,
            ExpectedSha256: parts.Checksum,
            ActualSha256: actual,
            OrganisationName: parts.Organisation,
            ScanId: parts.ScanId,
            FindingsCount: parts.Findings,
            Error: !isUnchanged ? $"{name} has been changed since it was made." : state == SignatureStates.Broken ? $"The signature does not match {char.ToLowerInvariant(name[0])}{name[1..]}." : null,
            Signature: state,
            SignedBy: parts.SignedWith?.Fingerprint);
    }

    private sealed class Parts
    {
        public string? Checksum { get; set; }
        public string? SchemaVersion { get; set; }
        public string? Organisation { get; set; }
        public string? ScanId { get; set; }
        public int Findings { get; set; }
        public bool HasSignature { get; set; }
        public EvidenceSignature? SignedWith { get; set; }

        /// <summary>From after the checksum up to the signature.</summary>
        public Range Content { get; set; }

        /// <summary>From after the signature to the end.</summary>
        public Range Ending { get; set; }
    }

    private static Parts Read(ReadOnlySpan<byte> file)
    {
        var parts = new Parts();
        var reader = new Utf8JsonReader(file);
        if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject) throw new JsonException("It is not a JSON object.");

        int start = (int)reader.BytesConsumed, endOfLast = start, endOfContent = -1, startOfEnding = -1;
        for (var at = 0; reader.Read() && reader.TokenType == JsonTokenType.PropertyName; at++)
        {
            var property = reader.GetString();
            reader.Read();
            switch (property)
            {
                case Checksum when at == 0 && reader.TokenType == JsonTokenType.String:
                    parts.Checksum = reader.GetString();
                    start = (int)reader.BytesConsumed;
                    if (start < file.Length && file[start] == (byte)',') start++;
                    break;
                case Signature when !parts.HasSignature:
                    parts.HasSignature = true;
                    endOfContent = endOfLast;
                    parts.SignedWith = ReadSignature(ref reader);
                    startOfEnding = (int)reader.BytesConsumed;
                    break;
                case "schemaVersion" when reader.TokenType == JsonTokenType.String:
                    parts.SchemaVersion = reader.GetString();
                    break;
                case "organisationName" when reader.TokenType == JsonTokenType.String:
                    parts.Organisation = reader.GetString();
                    break;
                case "scan" when reader.TokenType == JsonTokenType.StartObject:
                    while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
                    {
                        var isId = reader.ValueTextEquals("id"u8);
                        reader.Read();
                        if (isId && reader.TokenType == JsonTokenType.String) parts.ScanId = reader.GetString();
                        reader.Skip();
                    }

                    break;
                case "findings" when reader.TokenType == JsonTokenType.StartArray:
                    for (; reader.Read() && reader.TokenType != JsonTokenType.EndArray; parts.Findings++) reader.Skip();
                    break;
                default:
                    reader.Skip();
                    break;
            }

            endOfLast = (int)reader.BytesConsumed;
        }

        var end = (int)reader.BytesConsumed;
        while (reader.Read())
        {
            // Reads to the end, so that anything after the object is an error.
        }

        if (endOfContent < 0) endOfContent = startOfEnding = endOfLast;
        parts.Content = Math.Min(start, endOfContent)..endOfContent;
        parts.Ending = startOfEnding..end;
        return parts;
    }

    /// <summary>The signature is the one part the checksum leaves out, so nothing else may be put in it.</summary>
    private static EvidenceSignature? ReadSignature(ref Utf8JsonReader reader)
    {
        var look = reader;
        var isPlain = look.TokenType == JsonTokenType.StartObject;
        var left = new HashSet<string>(SignatureParts, StringComparer.Ordinal);
        if (isPlain)
        {
            while (look.Read() && look.TokenType == JsonTokenType.PropertyName)
            {
                isPlain &= left.Remove(look.GetString()!);
                look.Read();
                isPlain &= look.TokenType == JsonTokenType.String;
                look.Skip();
            }
        }

        if (isPlain && left.Count == 0) return JsonSerializer.Deserialize(ref reader, RiffleJsonContext.Default.EvidenceSignature);
        reader.Skip();
        return null;
    }
}
