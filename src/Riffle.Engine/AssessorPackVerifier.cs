using System.IO.Compression;
using System.Text;
using System.Text.Json;
using Riffle.Core;
using Riffle.Core.Models;
using Riffle.Core.Security;
using Riffle.Core.Serialization;
using Riffle.Engine.Store;

namespace Riffle.Engine;

/// <summary>
/// Checks an assessor pack without a server: that every file is as the manifest says and none was added,
/// who signed it, and that the evidence and the audit log inside it hold together by themselves.
/// </summary>
public static class AssessorPackVerifier
{
    private const int MaxZipEntries = 64;

    /// <summary>A small ZIP file can unpack to something enormous, so there is a limit to what is unpacked.</summary>
    private const long MaxUnpacked = 8L * 1024 * 1024 * 1024;

    /// <summary>The most to hold in memory of a file that has to be read as a whole.</summary>
    private const int MaxHeld = 512 * 1024 * 1024;

    private const string ManifestFile = "manifest.json";
    private const string EvidenceName = "evidence-pack.json";
    private const string AuditName = "audit-log.json";

    /// <summary>What was found of one file. Only the few files that are read further are kept.</summary>
    private sealed record Unpacked(long Length, string Sha256, byte[]? Content);

    /// <summary>Holds the signature of manifest.json, which cannot sign itself.</summary>
    public const string SignatureFile = "signature.json";

    public static AssessorPackVerificationResult VerifyZip(byte[] zip, string? trusted = null) => Verify(new MemoryStream(zip, writable: false), trusted);

    public static AssessorPackVerificationResult Verify(Stream zip, string? trusted = null)
    {
        var errors = new List<string>();
        var warnings = new List<string>();
        try
        {
            using var archive = new ZipArchive(zip, ZipArchiveMode.Read);
            return Verify(ListFiles(archive, errors), errors, warnings, trusted);
        }
        catch (InvalidDataException ex)
        {
            return new AssessorPackVerificationResult(false, null, null, null, null, 0, false, false, [zip.CanSeek && zip.Length == 0 ? "The file is empty." : $"The file is not a ZIP file, or is damaged. {ex.Message}"], []);
        }
    }

    private static AssessorPackVerificationResult Verify(Dictionary<string, ZipArchiveEntry> files, List<string> errors, List<string> warnings, string? trusted)
    {
        var budget = MaxUnpacked;
        Unpacked? Unpack(string path, bool keep)
        {
            if (!files.TryGetValue(path, out var entry)) return null;
            try
            {
                return Read(entry, keep, ref budget);
            }
            catch (InvalidDataException)
            {
                errors.Add($"{path} is damaged, or too large to check.");
                return new Unpacked(-1, string.Empty, null);
            }
        }

        if (Unpack(ManifestFile, keep: true) is not { } unpackedManifest)
        {
            errors.Add("There is no manifest.json, which lists the files. This may not be an assessor pack.");
            return new AssessorPackVerificationResult(false, null, null, null, null, 0, false, false, errors, warnings);
        }

        AssessorPackManifest? manifest;
        try
        {
            manifest = JsonSerializer.Deserialize(unpackedManifest.Content, RiffleJsonContext.Default.AssessorPackManifest);
        }
        catch (JsonException ex)
        {
            errors.Add($"manifest.json cannot be read. {Words.JsonProblem(ex)}");
            return new AssessorPackVerificationResult(false, null, null, null, null, 0, false, false, errors, warnings);
        }

        if (manifest is null)
        {
            errors.Add("manifest.json is empty.");
            return new AssessorPackVerificationResult(false, null, null, null, null, 0, false, false, errors, warnings);
        }

        if (!string.Equals(manifest.SchemaVersion, "riffle.assessor-pack.v1", StringComparison.Ordinal))
        {
            errors.Add($"The pack is of a kind Riffle does not know ('{manifest.SchemaVersion}').");
        }

        if (manifest.Files is null || manifest.Files.Count == 0)
        {
            errors.Add("manifest.json lists no files.");
            return new AssessorPackVerificationResult(false, manifest.SchemaVersion, manifest.WorkspaceId, manifest.OrganisationName, manifest.ScanId, 0, false, false, errors, warnings);
        }

        // 1. Verify every manifested file exists, matches exact size, and passes SHA-256 verification
        var expectedPaths = new HashSet<string>(StringComparer.Ordinal) { ManifestFile, SignatureFile };
        var filesVerified = 0;
        byte[]? evidence = null, auditLog = null;

        foreach (var file in manifest.Files)
        {
            if (string.IsNullOrWhiteSpace(file.Path))
            {
                errors.Add("manifest.json lists a file with no name.");
                continue;
            }

            if (!expectedPaths.Add(file.Path))
            {
                errors.Add($"manifest.json lists {file.Path} twice.");
                continue;
            }

            if (Unpack(file.Path, keep: file.Path is EvidenceName or AuditName) is not { } content)
            {
                errors.Add($"{file.Path} is missing.");
                continue;
            }

            if (file.Path == EvidenceName) evidence = content.Content;
            if (file.Path == AuditName) auditLog = content.Content;
            if (content.Length < 0) continue;
            if (content.Length != file.SizeBytes)
            {
                errors.Add($"{file.Path} has been changed. It was {Words.Count(file.SizeBytes, "byte")} and is now {content.Length:N0}.");
                continue;
            }

            if (!SecurityHelpers.ConstantTimeEquals(content.Sha256, file.Sha256 ?? string.Empty))
            {
                errors.Add($"{file.Path} has been changed.");
                continue;
            }

            filesVerified++;
        }

        // 2. Reject any unmanifested rogue files added to the ZIP
        foreach (var path in files.Keys)
        {
            if (!expectedPaths.Contains(path))
            {
                errors.Add($"{path} was added after the pack was made.");
            }
        }

        // 3. The signature covers the manifest, which holds the checksum of every other file.
        EvidenceSignature? signature = null;
        var state = SignatureStates.Unsigned;
        if (Unpack(SignatureFile, keep: true) is { } unpackedSignature)
        {
            try
            {
                signature = JsonSerializer.Deserialize(unpackedSignature.Content, RiffleJsonContext.Default.EvidenceSignature);
                state = signature is null ? SignatureStates.Broken : EvidenceSigner.Check(signature, EvidenceSigner.AssessorPack, unpackedManifest.Sha256, trusted);
            }
            catch (JsonException)
            {
                state = SignatureStates.Broken;
            }
        }

        if (state == SignatureStates.Broken) errors.Add("The signature does not match the pack.");
        if (state == SignatureStates.Unsigned) warnings.Add("The pack is not signed, so nothing shows who made it.");

        // 4. The evidence carries a checksum of its own, because it is also given out by itself.
        var evidenceSignatureValid = false;
        if (evidence is not null)
        {
            var checkedEvidence = EvidenceFile.Verify(evidence, trusted, EvidenceName);
            evidenceSignatureValid = checkedEvidence.Valid;
            if (checkedEvidence.Error is { } problem) errors.Add(problem);
        }
        else if (!files.ContainsKey(EvidenceName))
        {
            errors.Add($"{EvidenceName} is missing.");
        }

        // 5. Each entry of the audit log carries the hash of the one before.
        var auditChainValid = false;
        if (auditLog is not null)
        {
            auditChainValid = VerifyAuditLogSnapshot(auditLog, errors, warnings);
        }
        else if (!files.ContainsKey(AuditName))
        {
            warnings.Add("There is no audit-log.json, so the audit log was not checked.");
            auditChainValid = true;
        }

        var valid = errors.Count == 0 && evidenceSignatureValid && auditChainValid && filesVerified == manifest.Files.Count;

        return new AssessorPackVerificationResult(
            Valid: valid,
            SchemaVersion: manifest.SchemaVersion,
            WorkspaceId: manifest.WorkspaceId,
            OrganisationName: manifest.OrganisationName,
            ScanId: manifest.ScanId,
            FilesVerified: filesVerified,
            EvidenceSignatureValid: evidenceSignatureValid,
            AuditChainValid: auditChainValid,
            Errors: errors,
            Warnings: warnings,
            Signature: state,
            SignedBy: signature?.Fingerprint);
    }

    private static Dictionary<string, ZipArchiveEntry> ListFiles(ZipArchive archive, List<string> errors)
    {
        var files = new Dictionary<string, ZipArchiveEntry>(StringComparer.Ordinal);
        if (archive.Entries.Count > MaxZipEntries)
        {
            errors.Add($"The pack holds {archive.Entries.Count:N0} files, and Riffle checks up to {MaxZipEntries}.");
        }

        foreach (var entry in archive.Entries.Take(MaxZipEntries))
        {
            var path = entry.FullName.Replace('\\', '/');
            if (path.EndsWith('/')) continue;
            if (path.StartsWith('/') || path.Contains("..", StringComparison.Ordinal))
            {
                errors.Add($"'{entry.FullName}' points outside the pack, so it was not opened.");
            }
            else if (!files.TryAdd(path, entry))
            {
                errors.Add($"{path} is in the pack twice, so what it shows depends on what opens it.");
            }
        }

        return files;
    }

    private static Unpacked Read(ZipArchiveEntry entry, bool keep, ref long budget)
    {
        using var source = entry.Open();
        using var kept = keep ? new MemoryStream() : null;
        using var hash = new HashingStream(kept);
        var buffer = new byte[64 * 1024];
        while (source.Read(buffer) is > 0 and var read)
        {
            budget -= read;
            if (budget < 0 || (keep && hash.Length + read > MaxHeld)) throw new InvalidDataException("There is too much to unpack.");
            hash.Write(buffer.AsSpan(0, read));
        }

        return new Unpacked(hash.Length, hash.Sha256Hex(), kept?.ToArray());
    }

    private static bool VerifyAuditLogSnapshot(byte[] auditBytes, List<string> errors, List<string> warnings)
    {
        AuditLogResponse? audit;
        try
        {
            audit = JsonSerializer.Deserialize(auditBytes, RiffleJsonContext.Default.AuditLogResponse);
        }
        catch (JsonException ex)
        {
            errors.Add($"audit-log.json cannot be read. {Words.JsonProblem(ex)}");
            return false;
        }

        if (audit is null)
        {
            errors.Add("audit-log.json is empty.");
            return false;
        }

        if (!audit.ChainVerified)
        {
            errors.Add("The audit log had already been changed when this pack was made.");
            return false;
        }

        if (audit.Events.Count == 0)
        {
            return true;
        }

        // audit.Events is exported newest-first; reverse to verify chronological hash chain
        var chronological = audit.Events.AsEnumerable().Reverse().ToList();
        var startsAtGenesis = string.Equals(chronological[0].PreviousHash, "GENESIS", StringComparison.Ordinal);
        if (!startsAtGenesis)
        {
            if (chronological.Count >= 200)
            {
                warnings.Add("The pack holds the latest 200 entries of the audit log. Earlier ones were not checked.");
            }
            else
            {
                errors.Add("The first entries of audit-log.json are missing.");
                return false;
            }
        }

        string? expectedPrev = startsAtGenesis ? "GENESIS" : null;
        foreach (var e in chronological)
        {
            if (expectedPrev is not null && !string.Equals(e.PreviousHash, expectedPrev, StringComparison.Ordinal))
            {
                errors.Add($"An entry of audit-log.json is missing before {e.Id}.");
                return false;
            }

            var recomputed = InMemoryRiffleStore.ComputeAuditHash(
                e.PreviousHash,
                e.WorkspaceId,
                e.Id,
                e.Timestamp,
                e.Actor,
                e.Action,
                e.TargetId,
                e.Summary);

            if (!SecurityHelpers.ConstantTimeEquals(recomputed, e.EntryHash ?? string.Empty))
            {
                errors.Add($"Entry {e.Id} of audit-log.json has been changed.");
                return false;
            }

            expectedPrev = e.EntryHash;
        }

        return true;
    }
}
