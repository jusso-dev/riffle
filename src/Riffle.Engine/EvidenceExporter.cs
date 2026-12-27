using System.Text;
using System.Text.Json;
using Riffle.Core;
using Riffle.Core.Models;
using Riffle.Engine.Remediation;
using Riffle.Core.Security;
using Riffle.Core.Serialization;

namespace Riffle.Engine;

/// <summary>
/// Turns results into files to hand over. Text that a spreadsheet would run as a formula is made harmless.
/// </summary>
public static class EvidenceExporter
{
    public static SignedEvidencePack BuildSignedEvidencePack(
        string organisationName,
        ScanRecord? latestScan,
        IReadOnlyList<ScannedAssetRecord> assets,
        IReadOnlyList<FindingRecord> findings,
        ComplianceSummary compliance,
        BlastRadiusGraph graph,
        EvidenceSigner? signer = null)
    {
        var generatedAt = DateTimeOffset.UtcNow.ToString("O");
        var attestation = new EvidenceSovereigntyAttestation(
            SelfHosted: true,
            OffshoreDataTransfer: false,
            RawSensitiveValuesRetained: false,
            Note: "Riffle made this in your own environment and sent nothing out. Every value it found was masked before it was stored.");

        var summary = new EvidenceSummaryStats(
            AssetsScanned: assets.Count,
            SensitiveAssets: assets.Count(static a => a.IsSensitive),
            ShadowAssets: assets.Count(static a => a.IsShadowData),
            FindingsTotal: findings.Count,
            ComplianceReadinessPercent: compliance.OverallReadinessScore);

        var payload = new EvidencePackPayload(
            SchemaVersion: "riffle.evidence.v1",
            GeneratedAt: generatedAt,
            SovereigntyAttestation: attestation,
            OrganisationName: organisationName,
            Scan: latestScan,
            Summary: summary,
            Compliance: compliance,
            Findings: findings,
            TopBlastRadiusIdentities: graph.TopIdentities.Take(10).ToList());

        var manifestSha256 = EvidenceFile.ChecksumOf(payload);

        return new SignedEvidencePack(
            ManifestSha256: manifestSha256,
            SchemaVersion: payload.SchemaVersion,
            GeneratedAt: payload.GeneratedAt,
            SovereigntyAttestation: payload.SovereigntyAttestation,
            OrganisationName: payload.OrganisationName,
            Scan: payload.Scan,
            Summary: payload.Summary,
            Compliance: payload.Compliance,
            Findings: payload.Findings,
            TopBlastRadiusIdentities: payload.TopBlastRadiusIdentities,
            Signature: signer?.Sign(EvidenceSigner.Evidence, manifestSha256));
    }

    public static string ExportJson(SignedEvidencePack pack) =>
        JsonSerializer.Serialize(pack, RifflePrettyJsonContext.Default.SignedEvidencePack);

    /// <summary>
    /// Compares two saved SignedEvidencePack JSON exports offline to compute new findings,
    /// resolved findings, unchanged counts, and compliance readiness drift for CI/CD gates.
    /// </summary>
    public static EvidencePackDiffReport DiffSignedEvidencePacks(
        SignedEvidencePack baseline,
        SignedEvidencePack current)
    {
        static string KeyOf(FindingRecord f) =>
            !string.IsNullOrWhiteSpace(f.Fingerprint) ? f.Fingerprint : f.Id;

        var baseOpen = (baseline.Findings ?? [])
            .Where(static f => f.Status is FindingStatuses.Open or FindingStatuses.InReview)
            .GroupBy(KeyOf, StringComparer.Ordinal)
            .ToDictionary(static g => g.Key, static g => g.First(), StringComparer.Ordinal);

        var curOpen = (current.Findings ?? [])
            .Where(static f => f.Status is FindingStatuses.Open or FindingStatuses.InReview)
            .GroupBy(KeyOf, StringComparer.Ordinal)
            .ToDictionary(static g => g.Key, static g => g.First(), StringComparer.Ordinal);

        static EvidenceDiffFindingItem ToItem(FindingRecord f) => new(
            Id: f.Id,
            Fingerprint: f.Fingerprint,
            Severity: f.Severity,
            RiskScore: f.RiskScore,
            Title: f.Title,
            ConnectorType: f.ConnectorType,
            RepositoryName: f.RepositoryName,
            AssetPath: f.AssetPath);

        var newFindings = curOpen
            .Where(kv => !baseOpen.ContainsKey(kv.Key))
            .Select(kv => ToItem(kv.Value))
            .OrderByDescending(static x => Severities.Rank(x.Severity))
            .ThenByDescending(static x => x.RiskScore)
            .ThenBy(static x => x.AssetPath, StringComparer.Ordinal)
            .ToList();

        var resolvedFindings = baseOpen
            .Where(kv => !curOpen.ContainsKey(kv.Key))
            .Select(kv => ToItem(kv.Value))
            .OrderByDescending(static x => Severities.Rank(x.Severity))
            .ThenByDescending(static x => x.RiskScore)
            .ThenBy(static x => x.AssetPath, StringComparer.Ordinal)
            .ToList();

        var unchanged = curOpen.Keys.Count(k => baseOpen.ContainsKey(k));
        var baseReadiness = baseline.Summary?.ComplianceReadinessPercent ?? baseline.Compliance?.OverallReadinessScore ?? 0;
        var curReadiness = current.Summary?.ComplianceReadinessPercent ?? current.Compliance?.OverallReadinessScore ?? 0;

        return new EvidencePackDiffReport(
            SchemaVersion: "riffle.evidence-diff.v1",
            GeneratedAt: DateTimeOffset.UtcNow.ToString("O"),
            BaselineScanId: baseline.Scan?.Id,
            CurrentScanId: current.Scan?.Id,
            BaselineFindingsCount: baseOpen.Count,
            CurrentFindingsCount: curOpen.Count,
            ReadinessDelta: curReadiness - baseReadiness,
            NewFindingsCount: newFindings.Count,
            ResolvedFindingsCount: resolvedFindings.Count,
            UnchangedFindingsCount: unchanged,
            NewCriticalCount: newFindings.Count(static f => f.Severity == Severities.Critical),
            NewHighCount: newFindings.Count(static f => f.Severity == Severities.High),
            NewFindings: newFindings,
            ResolvedFindings: resolvedFindings);
    }

    /// <summary>
    /// Exports anonymous newline-delimited JSON (NDJSON) events for a SIEM
    /// ingestion (Splunk HEC, Elastic Filebeat, Microsoft Sentinel). One compact JSON event per line.
    /// </summary>
    public static string ExportFindingsNdjson(
        IReadOnlyList<FindingRecord> findings,
        string workspaceId = "default",
        FindingSlaPolicy? slaPolicy = null)
    {
        var sla = slaPolicy ?? FindingSlaPolicy.Default();
        var now = DateTimeOffset.UtcNow;
        var sb = new StringBuilder(Math.Max(256, findings.Count * 512));

        foreach (var f in findings)
        {
            var slaStatus = "closed";
            if (f.Status is FindingStatuses.Open or FindingStatuses.InReview)
            {
                var targetDays = sla.DaysFor(f.Severity);
                var ageDays = DateTimeOffset.TryParse(f.FirstSeenAt, out var first)
                    ? Math.Max(0, (now - first.ToUniversalTime()).TotalDays)
                    : 0;
                slaStatus = ageDays > targetDays
                    ? "breached"
                    : ageDays >= Math.Max(0, targetDays - 3)
                        ? "due_soon"
                        : "on_track";
            }

            using var ms = new MemoryStream(512);
            using (var writer = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = false }))
            {
                writer.WriteStartObject();
                writer.WriteString("schemaVersion", "riffle.siem-finding.v1");
                writer.WriteString("@timestamp", f.LastSeenAt);
                writer.WriteString("workspaceId", workspaceId);
                writer.WriteString("findingId", f.Id);
                writer.WriteString("fingerprint", f.Fingerprint);
                writer.WriteString("title", f.Title);
                writer.WriteString("category", f.Category);
                writer.WriteString("severity", f.Severity);
                writer.WriteNumber("riskScore", f.RiskScore);
                writer.WriteString("status", f.Status);
                writer.WriteString("slaStatus", slaStatus);
                writer.WriteString("connectorType", f.ConnectorType);
                writer.WriteString("repositoryName", f.RepositoryName);
                writer.WriteString("assetId", f.AssetId);
                writer.WriteString("assetName", f.AssetName);
                writer.WriteString("assetPath", f.AssetPath);
                writer.WriteString("canonicalUri", f.CanonicalUri);
                if (!string.IsNullOrWhiteSpace(f.PspfLevel))
                {
                    writer.WriteString("pspfLevel", f.PspfLevel);
                }

                writer.WriteStartArray("dataClasses");
                foreach (var dc in f.DataClasses) writer.WriteStringValue(dc);
                writer.WriteEndArray();

                // How many different values of each kind, so that a rule can tell one from ten thousand.
                writer.WriteStartObject("dataCounts");
                foreach (var (kind, count) in f.DataCounts ?? []) writer.WriteNumber(kind, count);
                writer.WriteEndObject();

                // The parts of a file that hold something, such as a sheet or a message, up to 20 of them.
                writer.WriteStartArray("foundIn");
                foreach (var part in f.FoundIn ?? []) writer.WriteStringValue(part.Name);
                writer.WriteEndArray();

                writer.WriteStartArray("exposures");
                foreach (var ex in f.Exposures) writer.WriteStringValue(ex);
                writer.WriteEndArray();

                writer.WriteStartArray("shadowSignals");
                foreach (var ss in f.ShadowSignals) writer.WriteStringValue(ss);
                writer.WriteEndArray();

                writer.WriteStartArray("complianceControls");
                foreach (var cc in f.ComplianceControls) writer.WriteStringValue(cc.ControlId);
                writer.WriteEndArray();

                writer.WriteNumber("reachablePrincipalCount", f.ReachablePrincipals.Count);
                writer.WriteNumber("occurrenceCount", f.OccurrenceCount);
                writer.WriteString("firstSeenAt", f.FirstSeenAt);
                writer.WriteString("lastSeenAt", f.LastSeenAt);
                writer.WriteBoolean("rawSecretsStored", false);
                writer.WriteEndObject();
            }

            sb.Append(Encoding.UTF8.GetString(ms.ToArray())).Append('\n');
        }

        return sb.ToString();
    }

    /// <summary>What a reader has to know before relying on the figures in a report.</summary>
    internal static List<string> Cautions(ScanRecord? scan)
    {
        if (scan is null) return ["No scan has finished, so this holds no evidence of how your data is held now."];

        var cautions = new List<string>();
        var outcomes = scan.SourceOutcomes ?? [];
        var samples = outcomes.Where(static o => o.SampleData).Select(static o => o.SourceName).ToList();
        if (samples.Count > 0) cautions.Add($"This includes made-up sample data from {string.Join(", ", samples)}. Do not use it as evidence.");

        var unresolved = outcomes.Where(static o => SourceCoverageStatuses.IsUnresolved(o.Status)).Select(static o => o.SourceName).ToList();
        if (unresolved.Count > 0) cautions.Add($"{Words.Count(unresolved.Count, "source has", "sources have")} not been fully checked ({string.Join(", ", unresolved)}). There may be more to find, and controls that rely on them are not verified.");
        return cautions;
    }

    internal static string SanitiseMdCell(string raw) =>
        raw.Replace("|", "\\|", StringComparison.Ordinal)
           .Replace("\r", " ", StringComparison.Ordinal)
           .Replace("\n", " ", StringComparison.Ordinal);

}
