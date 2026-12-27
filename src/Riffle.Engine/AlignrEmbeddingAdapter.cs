using System.IO.Compression;
using System.Text;
using System.Text.Json;
using Riffle.Core;
using Riffle.Core.Models;
using Riffle.Engine.Remediation;
using Riffle.Core.Security;
using Riffle.Core.Serialization;

namespace Riffle.Engine;

/// <summary>
/// Embedding adapter for a compliance platform:
/// maps Riffle DSPM findings into alignr's native CheckResult[] contract and builds
/// self-contained SHA-256 attested Assessor Pack ZIP archives.
/// </summary>
public sealed class AlignrEmbeddingAdapter(RiffleEngine engine)
{
    public AlignrChecksResponse BuildChecks(string workspaceId = "default")
    {
        var latestScan = engine.GetLatestScan(workspaceId);
        var findings = engine.Store.ListFindings(workspaceId);
        var compliance = engine.GetComplianceSummary(workspaceId);

        var checks = new List<AlignrCheckResult>();

        // 1. Emit per-finding FAIL/PASS checks for granular remediation tracking inside alignr
        foreach (var f in findings)
        {
            var status = f.Status switch
            {
                FindingStatuses.Remediated or FindingStatuses.FalsePositive => "PASS",
                FindingStatuses.AcceptedRisk or FindingStatuses.Ignored => "WARNING",
                _ => "FAIL",
            };

            var details = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["findingId"] = f.Id,
                ["fingerprint"] = f.Fingerprint,
                ["riskScore"] = f.RiskScore.ToString(),
                ["connectorType"] = f.ConnectorType,
                ["dataClasses"] = string.Join(",", f.DataClasses),
                ["exposures"] = string.Join(",", f.Exposures),
                ["shadowSignals"] = string.Join(",", f.ShadowSignals),
                ["complianceControls"] = string.Join(",", f.ComplianceControls.Select(static c => c.ControlId)),
                ["maskedSampleCount"] = f.MaskedSamples.Count.ToString(),
            };

            if (f.PspfLevel is not null) details["pspfLevel"] = f.PspfLevel;

            checks.Add(new AlignrCheckResult(
                CheckId: $"RIFFLE-DSPM-{f.Category.ToUpperInvariant()}",
                ResourceId: f.CanonicalUri,
                ResourceName: $"{f.RepositoryName}/{f.AssetName}",
                ResourceType: $"riffle:{f.ConnectorType}:asset",
                Status: status,
                Severity: f.Severity.ToUpperInvariant(),
                Engine: "riffle-dspm",
                Title: f.Title,
                Description: f.Summary,
                Remediation: string.Join(" ", f.RemediationSteps),
                Details: details));
        }

        // 2. Emit control-level checks for controls with no active findings. They only pass when every
        //    source was observed, because a source that could not be read may hold a violation.
        foreach (var ctrl in compliance.Controls.Where(static c => c.Status is AssuranceStatuses.Compliant or AssuranceStatuses.Unverified))
        {
            var verified = ctrl.Status == AssuranceStatuses.Compliant;
            checks.Add(new AlignrCheckResult(
                CheckId: $"RIFFLE-CTRL-{ctrl.ControlId}",
                ResourceId: $"workspace:{workspaceId}:{ctrl.Framework}:{ctrl.ControlId}",
                ResourceName: $"{ctrl.Framework} {ctrl.ControlId}",
                ResourceType: "riffle:compliance-control",
                Status: verified ? "PASS" : "WARNING",
                Severity: "INFO",
                Engine: "riffle-dspm",
                Title: $"{ctrl.ControlId}: {ctrl.Title}",
                Description: $"No open finding bears on {ctrl.Section} ({ctrl.ControlId}).{(verified ? string.Empty : $" {compliance.Limitation}")}",
                Remediation: null,
                Details: new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    ["framework"] = ctrl.Framework,
                    ["controlId"] = ctrl.ControlId,
                }));
        }

        return new AlignrChecksResponse(workspaceId, latestScan?.Id, checks.Count, checks);
    }

    /// <summary>
    /// Builds a single consolidated anonymous workspace snapshot for a compliance platform
    /// containing KPIs, SLA ageing, all 5 Australian frameworks, CheckResult[], top blast-radius
    /// identities, duplicate shadow summary, and ISM-1815 audit chain status in one round-trip.
    /// </summary>
    public AlignrWorkspaceSnapshot BuildWorkspaceSnapshot(
        string workspaceId = "default",
        string organisationName = RiffleDefaults.Organisation,
        string dataResidency = RiffleDefaults.HostedOn)
    {
        var latestScan = engine.GetLatestScan(workspaceId);
        var assets = engine.Store.ListAssets(workspaceId, latestScan?.Id);
        var findings = engine.Store.ListFindings(workspaceId);
        var compliance = engine.GetComplianceSummary(workspaceId);
        var checks = BuildChecks(workspaceId);
        var graph = engine.GetGraph(workspaceId);
        var duplicates = engine.GetDuplicateClusters(workspaceId);
        var audit = engine.GetAuditLog(workspaceId, 1);
        var policy = engine.GetPolicy(workspaceId);
        var sla = RiffleEngine.ComputeSlaSummary(findings, policy);
        var ndb = NdbTriageEvaluator.Evaluate(workspaceId, organisationName, latestScan?.Id, assets, findings, latestScan?.SourceOutcomes);

        var openFindings = findings.Where(static f => f.Status is FindingStatuses.Open or FindingStatuses.InReview).ToList();
        var postureScore = latestScan?.PostureScore ?? RiskScorer.ComputePostureScore(findings, assets.Count);

        return new AlignrWorkspaceSnapshot(
            SchemaVersion: "riffle.alignr-snapshot.v1",
            WorkspaceId: workspaceId,
            OrganisationName: organisationName,
            ScanId: latestScan?.Id,
            GeneratedAt: DateTimeOffset.UtcNow.ToString("O"),
            PostureScore: postureScore,
            ComplianceReadinessScore: compliance.OverallReadinessScore,
            AssetsScanned: assets.Count,
            SensitiveAssets: assets.Count(static a => a.IsSensitive),
            ShadowAssets: assets.Count(static a => a.IsShadowData),
            ExposedAssets: assets.Count(static a => a.IsExposed),
            OpenFindings: openFindings.Count,
            OpenCriticalFindings: openFindings.Count(static f => f.Severity == Severities.Critical),
            OpenHighFindings: openFindings.Count(static f => f.Severity == Severities.High),
            SlaSummary: sla,
            Sovereignty: new SovereigntyPosture(true, false, false, dataResidency),
            AuditChainVerified: audit.ChainVerified,
            AuditEventsCount: audit.TotalEvents,
            DuplicateClustersCount: duplicates.TotalClusters,
            DuplicateAssetsCount: duplicates.TotalDuplicateAssets,
            FrameworkReadiness: compliance.ByFramework,
            Checks: checks.Checks,
            TopBlastRadiusIdentities: graph.TopIdentities.Take(10).ToList(),
            NdbRiskTier: ndb.RiskTier,
            LikelyEligibleDataBreach: ndb.LikelyEligibleDataBreach);
    }

    public byte[] BuildAssessorPackZip(
        string workspaceId = "default",
        string organisationName = RiffleDefaults.Organisation)
    {
        var latestScan = engine.GetLatestScan(workspaceId);
        var assets = engine.Store.ListAssets(workspaceId, latestScan?.Id);
        var findings = engine.Store.ListFindings(workspaceId);
        var compliance = engine.GetComplianceSummary(workspaceId);
        var graph = engine.GetGraph(workspaceId);

        var signedPack = EvidenceExporter.BuildSignedEvidencePack(
            organisationName,
            latestScan,
            assets,
            findings,
            compliance,
            graph, engine.Signer);
        var alignrChecks = BuildChecks(workspaceId);
        var blastSummary = new BlastRadiusSummaryExport(
            graph.ScanId,
            graph.GeneratedAt,
            graph.TopIdentities,
            graph.ExposedAssets);

        var auditLog = engine.GetAuditLog(workspaceId, int.MaxValue);
        var duplicateClusters = engine.GetDuplicateClusters(workspaceId);
        var entitlements = engine.GetEntitlementMatrix(workspaceId);
        var scanDiff = latestScan is not null ? engine.GetScanDiff(latestScan.Id, workspaceId) : null;
        var policy = engine.GetPolicy(workspaceId);
        var slaSummary = RiffleEngine.ComputeSlaSummary(findings, policy);
        var ndbTriage = NdbTriageEvaluator.Evaluate(workspaceId, organisationName, latestScan?.Id, assets, findings, latestScan?.SourceOutcomes);
        var labellingAudit = engine.GetLabellingAudit(workspaceId, organisationName);
        var irapReadiness = engine.GetIrapReadinessReport(workspaceId, organisationName);
        var residencyAudit = engine.GetDataResidencyAudit(workspaceId, organisationName);
        var remPlan = RemediationRunbook.BuildConsolidatedPlan(workspaceId, organisationName, latestScan?.Id, findings);
        // Each file is written straight into the pack, one after another, because all of them together can be very large.
        var entries = new (string Path, Action<Stream> Write)[]
        {
            ("evidence-pack.json", to => EvidenceFile.Write(to, signedPack)),
            ("alignr-checks.json", to => JsonSerializer.Serialize(to, alignrChecks, RifflePrettyJsonContext.Default.AlignrChecksResponse)),
            ("findings.csv", to => WriteText(to, Spreadsheets.Findings(findings, policy.SlaPolicy ?? FindingSlaPolicy.Default()))),
            ("compliance-matrix.csv", to => WriteText(to, Spreadsheets.Controls(compliance))),
            ("asset-inventory.csv", to => WriteText(to, Spreadsheets.Items(assets))),
            ("findings.sarif", to => WriteText(to, SarifExporter.ExportFindingsSarif(findings))),
            ("executive-report.html", to => WriteText(to, ExecutiveReport.Build(organisationName, latestScan, assets, findings, compliance, graph, auditLog, scanDiff, duplicateClusters, entitlements, slaSummary, policy.Suppressions, ndbTriage, labellingAudit, irapReadiness, residencyAudit))),
            ("board-brief.md", to => WriteText(to, BoardBrief.Build(organisationName, latestScan, assets, findings, compliance, graph, slaSummary, ndbTriage, auditLog, labellingAudit, irapReadiness, residencyAudit))),
            ("remediation-plan.md", to => WriteText(to, RemediationRunbook.RenderPlanMarkdown(remPlan))),
            ("blast-radius-summary.json", to => JsonSerializer.Serialize(to, blastSummary, RifflePrettyJsonContext.Default.BlastRadiusSummaryExport)),
            ("entitlements.csv", to => WriteText(to, Spreadsheets.Access(entitlements))),
            ("duplicate-clusters.json", to => JsonSerializer.Serialize(to, duplicateClusters, RifflePrettyJsonContext.Default.DuplicateClustersResponse)),
            ("ndb-triage.json", to => JsonSerializer.Serialize(to, ndbTriage, RifflePrettyJsonContext.Default.NdbTriageReport)),
            ("labelling-audit.json", to => JsonSerializer.Serialize(to, labellingAudit, RifflePrettyJsonContext.Default.LabellingAuditResponse)),
            ("irap-readiness.json", to => JsonSerializer.Serialize(to, irapReadiness, RifflePrettyJsonContext.Default.IrapReadinessReport)),
            ("residency-audit.json", to => JsonSerializer.Serialize(to, residencyAudit, RifflePrettyJsonContext.Default.DataResidencyAuditResponse)),
            ("audit-log.json", to => JsonSerializer.Serialize(to, auditLog, RifflePrettyJsonContext.Default.AuditLogResponse)),
        };

        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            var files = entries.Select(e => WriteZipEntry(zip, e.Path, e.Write)).ToList();
            var manifest = new AssessorPackManifest(
                SchemaVersion: "riffle.assessor-pack.v1",
                GeneratedAt: DateTimeOffset.UtcNow.ToString("O"),
                WorkspaceId: workspaceId,
                OrganisationName: organisationName,
                ScanId: latestScan?.Id,
                SovereignSelfHosted: true,
                Files: files);
            var written = WriteZipEntry(zip, "manifest.json", to => JsonSerializer.Serialize(to, manifest, RifflePrettyJsonContext.Default.AssessorPackManifest));
            if (engine.Signer?.Sign(EvidenceSigner.AssessorPack, written.Sha256) is { } signature)
            {
                WriteZipEntry(zip, AssessorPackVerifier.SignatureFile, to => JsonSerializer.Serialize(to, signature, RifflePrettyJsonContext.Default.EvidenceSignature));
            }
        }

        return ms.ToArray();
    }

    private static AssessorPackFileHash WriteZipEntry(ZipArchive zip, string path, Action<Stream> write)
    {
        using var stream = zip.CreateEntry(path, CompressionLevel.Optimal).Open();
        using var hash = new HashingStream(stream);
        write(hash);
        return new AssessorPackFileHash(path, hash.Sha256Hex(), hash.Length);
    }

    private static void WriteText(Stream to, string text)
    {
        using var writer = new StreamWriter(to, leaveOpen: true); // UTF-8, without a mark at the start.
        writer.Write(text);
    }
}
