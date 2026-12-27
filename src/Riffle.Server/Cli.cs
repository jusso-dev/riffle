using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using Microsoft.Data.Sqlite;
using Riffle.Classifiers;
using Riffle.Connectors;
using Riffle.Core;
using Riffle.Core.Compliance;
using Riffle.Core.Models;
using Riffle.Core.Serialization;
using Riffle.Engine;
using Riffle.Engine.Remediation;
using Riffle.Engine.Store;

namespace Riffle.Server;

/// <summary>
/// The commands that need no server running. Builds rely on their exit codes, so anything that stops a
/// check from being made, such as a mistyped option or workspace, is an error and never a pass.
/// </summary>
public static class Cli
{
    /// <summary>The command did its work, and any check it was asked to make passed.</summary>
    public const int Done = 0;

    /// <summary>The command could not do its work.</summary>
    public const int NotDone = 1;

    /// <summary>A file or database has been changed, or is not valid.</summary>
    public const int NotIntact = 2;

    /// <summary>The check that was asked for failed.</summary>
    public const int CheckFailed = 3;

    private const string FailOn = "critical|high|medium|low";

    private static readonly Option Database = new("--db", "<file>", "The Riffle database. The default is RIFFLE_DB_PATH, or ./data/riffle.db.");
    private static readonly Option Workspace = new("--workspace", "<name>", "The workspace to check. The default is \"default\".");
    private static readonly Option Everywhere = new("--all-workspaces", null, "Check every workspace.");
    private static readonly Option Organisation = new("--org", "<name>", "The name to show in the result.");
    private static readonly Option Key = new("--key", "<fingerprint>", "Exit with 2 unless it is signed with this key. The console shows the fingerprint, under Compliance and reports.");
    private static readonly Option JsonOrCsv = new("--format", "json|csv", "The default is json.");

    private static readonly Command[] Commands =
    [
        new("scan", "Scan a folder, a Git repository or a SQLite file.", ScanAsync,
        [
            new("--path", "<folder>", "A folder to scan."),
            new("--git", "<folder>", "A Git repository to scan, with its history."),
            new("--sqlite", "<file>", "A SQLite database to scan."),
            new("--format", "<format>", $"What to write: {string.Join(", ", ReportFormats())}. The default is json."),
            new("--out", "<file>", "Where to write it. The default is the screen."),
            new("--org", "<name>", "Your organisation's name, for reports."),
            new("--policy", "<file>", "A policy, as JSON."),
            new("--sign-with", "<file>", "A P-256 private key in PEM form, to sign json and assessor-pack with."),
            new("--fail-on", FailOn, "Exit with 3 if there is a finding this severe, or worse."),
        ]),
        new("classify", "Check one file, or text on standard input.", ClassifyAsync,
        [
            new("--file", "<file>", "The file to check, or - for standard input."),
            new("--filename", "<name>", "A name for standard input, so that it is read as that kind of file."),
            new("--policy", "<file>", "A policy, as JSON."),
            new("--max-bytes", "<number>", "How much of the file to read. The default is 2 MB."),
            new("--fail-on", FailOn, "Exit with 3 if there is a match this severe, or worse."),
        ], Loose: "--file"),
        new("diff", "Compare two evidence files, written by scan as json.", DiffAsync,
        [
            new("--baseline", "<file>", "The earlier evidence."),
            new("--current", "<file>", "The later evidence."),
            new("--out", "<file>", "Where to write the differences. The default is the screen."),
            new("--fail-on", FailOn, "Exit with 3 if there is a new finding this severe, or worse."),
        ]),
        new("compliance-check", "Show the result for each Australian obligation.", ComplianceAsync,
        [
            Database, Workspace, JsonOrCsv,
            new("--framework", "<id>", "Only one framework, such as PSPF or ISM."),
            new("--fail-on-non-compliant", null, "Exit with 3 if any control has issues."),
            new("--fail-on-fail", null, "The same as --fail-on-non-compliant."),
            new("--min-readiness", "<0 to 100>", "Exit with 3 if readiness is lower than this."),
        ]),
        new("residency-check", "Show where sensitive data is held (Privacy Act, APP 8.1).", ResidencyAsync,
        [
            Database, Workspace, Everywhere, JsonOrCsv, Organisation,
            new("--fail-on-offshore", null, "Exit with 3 if any is outside the approved regions."),
            new("--fail-on-unverified", null, "Exit with 3 if the location of any is not known."),
        ]),
        new("ndb-check", "Show whether there may be a notifiable data breach (Privacy Act, Part IIIC).", BreachAsync,
        [
            Database, Workspace, JsonOrCsv, Organisation,
            new("--fail-on-eligible", null, "Exit with 3 if a breach needs to be assessed."),
        ]),
        new("irap-score", "Show how ready you are for an IRAP assessment.", IrapAsync,
        [
            Database, Workspace, Everywhere, JsonOrCsv, Organisation,
            new("--min-score", "<0 to 100>", "Exit with 3 if the score is lower than this."),
        ]),
        new("audit-verify", "Check that the audit log of a workspace has not been changed.", AuditAsync, [Database, Workspace]),
        new("db-check", "Check that the database, and every audit log in it, is intact.", DatabaseAsync, [Database], Loose: "--db"),
        new("pack-verify", "Check that an assessor pack has not been changed.", PackAsync, [new("--zip", "<file>", "The assessor pack."), Key], Loose: "--zip"),
        new("verify-signature", "Check that an evidence file has not been changed.", SignatureAsync, [new("--file", "<file>", "The evidence, or - for standard input."), Key], Loose: "--file"),
        new("policy-validate", "Check a policy before you use it.", PolicyAsync, [new("--policy", "<file>", "The policy, as JSON.")], Loose: "--policy"),
        new("healthcheck", "Ask a running server whether it is well.", HealthAsync, [new("--url", "<address>", "The default is this computer, on RIFFLE_PORT or 8787.")]),
        new("info", "Show the version, the connectors and the frameworks.", InfoAsync, []),
    ];

    /// <summary>Everything a server can be started with. It is read here, so that a mistyped option is refused there too.</summary>
    private static readonly Command Serve = new("serve", "Start the console and the API. This is the default.", static _ => Task.FromResult(NotDone),
    [
        new("--host", "<address>", "The address to listen on. The default is 127.0.0.1."),
        new("--port", "<number>", "The default is 8787."),
        new("--db", "<file>", "The database. The default is ./data/riffle.db."),
        new("--web-dist", "<folder>", "The built console."),
        new("--fixtures", "<folder>", "The folder of sample files."),
        new("--bootstrap-demo", null, "Fill an empty database with made-up sample data."),
    ]);

    public static async Task<int> RunAsync(string[] args, TextWriter output, TextWriter error, Func<Stream>? input = null)
    {
        var name = args[0].ToLowerInvariant();
        if (name is "help" or "--help" or "-h")
        {
            WriteHelp(output);
            return Done;
        }

        if (Commands.Append(Serve).FirstOrDefault(c => c.Name == name) is not { } command)
        {
            error.WriteLine($"There is no command '{args[0]}'.{Suggest(name, Commands.Append(Serve).Select(static c => c.Name))} Run 'help' to see them all.");
            return NotDone;
        }

        if (args.Skip(1).Any(static a => a is "--help" or "-h"))
        {
            WriteHelp(output, command);
            return Done;
        }

        try
        {
            return await command.Run(new Request(command, args[1..], output, error, input ?? Console.OpenStandardInput));
        }
        catch (Exception ex) when (ex is Refused or ArgumentException or IOException or UnauthorizedAccessException or InvalidDataException or ScanSourcesUnavailableException)
        {
            error.WriteLine(ex.Message);
        }
        catch (JsonException ex)
        {
            error.WriteLine($"That is not the JSON Riffle expects. {Words.JsonProblem(ex)}");
        }
        catch (SqliteException ex)
        {
            error.WriteLine($"The database could not be opened. {ex.Message}");
        }

        return NotDone;
    }

    /// <summary>The settings a server is started with. Returns null, having said why, if they are not right.</summary>
    public static RiffleServerOptions? ReadServerOptions(string[] args, RiffleServerOptions start, TextWriter error)
    {
        try
        {
            var asked = new Request(Serve, args, TextWriter.Null, error, static () => Stream.Null);
            return start with
            {
                Host = asked["--host"] ?? start.Host,
                Port = asked.Number("--port", 1, 65535) ?? start.Port,
                DbPath = asked["--db"] ?? start.DbPath,
                WebDistPath = asked["--web-dist"] is { } console ? RiffleServerOptions.ResolveWebDistPath(console) : start.WebDistPath,
                DemoFixturesPath = asked["--fixtures"] ?? start.DemoFixturesPath,
                AutoBootstrapDemo = asked.Has("--bootstrap-demo") || start.AutoBootstrapDemo,
            };
        }
        catch (Refused ex)
        {
            error.WriteLine(ex.Message);
            return null;
        }
    }

    // ─── Files ───────────────────────────────────────────────────────────────

    private static async Task<int> ScanAsync(Request asked)
    {
        var format = asked["--format"]?.ToLowerInvariant() ?? "json";
        var isPack = format == "assessor-pack";
        if (!ReportFormats().Contains(format)) throw new Refused($"There is no format '{format}'.{Suggest(format, ReportFormats())} Use {string.Join(", ", ReportFormats())}.");
        var outFile = asked["--out"];
        if (isPack && outFile is null) throw new Refused("An assessor pack is a ZIP file. Say where to write it, with --out <file>.");
        var threshold = asked.Severity("--fail-on");
        var organisation = asked["--org"] ?? RiffleDefaults.Organisation;

        using var signer = asked["--sign-with"] is { } key ? EvidenceSigner.Open(key, create: false, out _) : null;
        using var store = new InMemoryRiffleStore();
        using var pictures = TesseractReader.FromEnvironment();
        var engine = new RiffleEngine(store) { Signer = signer, Pictures = pictures };
        if (asked["--policy"] is not null) engine.SavePolicy(await asked.JsonAsync("--policy", RiffleJsonContext.Default.WorkspaceScanPolicy));

        var sources = 0;
        void Add(string option, string type, bool isFolder)
        {
            if (asked[option] is not { } given) return;
            var path = Path.GetFullPath(given);
            if (isFolder ? !Directory.Exists(path) : !File.Exists(path)) throw new Refused($"There is no {(isFolder ? "folder" : "file")} at {path}.");
            engine.CreateSource(new CreateSourceRequest(Path.GetFileName(Path.TrimEndingDirectorySeparator(path)), type, true, new SourceSettings(Mode: SourceModes.Live, RootPath: path)));
            sources++;
        }

        Add("--path", ConnectorTypes.LocalFs, isFolder: true);
        Add("--sqlite", ConnectorTypes.SqliteDb, isFolder: false);
        Add("--git", ConnectorTypes.GitRepo, isFolder: true);
        if (sources == 0) throw new Refused("Say what to scan, with --path, --git or --sqlite.");

        var result = await engine.RunScanAsync(new TriggerScanRequest(Incremental: false));
        if (outFile is null)
        {
            asked.Output.WriteLine(BuildReport(format, engine, result, organisation));
        }
        else
        {
            await File.WriteAllBytesAsync(outFile, isPack
                ? new AlignrEmbeddingAdapter(engine).BuildAssessorPackZip("default", organisation)
                : Encoding.UTF8.GetBytes(BuildReport(format, engine, result, organisation)));
            asked.Output.WriteLine($"Checked {Words.Count(result.Scan.AssetsScanned, "item")} and found {Words.Count(result.Findings.Count, "problem")}. Wrote {Path.GetFullPath(outFile)}.");
        }

        // Whatever could not be read must not pass for clean, so it is said whether or not a check was asked for.
        var missed = (result.Scan.SourceOutcomes ?? []).Where(static o => SourceCoverageStatuses.IsUnresolved(o.Status)).ToList();
        foreach (var outcome in missed)
        {
            asked.Error.WriteLine($"Not all of {outcome.SourceName} could be read. {outcome.ErrorMessage ?? string.Join(". ", outcome.Gaps.Take(3).Select(static g => g.Detail))}".TrimEnd('.') + ".");
        }

        if (result.Scan.AssetsNotInspected > 0) asked.Error.WriteLine($"{Words.Count(result.Scan.AssetsNotInspected, "item")} could not be inspected, such as pictures and files that need a password.");
        if (threshold is null) return Done;

        var found = result.Findings.Count(f => f.Status is FindingStatuses.Open or FindingStatuses.InReview && Severities.Rank(f.Severity) >= Severities.Rank(threshold));
        if (found > 0) return asked.Fail($"{Words.Count(found, "finding is", "findings are")} {AtLeast(threshold)}.");
        return missed.Any(static o => o.Status == SourceCoverageStatuses.Failed) ? NotDone : Done;
    }

    private static readonly Dictionary<string, Func<RiffleEngine, ScanExecutionResult, string, string>> Reports = new(StringComparer.Ordinal)
    {
        ["json"] = static (engine, scan, org) => EvidenceExporter.ExportJson(EvidenceExporter.BuildSignedEvidencePack(org, scan.Scan, scan.Assets, scan.Findings, scan.Compliance, scan.Graph, engine.Signer)),
        ["csv"] = static (engine, scan, _) => Spreadsheets.Findings(scan.Findings, engine.GetPolicy().SlaPolicy ?? FindingSlaPolicy.Default()),
        ["html"] = static (engine, scan, org) => ExecutiveReport.Build(
            org, scan.Scan, scan.Assets, scan.Findings, scan.Compliance, scan.Graph,
            audit: engine.GetAuditLog("default", 1),
            duplicateClusters: engine.GetDuplicateClusters(),
            entitlements: engine.GetEntitlementMatrix(),
            slaSummary: RiffleEngine.ComputeSlaSummary(scan.Findings, engine.GetPolicy()),
            activeSuppressions: engine.GetPolicy().Suppressions,
            ndbTriage: engine.GetNdbTriageReport("default", org),
            labellingAudit: engine.GetLabellingAudit("default", org),
            irapReadiness: engine.GetIrapReadinessReport("default", org),
            residencyAudit: engine.GetDataResidencyAudit("default", org)),
        ["board-brief-md"] = static (engine, scan, org) => BoardBrief.Build(
            org, scan.Scan, scan.Assets, scan.Findings, scan.Compliance, scan.Graph,
            RiffleEngine.ComputeSlaSummary(scan.Findings, engine.GetPolicy()), engine.GetNdbTriageReport("default", org), engine.GetAuditLog("default", 1),
            engine.GetLabellingAudit("default", org), engine.GetIrapReadinessReport("default", org), engine.GetDataResidencyAudit("default", org)),
        ["remediation-md"] = static (_, scan, org) => RemediationRunbook.RenderPlanMarkdown(RemediationRunbook.BuildConsolidatedPlan("default", org, scan.Scan.Id, scan.Findings)),
        ["sarif"] = static (_, scan, _) => SarifExporter.ExportFindingsSarif(scan.Findings, RiffleApiHost.ProductVersion),
        ["ndjson"] = static (engine, scan, _) => EvidenceExporter.ExportFindingsNdjson(scan.Findings, "default", engine.GetPolicy().SlaPolicy),
        ["inventory-csv"] = static (_, scan, _) => Spreadsheets.Items(scan.Assets),
        ["compliance-csv"] = static (_, scan, _) => Spreadsheets.Controls(scan.Compliance),
        ["labelling-csv"] = static (engine, _, org) => Spreadsheets.Labels(engine.GetLabellingAudit("default", org)),
        ["residency-csv"] = static (engine, _, org) => Spreadsheets.HeldOverseas(engine.GetDataResidencyAudit("default", org)),
        ["ndb-json"] = static (engine, _, org) => JsonSerializer.Serialize(engine.GetNdbTriageReport("default", org), RifflePrettyJsonContext.Default.NdbTriageReport),
        ["ndb-csv"] = static (engine, _, org) => Spreadsheets.BreachAssessment(engine.GetNdbTriageReport("default", org)),
        ["irap-json"] = static (engine, _, org) => JsonSerializer.Serialize(engine.GetIrapReadinessReport("default", org), RifflePrettyJsonContext.Default.IrapReadinessReport),
        ["irap-csv"] = static (engine, _, org) => Spreadsheets.IrapChecks(engine.GetIrapReadinessReport("default", org)),
        ["alignr-checks"] = static (engine, _, _) => JsonSerializer.Serialize(new AlignrEmbeddingAdapter(engine).BuildChecks(), RifflePrettyJsonContext.Default.AlignrChecksResponse),
    };

    private static List<string> ReportFormats() =>
    [
        "json", "csv", "html", "board-brief-md", "remediation-md", "sarif", "ndjson", "assessor-pack", "inventory-csv", "compliance-csv",
        "labelling-csv", "residency-csv", "ndb-json", "ndb-csv", "irap-json", "irap-csv", "alignr-checks",
    ];

    private static string BuildReport(string format, RiffleEngine engine, ScanExecutionResult result, string organisation) => Reports[format](engine, result, organisation);

    private static async Task<int> ClassifyAsync(Request asked)
    {
        var threshold = asked.Severity("--fail-on");
        var limit = asked.Number("--max-bytes", 4096, 16 * 1024 * 1024) ?? 2 * 1024 * 1024;
        var file = asked.Required("--file");
        var policy = asked["--policy"] is null ? null : await asked.JsonAsync("--policy", RiffleJsonContext.Default.WorkspaceScanPolicy);
        var name = Path.GetFileName(asked["--filename"] ?? (file == "-" ? "stdin.txt" : file));

        await using var stream = asked.Open("--file");
        var most = DocumentExtractor.SampleBytesFor(name, limit);
        using var pictures = TesseractReader.FromEnvironment();
        var ranged = stream is FileStream whole && RangedFile.Needs(name, whole.Length, most) ? OpenRanged(whole) : null;
        var parts = stream is FileStream text && LargeTextFile.Needs(name, text.Length, most) ? await LargeTextFile.ReadAsync((from, length) => Task.FromResult(ReadPart(text, from, length).ToArray()), text.Length, most) : null;
        var result = RiffleEngine.Classify(ranged is null && parts is null ? await ReadAsync(stream, most + 1) : default, name, policy ?? WorkspaceScanPolicy.Default(), limit, ranged, parts, pictures);

        asked.Write(result, RifflePrettyJsonContext.Default.ClassificationResult);
        if (!DocumentExtractor.CouldInspect(result.FormatInspected)) asked.Error.WriteLine($"{name} could not be inspected, so this does not mean that it is clean.");
        else if (result.Truncated) asked.Error.WriteLine($"{name} was not checked in full, so there may be more in it. Use --max-bytes to read more of a large file.");

        var found = threshold is null ? 0 : result.Hits.Count(h => Severities.Rank(h.Severity) >= Severities.Rank(threshold));
        return found == 0 ? Done : asked.Fail($"{Words.Count(found, "match is", "matches are")} {AtLeast(threshold!)}.");
    }

    private static async Task<int> DiffAsync(Request asked)
    {
        var threshold = asked.Severity("--fail-on");
        var diff = EvidenceExporter.DiffSignedEvidencePacks(
            await asked.JsonAsync("--baseline", RiffleJsonContext.Default.SignedEvidencePack), await asked.JsonAsync("--current", RiffleJsonContext.Default.SignedEvidencePack));
        if (asked["--out"] is { } outFile) await File.WriteAllTextAsync(outFile, JsonSerializer.Serialize(diff, RifflePrettyJsonContext.Default.EvidencePackDiffReport));
        else asked.Write(diff, RifflePrettyJsonContext.Default.EvidencePackDiffReport);

        var found = threshold is null ? 0 : diff.NewFindings.Count(f => Severities.Rank(f.Severity) >= Severities.Rank(threshold));
        return found == 0 ? Done : asked.Fail($"{Words.Count(found, "new finding is", "new findings are")} {AtLeast(threshold!)}.");
    }

    // ─── Results a server has kept ───────────────────────────────────────────

    private static Task<int> ComplianceAsync(Request asked)
    {
        using var kept = Kept.Open(asked);
        var lowest = asked.Number("--min-readiness", 0, 100);
        var failOnIssues = asked.Has("--fail-on-non-compliant") || asked.Has("--fail-on-fail");
        var summary = ComplianceEvaluator.FilterByFramework(kept.Engine.GetComplianceSummary(kept.Workspace), asked["--framework"]);
        asked.Write(summary, RifflePrettyJsonContext.Default.ComplianceSummary, Spreadsheets.Controls);
        if (failOnIssues || lowest is not null) kept.RequireScan();

        var issues = summary.Controls.Count(static c => c.Status == AssuranceStatuses.NonCompliant);
        if (failOnIssues && issues > 0) return asked.FailAsync($"{Words.Count(issues, "control has", "controls have")} issues in the workspace '{kept.Workspace}'.");
        return summary.OverallReadinessScore < lowest ? asked.FailAsync($"Readiness is {summary.OverallReadinessScore}% in the workspace '{kept.Workspace}', and {lowest}% was asked for.") : Task.FromResult(Done);
    }

    private static Task<int> ResidencyAsync(Request asked)
    {
        using var kept = Kept.Open(asked);
        var (failOnOffshore, failOnUnverified) = (asked.Has("--fail-on-offshore"), asked.Has("--fail-on-unverified"));
        var organisation = asked["--org"] ?? RiffleDefaults.Organisation;
        int offshore, unknown, unverified;
        if (asked.Has(Everywhere.Name))
        {
            var fleet = kept.Engine.GetFleetResidencySummary(organisation);
            asked.Write(fleet, RifflePrettyJsonContext.Default.FleetResidencySummaryResponse, Spreadsheets.WorkspacesLocation);
            (offshore, unknown, unverified) = (fleet.TotalOffshoreSensitiveAssets, fleet.TotalUnknownLocationSensitiveAssets, fleet.UnverifiedWorkspaces);
        }
        else
        {
            var audit = kept.Engine.GetDataResidencyAudit(kept.Workspace, organisation);
            asked.Write(audit, RifflePrettyJsonContext.Default.DataResidencyAuditResponse, Spreadsheets.HeldOverseas);
            (offshore, unknown, unverified) = (audit.OffshoreSensitiveAssets, audit.UnknownLocationSensitiveAssets, audit.ComplianceStatus is AssuranceStatuses.Unverified or AssuranceStatuses.NotAssessed ? 1 : 0);
            if (failOnOffshore || failOnUnverified) kept.RequireScan();
        }

        if (failOnOffshore && offshore > 0) return asked.FailAsync($"{Words.Count(offshore, "sensitive item is", "sensitive items are")} outside the approved regions.");
        if (failOnUnverified && unverified > 0) return asked.FailAsync($"The location of {Words.Count(unknown, "sensitive item")} is not known. Say where each source is hosted.");
        if (failOnOffshore && unknown > 0) asked.Error.WriteLine($"The location of {Words.Count(unknown, "sensitive item")} is not known, so this does not show that all of them are onshore. Use --fail-on-unverified to fail on that too.");
        return Task.FromResult(Done);
    }

    private static Task<int> BreachAsync(Request asked)
    {
        using var kept = Kept.Open(asked);
        var report = kept.Engine.GetNdbTriageReport(kept.Workspace, asked["--org"] ?? RiffleDefaults.Organisation);
        asked.Write(report, RifflePrettyJsonContext.Default.NdbTriageReport, Spreadsheets.BreachAssessment);
        if (!asked.Has("--fail-on-eligible")) return Task.FromResult(Done);
        kept.RequireScan();
        return report.LikelyEligibleDataBreach || report.RiskTier is "likely-eligible" or "expedited-assessment"
            ? asked.FailAsync($"A breach needs to be assessed in the workspace '{kept.Workspace}'. {Words.Count(report.ExposedPersonalInfoAssets, "item")} with personal information {(report.ExposedPersonalInfoAssets == 1 ? "is" : "are")} exposed.")
            : Task.FromResult(Done);
    }

    private static Task<int> IrapAsync(Request asked)
    {
        using var kept = Kept.Open(asked);
        var lowest = asked.Number("--min-score", 0, 100);
        var organisation = asked["--org"] ?? RiffleDefaults.Organisation;
        if (asked.Has(Everywhere.Name))
        {
            var fleet = kept.Engine.GetFleetIrapSummary(organisation);
            asked.Write(fleet, RifflePrettyJsonContext.Default.FleetIrapSummaryResponse, Spreadsheets.WorkspacesIrap);
            return fleet.AverageIrapScore < lowest
                ? asked.FailAsync($"The average score is {fleet.AverageIrapScore}, and {lowest} was asked for. The lowest is in the workspace '{fleet.LowestScoringWorkspaceId}'.")
                : Task.FromResult(Done);
        }

        var report = kept.Engine.GetIrapReadinessReport(kept.Workspace, organisation);
        asked.Write(report, RifflePrettyJsonContext.Default.IrapReadinessReport, Spreadsheets.IrapChecks);
        if (lowest is not null) kept.RequireScan();
        return report.OverallScore < lowest ? asked.FailAsync($"The score is {report.OverallScore} in the workspace '{kept.Workspace}', and {lowest} was asked for.") : Task.FromResult(Done);
    }

    // ─── Whether something has been changed ──────────────────────────────────

    private static Task<int> AuditAsync(Request asked)
    {
        using var kept = Kept.Open(asked);
        var log = new AuditLogResponse(kept.Workspace, kept.Store.VerifyAuditChain(kept.Workspace), kept.Store.CountAuditEvents(kept.Workspace), kept.Store.ListAuditEvents(kept.Workspace, 500));
        asked.Write(log, RifflePrettyJsonContext.Default.AuditLogResponse);
        return Task.FromResult(log.ChainVerified ? Done : asked.NotIntact($"The audit log of the workspace '{kept.Workspace}' has been changed or is damaged."));
    }

    private static Task<int> DatabaseAsync(Request asked)
    {
        using var kept = Kept.Open(asked);
        var logs = kept.Store.ListWorkspaces().Select(ws => new DbCheckWorkspaceStatus(ws, kept.Store.VerifyAuditChain(ws), kept.Store.CountAuditEvents(ws))).ToList();
        var isSound = kept.Store.CheckIntegrity();
        var broken = logs.Where(static l => !l.AuditChainVerified).Select(static l => l.WorkspaceId).ToList();
        asked.Write(new DbCheckReport(
            Ok: isSound && broken.Count == 0, DatabasePath: kept.Path, SqliteIntegrityOk: isSound, AllAuditChainsVerified: broken.Count == 0,
            WorkspacesChecked: logs.Count, Workspaces: logs, CheckedAt: DateTimeOffset.UtcNow.ToString("O")), RifflePrettyJsonContext.Default.DbCheckReport);
        if (!isSound) return Task.FromResult(asked.NotIntact("The database is damaged. Restore a backup."));
        return Task.FromResult(broken.Count == 0 ? Done : asked.NotIntact($"The audit log has been changed or is damaged in {string.Join(", ", broken)}."));
    }

    private static async Task<int> PackAsync(Request asked)
    {
        await using var stream = asked.Open("--zip");
        var result = AssessorPackVerifier.Verify(stream, asked[Key.Name]);
        asked.Write(result, RifflePrettyJsonContext.Default.AssessorPackVerificationResult);
        return result.Valid ? SignedAsAsked(asked, result.Signature, result.SignedBy) : asked.NotIntact($"The assessor pack has been changed or is damaged. {string.Join(" ", result.Errors.Take(3))}");
    }

    private static async Task<int> SignatureAsync(Request asked)
    {
        await using var stream = asked.Open("--file");
        var result = EvidenceFile.Verify(await ReadAsync(stream, int.MaxValue), asked[Key.Name]);
        asked.Write(result, RifflePrettyJsonContext.Default.EvidenceSignatureVerificationResult);
        return result.Valid ? SignedAsAsked(asked, result.Signature, result.SignedBy) : asked.NotIntact($"The evidence cannot be relied on. {result.Error}");
    }

    /// <summary>Anyone can sign with a key of their own, so who signed only matters once it is compared with a known key.</summary>
    private static int SignedAsAsked(Request asked, string state, string? signedBy)
    {
        if (asked[Key.Name] is null)
        {
            asked.Error.WriteLine(state == SignatureStates.Unsigned
                ? "It is not signed, so nothing shows who made it."
                : $"It is signed with the key {signedBy}. Compare that with the one you were given, or use --key.");
            return Done;
        }

        return state == SignatureStates.Trusted ? Done : asked.NotIntact(state == SignatureStates.Unsigned ? "It is not signed." : $"It is signed with another key, {signedBy}.");
    }

    private static async Task<int> PolicyAsync(Request asked)
    {
        var path = Path.GetFullPath(asked.Required("--policy"));
        PolicyValidationResult result;
        try
        {
            result = RiffleEngine.ValidatePolicyDocument(await asked.JsonAsync("--policy", RiffleJsonContext.Default.WorkspaceScanPolicy), path);
        }
        catch (JsonException ex)
        {
            result = new PolicyValidationResult(false, path, 0, 0, 0, [$"The file is not a policy. {Words.JsonProblem(ex)}"], []);
        }

        asked.Write(result, RifflePrettyJsonContext.Default.PolicyValidationResult);
        return result.Valid ? Done : asked.NotIntact($"The policy cannot be used. {Words.Count(result.Errors.Count, "problem")} found.");
    }

    // ─── The server and this build ───────────────────────────────────────────

    private static async Task<int> HealthAsync(Request asked)
    {
        var address = asked["--url"] ?? $"http://127.0.0.1:{Environment.GetEnvironmentVariable("RIFFLE_PORT") ?? "8787"}/api/v1/health";
        try
        {
            using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(5) };
            using var answer = await client.GetAsync(address);
            if (answer.IsSuccessStatusCode) return Done;
            asked.Error.WriteLine($"The server answered HTTP {(int)answer.StatusCode}.");
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or InvalidOperationException or UriFormatException)
        {
            asked.Error.WriteLine($"Nothing answered at {address}.");
        }

        return NotDone;
    }

    private static Task<int> InfoAsync(Request asked)
    {
        asked.Write(new CliRuntimeInfo(
            Product: "Riffle",
            Version: RiffleApiHost.ProductVersion,
            Runtime: RuntimeInformation.FrameworkDescription,
            OsArchitecture: $"{RuntimeInformation.OSDescription.Trim()} ({RuntimeInformation.ProcessArchitecture})",
            NativeAotCompiled: !RuntimeFeature.IsDynamicCodeSupported,
            RegisteredConnectors: new ConnectorRegistry().SupportedTypes.Order(StringComparer.Ordinal).ToList(),
            ComplianceFrameworks: ComplianceCatalogue.Controls.Select(static c => c.Framework).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList(),
            ComplianceControlsCount: ComplianceCatalogue.Controls.Count,
            Sovereignty: new SovereigntyPosture(true, false, false, RiffleDefaults.HostedOn)), RifflePrettyJsonContext.Default.CliRuntimeInfo);
        return Task.FromResult(Done);
    }

    // ─── Helpers ─────────────────────────────────────────────────────────────

    private static string AtLeast(string severity) => severity == Severities.Critical ? "critical" : $"{severity} or worse";

    /// <summary>A large file that is read a piece at a time, or null when it is not one that Riffle can read that way.</summary>
    private static RangedFile? OpenRanged(FileStream file) =>
        RangedFile.CanRead(ReadPart(file, 0, RangedFile.Start).Span) ? new RangedFile(file.Length, (from, length) => ReadPart(file, from, length)) : null;

    private static ReadOnlyMemory<byte> ReadPart(FileStream file, long from, int length)
    {
        var part = new byte[length];
        return part.AsMemory(0, RandomAccess.Read(file.SafeFileHandle, part, from));
    }

    private static async Task<byte[]> ReadAsync(Stream stream, int limit)
    {
        using var kept = new MemoryStream();
        var buffer = new byte[16 * 1024];
        while (kept.Length < limit && await stream.ReadAsync(buffer.AsMemory(0, (int)Math.Min(buffer.Length, limit - kept.Length))) is > 0 and var read) kept.Write(buffer, 0, read);
        return kept.ToArray();
    }

    /// <summary>" Did you mean 'scan'?" when something close was typed.</summary>
    private static string Suggest(string typed, IEnumerable<string> known)
    {
        var (nearest, distance) = known.Select(k => (Name: k, Distance: Distance(typed, k))).MinBy(static k => k.Distance);
        return distance <= Math.Max(2, typed.Length / 3) ? $" Did you mean '{nearest}'?" : string.Empty;

        static int Distance(string a, string b)
        {
            var row = Enumerable.Range(0, b.Length + 1).ToArray();
            for (var i = 1; i <= a.Length; i++)
            {
                var diagonal = row[0];
                row[0] = i;
                for (var j = 1; j <= b.Length; j++) (row[j], diagonal) = (Math.Min(Math.Min(row[j], row[j - 1]) + 1, diagonal + (a[i - 1] == b[j - 1] ? 0 : 1)), row[j]);
            }

            return row[^1];
        }
    }

    private static void WriteHelp(TextWriter output)
    {
        var width = Commands.Max(static c => c.Name.Length) + 2;
        output.WriteLine("Riffle finds sensitive Australian data, and shows who can reach it.");
        output.WriteLine();
        output.WriteLine("Usage: Riffle.Server <command> [options]");
        output.WriteLine();
        foreach (var command in Commands.Prepend(Serve)) output.WriteLine($"  {command.Name.PadRight(width)}{command.Does}");
        output.WriteLine();
        output.WriteLine("Run 'Riffle.Server <command> --help' to see its options.");
        output.WriteLine();
        output.WriteLine("Exit codes: 0 done, 1 could not be done, 2 changed or not valid, 3 the check failed.");
    }

    private static void WriteHelp(TextWriter output, Command command)
    {
        output.WriteLine(command.Does);
        output.WriteLine();
        output.WriteLine($"Usage: Riffle.Server {command.Name}{(command.Options.Length > 0 ? " [options]" : string.Empty)}");
        if (command.Options.Length == 0) return;
        output.WriteLine();
        foreach (var option in command.Options)
        {
            output.WriteLine($"  {option.Name}{(option.Value is null ? string.Empty : $" {option.Value}")}");
            output.WriteLine($"      {option.Does}");
        }
    }

    /// <param name="Value">What to give it, or null for one that is only switched on.</param>
    private sealed record Option(string Name, string? Value, string Does);

    /// <param name="Loose">The option that a word on its own is taken for.</param>
    private sealed record Command(string Name, string Does, Func<Request, Task<int>> Run, Option[] Options, string? Loose = null);

    /// <summary>Something was asked for that cannot be done. The message is for the person who typed it.</summary>
    private sealed class Refused(string message) : Exception(message);

    /// <summary>What was typed, and where to answer. An option the command does not have is refused, so that none is ignored.</summary>
    private sealed class Request
    {
        private readonly Dictionary<string, string> _given = new(StringComparer.Ordinal);
        private readonly Func<Stream> _input;

        public Request(Command command, string[] args, TextWriter output, TextWriter error, Func<Stream> input)
        {
            (Output, Error, _input) = (output, error, input);
            for (var i = 0; i < args.Length; i++)
            {
                var (name, value) = args[i].StartsWith("--", StringComparison.Ordinal) && args[i].IndexOf('=') is > 0 and var at ? (args[i][..at], args[i][(at + 1)..]) : (args[i], null);
                if ((!name.StartsWith('-') || name == "-") && command.Loose is { } loose) (name, value) = (loose, name);
                if (command.Options.FirstOrDefault(o => o.Name == name) is not { } option)
                {
                    throw new Refused($"{command.Name} has no option '{name}'.{Suggest(name, command.Options.Select(static o => o.Name))} Run '{command.Name} --help' to see them.");
                }

                if (option.Value is null)
                {
                    if (value is not null) throw new Refused($"{name} takes no value.");
                    _given[name] = string.Empty;
                    continue;
                }

                value ??= i + 1 < args.Length && (args[i + 1] == "-" || !args[i + 1].StartsWith("--", StringComparison.Ordinal)) ? args[++i] : throw new Refused($"{name} needs a value: {option.Value}.");
                if (string.IsNullOrWhiteSpace(value)) throw new Refused($"{name} needs a value: {option.Value}.");
                if (!_given.TryAdd(name, value)) throw new Refused($"{name} was given twice.");
            }
        }

        public TextWriter Output { get; }

        public TextWriter Error { get; }

        public string? this[string option] => _given.GetValueOrDefault(option);

        public bool Has(string option) => _given.ContainsKey(option);

        public string Required(string option) => this[option] ?? throw new Refused($"Say which file, with {option} <file>.");

        public int? Number(string option, int lowest, int highest) => this[option] is not { } given ? null
            : int.TryParse(given, out var number) && number >= lowest && number <= highest ? number
            : throw new Refused($"{option} must be a whole number from {lowest} to {highest}.");

        public string? Severity(string option) => this[option]?.ToLowerInvariant() is not { } given ? null
            : Severities.Rank(given) > 0 ? given
            : throw new Refused($"{option} must be critical, high, medium or low.");

        public Stream Open(string option)
        {
            var path = Required(option);
            if (path == "-") return _input();
            return File.Exists(path) ? File.OpenRead(path) : throw new Refused($"There is no file at {Path.GetFullPath(path)}.");
        }

        public async Task<T> JsonAsync<T>(string option, JsonTypeInfo<T> type)
        {
            await using var stream = Open(option);
            return await JsonSerializer.DeserializeAsync(stream, type) ?? throw new Refused($"{Required(option)} is empty.");
        }

        /// <summary>Writes a result as JSON, or as CSV if that was asked for and there is such a form.</summary>
        public void Write<T>(T result, JsonTypeInfo<T> type, Func<T, string>? csv = null)
        {
            var format = this[JsonOrCsv.Name]?.ToLowerInvariant() ?? "json";
            if (format != "json" && (format != "csv" || csv is null)) throw new Refused("--format must be json or csv.");
            Output.WriteLine(format == "csv" ? csv!(result) : JsonSerializer.Serialize(result, type));
        }

        public int Fail(string why)
        {
            Error.WriteLine($"Failed: {why}");
            return CheckFailed;
        }

        public Task<int> FailAsync(string why) => Task.FromResult(Fail(why));

        public int NotIntact(string why)
        {
            Error.WriteLine(why);
            return Cli.NotIntact;
        }
    }

    /// <summary>The results a server has kept, for one workspace that is known to exist.</summary>
    private sealed class Kept : IDisposable
    {
        private Kept(string path, string workspace)
        {
            (Path, Workspace) = (path, workspace);
            Store = new SqliteRiffleStore(path);
            Engine = new RiffleEngine(Store);
        }

        public string Path { get; }

        public string Workspace { get; }

        public SqliteRiffleStore Store { get; }

        public RiffleEngine Engine { get; }

        public static Kept Open(Request asked)
        {
            var path = System.IO.Path.GetFullPath(asked[Database.Name] ?? Environment.GetEnvironmentVariable("RIFFLE_DB_PATH") ?? "./data/riffle.db");
            if (!File.Exists(path)) throw new Refused($"There is no database at {path}. Say where it is, with --db <file>.");
            if (asked.Has(Everywhere.Name) && asked.Has(Cli.Workspace.Name)) throw new Refused("Use --workspace or --all-workspaces, and not both.");
            var kept = new Kept(path, asked[Cli.Workspace.Name] ?? "default");
            if (kept.Store.ListWorkspaces() is var known && known.Contains(kept.Workspace)) return kept;
            kept.Dispose();
            throw new Refused($"There is no workspace '{kept.Workspace}'.{Suggest(kept.Workspace, known)} This database has {string.Join(", ", known.Take(20))}.");
        }

        /// <summary>A check of a workspace that was never scanned would pass without having looked at anything.</summary>
        public void RequireScan()
        {
            if (Engine.GetLatestScan(Workspace) is null) throw new Refused($"No scan has finished in the workspace '{Workspace}', so there is nothing to check.");
        }

        public void Dispose() => Store.Dispose();
    }
}
