using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Schema;
using System.Text.Json.Serialization.Metadata;
using System.Text.RegularExpressions;
using Riffle.Core.Models;
using Riffle.Core.Serialization;
using Riffle.Engine;

namespace Riffle.Server;

/// <summary>
/// Describes the API for programs that use it. What each request takes and returns comes from the types
/// themselves, so the description cannot fall behind them.
/// </summary>
public static partial class OpenApiSpecBuilder
{
    private static readonly RiffleJsonContext Json = RiffleJsonContext.Default;

    private static readonly string[] Severity = [Severities.Critical, Severities.High, Severities.Medium, Severities.Low];
    private static readonly Query Connector = new("connectorType", "Only sources of this kind, such as aws-s3.");
    private static readonly Query Organisation = new("org", "The name to show in the result.");
    private static readonly Query JsonOrCsv = new("format", "The default is json.", Choices: ["json", "csv"]);
    private static readonly Query Inline = new("inline", "Shows the file in a browser instead of downloading it.", "boolean");
    private static readonly Query Offset = new("offset", "How many to leave out from the start.", "integer");
    private static readonly Query Descending = new("sortDir", "The default is desc.", Choices: ["asc", "desc"]);

    private const string Csv = "text/csv";
    private const string Zip = "application/zip";

    internal static readonly Operation[] Operations =
    [
        // Overview
        new("get", "/api/v1/dashboard", "Overview", "The figures on the overview", "The posture score, what was found, how it is exposed, and what to do first.", Json.DashboardSummary),
        new("get", "/api/v1/analytics/posture", "Overview", "What was found, by kind", "Counts by kind of data, source, file type and exposure.", Json.PostureAnalyticsResponse),
        new("get", "/api/v1/analytics/trends", "Overview", "How the figures have changed", "The posture score and counts from each scan, oldest first.", Json.PostureTrendsResponse, Queries: [Limit("scans")]),

        // Sources
        new("get", "/api/v1/sources", "Sources", "List the sources", "Settings hold the names of variables, and never a secret.", Json.SourcesListResponse),
        new("post", "/api/v1/sources", "Sources", "Add a source", "docs/CONNECTORS.md lists the settings each kind of source takes, and the access it needs.", Json.DataSourceConfig, Json.CreateSourceRequest, Status: 201),
        new("patch", "/api/v1/sources/{id}", "Sources", "Change a source", "A field that is left out keeps its value.", Json.DataSourceConfig, Json.UpdateSourceRequest),
        new("delete", "/api/v1/sources/{id}", "Sources", "Remove a source", "Riffle forgets it. The source itself is not touched.", Json.DeleteResponse),
        new("post", "/api/v1/sources/{id}/test", "Sources", "Test a source", "Asks for the list a scan starts with, and changes nothing.", Json.ConnectorTestResult),

        // Scans
        new("get", "/api/v1/scans", "Scans", "List recent scans", "The newest 25, and what each could and could not see.", Json.ScansListResponse),
        new("post", "/api/v1/scans", "Scans", "Start a scan", "Waits for the result, unless wait=false. The scan goes on if the caller disconnects.", Json.TriggerScanResponse, Json.TriggerScanRequest, [new("wait", "With false, answers 202 at once. Follow it at /api/v1/scans/progress.", "boolean")], BodyIsOptional: true),
        new("get", "/api/v1/scans/progress", "Scans", "Follow a scan", "How many sources and items are done, or that nothing is running.", Json.ScanProgressResponse),
        new("post", "/api/v1/scans/cancel", "Scans", "Stop a scan", "The results of the last finished scan stay as they were.", Json.ScanProgressResponse, Status: 202),
        new("get", "/api/v1/scans/{id}/diff", "Scans", "Compare two scans", "What is new, what is gone, and whose access has changed.", Json.ScanDiffReport, Queries: [new("against", "The scan to compare with. The default is the one before."), Limit("items of each kind")]),
        new("post", "/api/v1/scans/prune", "Scans", "Remove old scans", "Keeps the latest, as many as the policy says unless retainLastN is given.", Json.PruneScansResponse, Json.PruneScansRequest, BodyIsOptional: true),

        // Findings
        new("get", "/api/v1/findings", "Findings", "Search the findings", "One page at a time. Samples are masked.", Json.FindingsListResponse, Queries: [.. FindingFilters(), Offset, Limit("findings")]),
        new("get", "/api/v1/findings/ids", "Findings", "The ID of every finding that matches", "For a change to all of them at once.", Json.FindingIdsResponse, Queries: FindingFilters()),
        new("get", "/api/v1/findings/{id}", "Findings", "One finding", "Says too if the latest scan could not see its item again.", Json.FindingDetailResponse),
        new("patch", "/api/v1/findings/{id}", "Findings", "Change a finding", "Sets its status, owner or notes. To accept a risk, give a reason in notes and an end date in acceptedUntil.", Json.FindingRecord, Json.UpdateFindingRequest),
        new("post", "/api/v1/findings/bulk-triage", "Findings", "Change several findings", "Gives the same status, owner and notes to each.", Json.BulkTriageResponse, Json.BulkTriageRequest),
        new("post", "/api/v1/findings/{id}/suppress", "Findings", "Ignore a finding until a date", "Adds an ignore rule to the policy. The finding opens again when the rule ends.", Json.SuppressFindingResponse, Json.SuppressFindingRequest),
        new("get", "/api/v1/findings/{id}/history", "Findings", "What has happened to a finding", "Its entries in the audit log.", Json.FindingHistoryResponse),
        new("get", "/api/v1/findings/{id}/remediation", "Findings", "How to fix a finding", "Steps and commands for the kind of source it is in. Riffle runs none of them.", Json.RemediationPlaybook),
        new("get", "/api/v1/findings/{id}/ticket-draft", "Findings", "A ticket for a finding", "Ready to paste into a work tracker. Samples are masked.", Json.FindingTicketDraftResponse, Queries: [new("format", "The default is jira.", Choices: ["jira", "servicenow", "generic"])]),
        new("get", "/api/v1/findings/sla-breaches", "Findings", "Findings that are overdue or due soon", "By the times the policy sets, most urgent first.", Json.FindingSlaEscalationDigestResponse, Queries: [new("dueWithinDays", "How many days counts as soon. The default is 7.", "integer"), Connector, Limit("findings of each kind")]),
        new("get", "/api/v1/remediation/plan", "Findings", "The fix list", "What to do, in order, with steps that several findings share listed once.", Json.RemediationPlanResponse, Queries: [new("format", "The default is json.", Choices: ["json", "markdown"]), new("severity", "Only this severity.", Choices: Severity), Connector, Inline, Limit("steps", "The markdown has every step.")], AlsoReturns: "text/markdown"),

        // Data
        new("get", "/api/v1/assets", "Data", "Search the items", "Items from the latest scan, one page at a time.", Json.AssetsListResponse, Queries:
        [
            Search(), Connector, new("sensitiveOnly", "Only items that hold sensitive data.", "boolean"), new("orUnread", "With sensitiveOnly, keeps items that could not be read, because they might be sensitive.", "boolean"),
            new("exposedOnly", "Only sensitive items that too many people can reach.", "boolean"), new("shadowOnly", "Only copies and data out of place.", "boolean"),
            new("sortBy", "The default is riskScore.", Choices: ["riskScore", "name", "sizeBytes", "lastModifiedAt", "repositoryName"]), Descending, Offset, Limit("items"),
        ]),
        new("get", "/api/v1/assets/{id}", "Data", "One item", "What it holds, who can reach it, its findings and its copies.", Json.AssetDetailResponse, Queries: [Limit("people and copies")]),
        new("get", "/api/v1/assets/{id}/label-recommendation", "Data", "The label an item should have", "Compares its protective marking and content with the label it has.", Json.AssetLabelRecommendation),
        new("get", "/api/v1/shadow/duplicates", "Data", "Copies of sensitive files", "Sensitive files with the same content in more than one place, one page at a time.", Json.CopiesListResponse, Queries:
        [
            Search(), Connector, new("exposedOnly", "Only files with a copy that too many people can reach.", "boolean"), Offset, Limit("files"),
        ]),

        // Access
        new("get", "/api/v1/graph", "Access", "The access map", "The riskiest part of who can reach what, limited in size. Use the export for all of it.", Json.BlastRadiusGraph),
        new("get", "/api/v1/graph/access", "Access", "Search who can reach what", "Counts every match and lists the first of them.", Json.AccessSearchResponse, Queries: [new("q", "A person, group, item, source or kind of data."), Scope(), Limit("matches")]),
        new("get", "/api/v1/graph/identities/{id}", "Access", "What one person or group can reach", "The riskiest sensitive items, and the way to each.", Json.IdentityDetailResponse, Queries: [Limit("items and findings")]),
        new("get", "/api/v1/graph/export", "Access", "Export who can reach what", "One row for each person or group and each item.", Json.EntitlementMatrixExport, Queries: [new("format", "The default is csv.", Choices: ["csv", "json"]), Scope(), Connector], AlsoReturns: Csv),

        // Compliance
        new("get", "/api/v1/compliance", "Compliance", "The result for each obligation", "Only the frameworks the policy asks for.", Json.ComplianceSummary, Queries: [Limit("finding IDs for each obligation")]),
        new("get", "/api/v1/compliance/controls/{controlId}", "Compliance", "One obligation", "Its result, the findings that bear on it, and how to fix them.", Json.ComplianceControlDrilldownResponse, Queries: [Limit("findings")]),
        new("get", "/api/v1/compliance/ndb-triage", "Compliance", "Could this be a notifiable data breach?", "Helps with an assessment under Part IIIC of the Privacy Act 1988. It does not make one.", Json.NdbTriageReport, Queries: [Organisation]),
        new("get", "/api/v1/compliance/labelling-audit", "Compliance", "Whether labels match the content", "Items with no label, or one that is too low or too high.", Json.LabellingAuditResponse, Queries: [JsonOrCsv, Connector, Organisation, Limit("items", "The CSV has every item.")], AlsoReturns: Csv),
        new("get", "/api/v1/compliance/residency-audit", "Compliance", "Where sensitive data is held", "Items inside and outside the approved regions, and those whose location is not known (Privacy Act, APP 8.1).", Json.DataResidencyAuditResponse, Queries: [JsonOrCsv, Connector, Organisation, Limit("items", "The CSV has every item.")], AlsoReturns: Csv),
        new("get", "/api/v1/compliance/irap-readiness", "Compliance", "Preparing for an IRAP assessment", "Ten checks. Only an IRAP assessor can assess a system.", Json.IrapReadinessReport, Queries: [Organisation]),

        // Reports
        new("get", "/api/v1/reports/export", "Reports", "Export a report", "The formats are described in the console, under Compliance and reports.", Queries:
        [
            new("format", "The default is json, which is signed evidence.", Choices: [.. RiffleApiHost.ReportNames.Keys]),
            new("severity", "Only findings of this severity.", Choices: Severity), new("status", "Only findings with this status."), Connector, Inline,
        ], AlsoReturns: "application/octet-stream"),
        new("get", "/api/v1/evidence/key", "Reports", "The key that signs evidence", "Give the fingerprint to an assessor by another route than the evidence.", Json.EvidenceKeyResponse),
        new("post", "/api/v1/reports/verify-signature", "Reports", "Check an evidence file", "Says whether it has been changed, whether it is signed, and with which key.", Json.EvidenceSignatureVerificationResult, Json.SignedEvidencePack),
        new("get", "/api/v1/alignr/assessor-pack", "Reports", "Export an assessor pack", "Every report in one signed ZIP file.", AlsoReturns: Zip),
        new("post", "/api/v1/alignr/assessor-pack/verify", "Reports", "Check an assessor pack", "Says whether any file has been changed, added or removed, and who signed it.", Json.AssessorPackVerificationResult, BodyIsZip: true),

        // Policy
        new("get", "/api/v1/policy", "Policy", "Read the policy", "Rules, exceptions, times to fix findings, approved regions and alerts.", Json.WorkspaceScanPolicy),
        new("put", "/api/v1/policy", "Policy", "Replace the policy", "A policy that could not be applied as written is refused.", Json.WorkspaceScanPolicy, Json.WorkspaceScanPolicy),
        new("post", "/api/v1/policy/dry-run", "Policy", "Try a policy", "Says what it would change in the current findings, and changes nothing.", Json.PolicyDryRunResult, Json.WorkspaceScanPolicy),
        new("get", "/api/v1/policy/presets", "Policy", "List the presets", "A starting point for each of eight Australian sectors.", Json.PolicyPresetsResponse),
        new("post", "/api/v1/policy/apply-preset", "Policy", "Apply a preset", "Keeps your own rules, exceptions and alerts unless you say otherwise.", Json.ApplyPolicyPresetResponse, Json.ApplyPolicyPresetRequest),
        new("post", "/api/v1/policy/webhook/test", "Policy", "Send a test alert", "Goes to the address in the policy, and holds no findings.", Json.WebhookDispatchResult),
        new("post", "/api/v1/classify/preview", "Policy", "Try some text", "Says what the policy finds in up to 256 KB of text. Nothing is stored.", Json.ClassificationResult, Json.ClassifyPreviewRequest),

        // Audit log
        new("get", "/api/v1/audit", "Audit log", "Read the audit log", "Newest first, and whether every entry is intact.", Json.AuditLogResponse, Queries: [new("kind", "Only entries of this kind, such as scan, source, finding or policy."), Limit("entries")]),
        new("get", "/api/v1/audit/export", "Audit log", "Export the audit log", "Each entry with its hash.", Json.AuditLogResponse, Queries: [new("format", "The default is csv.", Choices: ["csv", "json"]), Limit("entries")], AlsoReturns: Csv),

        // Workspaces
        new("get", "/api/v1/workspaces", "Workspaces", "List the workspaces", "Each has its own sources, findings, policy and audit log.", Json.WorkspacesListResponse),
        new("delete", "/api/v1/workspaces/{id}", "Workspaces", "Delete a workspace", "Removes everything in it, its audit log included. The default workspace cannot be deleted.", Json.WorkspacePurgeResponse),
        new("get", "/api/v1/workspace/config-bundle", "Workspaces", "Export the settings", "The policy and the sources, with no secrets.", Json.WorkspaceConfigBundle, Queries: [new("download", "Sends it as a file.", "boolean")]),
        new("post", "/api/v1/workspace/config-bundle", "Workspaces", "Import settings", "Replaces the policy, and adds or changes sources by name.", Json.WorkspaceConfigImportResult, Json.WorkspaceConfigBundle),
        new("get", "/api/v1/fleet/summary", "Workspaces", "Every workspace at a glance", "Scores, findings and possible breaches in each, with no personal information.", Json.FleetExecutiveSummaryResponse, Queries: [JsonOrCsv, Inline], AlsoReturns: Csv),
        new("get", "/api/v1/fleet/irap-summary", "Workspaces", "IRAP readiness in every workspace", "The score for each.", Json.FleetIrapSummaryResponse, Queries: [JsonOrCsv, Inline], AlsoReturns: Csv),
        new("get", "/api/v1/fleet/residency-summary", "Workspaces", "Where every workspace holds its data", "Items inside and outside the approved regions in each.", Json.FleetResidencySummaryResponse, Queries: [JsonOrCsv, Inline], AlsoReturns: Csv),

        // Compliance platform
        new("get", "/api/v1/alignr/checks", "Compliance platform", "Results as checks", "A control passes only if every source was fully checked.", Json.AlignrChecksResponse),
        new("get", "/api/v1/alignr/snapshot", "Compliance platform", "Everything at once", "Totals, controls, checks and who can reach the most, with no personal information.", Json.AlignrWorkspaceSnapshot),

        // Server
        new("get", "/api/v1/health", "Server", "Whether the server is well", "Needs no key.", Json.HealthResponse, IsOpen: true),
        new("get", "/api/v1/openapi.json", "Server", "This description", "Needs no key.", IsOpen: true),
        new("get", "/api/v1/session", "Server", "Who is signed in to the console", "Needs no key.", Json.SessionResponse, IsOpen: true),
        new("post", "/api/v1/session", "Server", "Sign in to the console", "Swaps a key for a cookie that scripts cannot read. Programs should send the key with each request instead.", Json.SessionResponse, Json.SignInRequest, IsOpen: true),
        new("delete", "/api/v1/session", "Server", "Sign out of the console", "Ends the session.", Json.SessionResponse, IsOpen: true),
        new("get", "/api/v1/metrics", "Server", "Figures for Prometheus", "Numbers only.", AlsoReturns: "text/plain"),
        new("get", "/api/v1/system/diagnostics", "Server", "About this server", "Its version, limits, memory and database.", Json.SystemDiagnosticsResponse),
        new("post", "/api/v1/system/wal-checkpoint", "Server", "Tidy the database", "Writes waiting changes into the main file, so that it can be backed up by copying.", Json.WalCheckpointResponse),
        new("get", "/api/v1/scheduler/status", "Server", "When scans run", "How often, and what is running now.", Json.SchedulerStatusResponse),
        new("post", "/api/v1/demo/bootstrap", "Server", "Add the sample data", "Made-up sources and findings, to look around with.", Json.BootstrapResponse),
    ];

    public static string BuildJson(string productVersion)
    {
        var schemas = new Dictionary<string, (JsonTypeInfo Type, JsonNode? Schema)>(StringComparer.Ordinal);
        var paths = new JsonObject();
        foreach (var group in Operations.GroupBy(static o => o.Path, StringComparer.Ordinal))
        {
            var path = new JsonObject();
            foreach (var operation in group) path[operation.Method] = Describe(operation, schemas);
            paths[group.Key] = path;
        }

        // A type can hold others that no request names, so this goes on until none is left.
        while (schemas.FirstOrDefault(static s => s.Value.Schema is null) is { Key: not null } next)
        {
            schemas[next.Key] = (next.Value.Type, WithoutNullsRequired(JsonSchemaExporter.GetJsonSchemaAsNode(next.Value.Type, new JsonSchemaExporterOptions
            {
                TreatNullObliviousAsNonNullable = true,
                TransformSchemaNode = (context, schema) => context.Path.Length > 0 && context.TypeInfo.Kind == JsonTypeInfoKind.Object ? Refer(context.TypeInfo, schemas, MayBeNull(schema)) : schema,
            })));
        }

        var components = new JsonObject();
        foreach (var (name, schema) in schemas.OrderBy(static s => s.Key, StringComparer.Ordinal)) components[name] = schema.Schema;
        return new JsonObject
        {
            ["openapi"] = "3.1.0",
            ["info"] = new JsonObject
            {
                ["title"] = "Riffle",
                ["version"] = productVersion,
                ["description"] = "Riffle finds sensitive data in your storage, shows who can reach it, and relates it to Australian obligations. It runs in your own environment and only reads.",
            },
            ["security"] = new JsonArray(new JsonObject { ["BearerAuth"] = new JsonArray() }, new JsonObject { ["ApiKeyHeader"] = new JsonArray() }),
            ["tags"] = new JsonArray([.. Operations.Select(static o => o.Tag).Distinct(StringComparer.Ordinal).Select(static t => new JsonObject { ["name"] = t })]),
            ["paths"] = paths,
            ["components"] = new JsonObject
            {
                ["securitySchemes"] = new JsonObject
                {
                    ["BearerAuth"] = new JsonObject { ["type"] = "http", ["scheme"] = "bearer" },
                    ["ApiKeyHeader"] = new JsonObject { ["type"] = "apiKey", ["in"] = "header", ["name"] = "X-API-Key" },
                },
                ["parameters"] = new JsonObject
                {
                    ["Workspace"] = new JsonObject
                    {
                        ["name"] = "X-Riffle-Workspace",
                        ["in"] = "header",
                        ["description"] = "The workspace to use. It can also be given as ?workspace=.",
                        ["schema"] = new JsonObject { ["type"] = "string", ["default"] = "default" },
                    },
                },
                ["schemas"] = components,
            },
        }.ToJsonString();
    }

    private static JsonObject Describe(Operation operation, Dictionary<string, (JsonTypeInfo, JsonNode?)> schemas)
    {
        var parameters = new JsonArray();
        foreach (Match name in PathParameter().Matches(operation.Path))
        {
            parameters.Add((JsonNode)new JsonObject { ["name"] = name.Groups[1].Value, ["in"] = "path", ["required"] = true, ["schema"] = new JsonObject { ["type"] = "string" } });
        }

        foreach (var query in operation.Queries ?? [])
        {
            var schema = new JsonObject { ["type"] = query.Type };
            if (query.Choices is { } choices) schema["enum"] = new JsonArray([.. choices.Select(static c => JsonValue.Create(c))]);
            parameters.Add((JsonNode)new JsonObject { ["name"] = query.Name, ["in"] = "query", ["description"] = query.Does, ["schema"] = schema });
        }

        if (!operation.IsOpen) parameters.Add((JsonNode)new JsonObject { ["$ref"] = "#/components/parameters/Workspace" });

        var content = new JsonObject();
        if (operation.Returns is not null) content["application/json"] = Media(operation.Returns);
        if (operation.AlsoReturns is not null) content[operation.AlsoReturns] = new JsonObject();
        var responses = new JsonObject { [$"{operation.Status}"] = new JsonObject { ["description"] = "Done", ["content"] = content } };
        if (operation.Queries?.Any(static q => q.Name == "wait") == true) responses["202"] = new JsonObject { ["description"] = "Started", ["content"] = new JsonObject { ["application/json"] = Media(Json.ScanProgressResponse) } };
        if (operation.Takes is not null || operation.Queries is not null) responses["400"] = Problem("The request cannot be used. The message says why.");
        if (!operation.IsOpen) responses["401"] = Problem("There is no key, or it is not right.");
        if (operation.Method != "get" && !operation.IsOpen) responses["403"] = Problem("The key can only view.");
        if (operation.Path.Contains('{', StringComparison.Ordinal)) responses["404"] = Problem("There is nothing with that ID.");

        var described = new JsonObject
        {
            ["tags"] = new JsonArray(operation.Tag),
            ["operationId"] = OperationId(operation),
            ["summary"] = operation.Summary,
            ["description"] = operation.Description,
            ["parameters"] = parameters,
        };
        if (operation.IsOpen) described["security"] = new JsonArray();
        if (operation.Takes is not null || operation.BodyIsZip)
        {
            described["requestBody"] = new JsonObject
            {
                ["required"] = !operation.BodyIsOptional,
                ["content"] = operation.BodyIsZip ? new JsonObject { [Zip] = new JsonObject() } : new JsonObject { ["application/json"] = Media(operation.Takes!) },
            };
        }

        described["responses"] = responses;
        return described;

        JsonObject Media(JsonTypeInfo type) => new() { ["schema"] = Refer(type, schemas, mayBeNull: false) };
        JsonObject Problem(string description) => new() { ["description"] = description, ["content"] = new JsonObject { ["application/json"] = Media(Json.ErrorResponse) } };
    }

    private static JsonObject Refer(JsonTypeInfo type, Dictionary<string, (JsonTypeInfo, JsonNode?)> schemas, bool mayBeNull)
    {
        schemas.TryAdd(type.Type.Name, (type, null));
        var there = new JsonObject { ["$ref"] = $"#/components/schemas/{type.Type.Name}" };
        return mayBeNull ? new JsonObject { ["anyOf"] = new JsonArray(there, new JsonObject { ["type"] = "null" }) } : there;
    }

    /// <summary>Riffle leaves a field out when it holds nothing, and a request may do the same.</summary>
    private static JsonNode WithoutNullsRequired(JsonNode schema)
    {
        if (schema["required"] is JsonArray required && schema["properties"] is JsonObject properties)
        {
            schema["required"] = new JsonArray([.. required.Select(static r => r!.GetValue<string>()).Where(name => properties[name] is { } property && !MayBeNull(property)).Select(static name => JsonValue.Create(name))]);
        }

        return schema;
    }

    private static bool MayBeNull(JsonNode schema) => schema is JsonObject o &&
        ((o["type"] is JsonArray types && types.Any(static t => t?.GetValue<string>() == "null")) || (o["anyOf"] is JsonArray either && either.Any(static e => e?["type"]?.ToString() == "null")));

    /// <summary>A name for the method in a generated client, such as "getFindingsHistory".</summary>
    private static string OperationId(Operation operation) =>
        operation.Method + string.Concat(PathParameter().Replace(operation.Path["/api/v1/".Length..], static m => m.Groups[1].Value == "id" ? "one" : m.Groups[1].Value)
            .Split('/', '-', '.', '_').Where(static w => w.Length > 0).Select(static w => char.ToUpperInvariant(w[0]) + w[1..]));

    private static Query Limit(string what, string rest = "The counts cover the rest.") => new("limit", $"The most {what} to list. {rest}", "integer");

    private static Query Search() => new("search", "Every word has to appear somewhere: in a name, a place, a kind of data or a marking.");

    private static Query[] FindingFilters() =>
    [
        Search(), new("severity", "Only this severity.", Choices: Severity),
        new("status", "Only this status. Use active for open and in_review.", Choices: [FindingQuery.Active, FindingStatuses.Open, FindingStatuses.InReview, FindingStatuses.AcceptedRisk, FindingStatuses.Remediated, FindingStatuses.FalsePositive, FindingStatuses.Ignored]),
        Connector, new("shadowOnly", "Only copies and data out of place.", "boolean"), new("dueOnly", "Only findings that are overdue, or due within 7 days.", "boolean"),
        new("sortBy", "The default is riskScore.", Choices: ["riskScore", "severity", "lastSeenAt", "firstSeenAt", "assetName", "repositoryName"]), Descending,
    ];

    private static Query Scope() => new("scope", "Only these people.", Choices: ["anonymous", "external", "broad"]);

    [GeneratedRegex(@"\{(\w+)\}")]
    private static partial Regex PathParameter();

    internal sealed record Query(string Name, string Does, string Type = "string", string[]? Choices = null);

    /// <param name="Returns">The type of the answer, when it is JSON.</param>
    /// <param name="Takes">The type of the request body, when it is JSON.</param>
    /// <param name="AlsoReturns">Another form the answer can take.</param>
    /// <param name="IsOpen">True when it needs no key.</param>
    internal sealed record Operation(
        string Method, string Path, string Tag, string Summary, string Description, JsonTypeInfo? Returns = null, JsonTypeInfo? Takes = null, Query[]? Queries = null,
        string? AlsoReturns = null, int Status = 200, bool BodyIsOptional = false, bool BodyIsZip = false, bool IsOpen = false);
}
