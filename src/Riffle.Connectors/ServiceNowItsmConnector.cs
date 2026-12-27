using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only ServiceNow ITSM Table API connector
/// (GET /api/now/table/incident and /api/now/table/kb_knowledge).
/// Discovers Australian PII, PSPF markings, and pasted credentials inside Knowledge Base
/// articles and Incident descriptions/work notes without ever modifying ServiceNow records.
/// </summary>
public sealed partial class ServiceNowItsmConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.ServiceNowItsm;

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["snow:kb:14201"] =
            "# ServiceNow Knowledge Article: KB0014201 (Public Self-Service Portal)\n\n" +
            "## Payroll Database Troubleshooting Guide\n" +
            "Test SQL Connection: Server=sql-canberra.internal;Database=Payroll;User Id=svc_snow;Password=S3cur3Sn0wDb99!;\n" +
            "Sample citizen Tax File Number: 123 456 782\n",
        ["snow:inc:94812"] =
            "# ServiceNow Incident: INC0094812 (ITIL Service Desk Queue)\n\n" +
            "OFFICIAL: Sensitive\n" +
            "## Work Notes\n" +
            "Caller reported rejected citizen rebate.\n" +
            "Medicare Number: 2428 77910 1\n" +
            "BSB: 062-000 Account Number: 10482931\n",
        ["snow:inc:94899"] =
            "# ServiceNow Incident: INC0094899 (SecOps-Cleared)\n\n" +
            "Quarterly ISM-1815 log integrity verification completed with zero anomalies.\n",
    };

    [GeneratedRegex(@"<[^>]+>", RegexOptions.Compiled)]
    private static partial Regex HtmlTagRegex();

    [GeneratedRegex(@"^[a-z0-9_]{2,64}$", RegexOptions.CultureInvariant)]
    private static partial Regex SafeTableNameRegex();

    public static Uri ValidateAndNormaliseEndpoint(string? rawEndpoint) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(rawEndpoint);

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "ServiceNow", _ =>
        {
            var server = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
            var (signIn, identity) = ResolveAuthHeader(context.Source.Settings);
            var table = Tables(context.Source.Settings)[0];
            return new Question(server, () => CreateGetRequest(new Uri(server, $"api/now/table/{table}?sysparm_limit=1&sysparm_fields=sys_id"), signIn), identity);
        }, cancellationToken);

    public async Task<ConnectorInventory> DiscoverAsync(
        ConnectorContext context,
        CancellationToken cancellationToken = default)
    {
        if (IsFixtureMode(context.Source.Settings))
        {
            return BuildFixtureInventory(context.Source.Id, context.Source.Settings.Region ?? "ap-southeast-2");
        }

        return await DiscoverLiveAsync(context, cancellationToken);
    }

    public async Task<byte[]> ReadAssetSampleAsync(
        ConnectorContext context,
        DiscoveredAsset asset,
        int maxBytes,
        CancellationToken cancellationToken = default)
    {
        if (IsFixtureMode(context.Source.Settings))
        {
            if (asset.Metadata is not null &&
                asset.Metadata.TryGetValue("fixtureKey", out var key) &&
                FixtureContentMap.TryGetValue(key, out var content))
            {
                var bytes = FixturePayloads.Utf8(content);
                return bytes.Length <= maxBytes ? bytes : bytes[..maxBytes];
            }

            return [];
        }

        if (asset.Metadata is not null && asset.Metadata.TryGetValue("attachmentId", out var attachmentId))
        {
            var home = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
            var (auth, _) = ResolveAuthHeader(context.Source.Settings);
            using var files = context.CreateHttpClient();
            using var file = await RetryHelper.SendWithRetryAsync(
                files, () => CreateGetRequest(new Uri(home, $"api/now/attachment/{Uri.EscapeDataString(attachmentId)}/file"), auth, "*/*"), cancellationToken: cancellationToken);
            file.EnsureSuccessStatusCode();
            return await HttpContentReader.ReadUpToAsync(file.Content, maxBytes, cancellationToken);
        }

        if (asset.Metadata is null ||
            !asset.Metadata.TryGetValue("table", out var table) ||
            !asset.Metadata.TryGetValue("sysId", out var sysId) ||
            !SafeTableNameRegex().IsMatch(table))
        {
            return [];
        }

        var baseUri = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
        var (authHeader, _) = ResolveAuthHeader(context.Source.Settings);
        var fields = table == "kb_knowledge"
            ? "sys_id,number,short_description,text,workflow_state,sys_updated_on"
            : "sys_id,number,short_description,description,work_notes,comments,sys_updated_on";
        var recUri = new Uri(baseUri, $"api/now/table/{table}/{Uri.EscapeDataString(sysId)}?sysparm_display_value=true&sysparm_fields={fields}");

        using var client = context.CreateHttpClient();
        using var resp = await RetryHelper.SendWithRetryAsync(
            client,
            () => CreateGetRequest(recUri, authHeader),
            cancellationToken: cancellationToken);
        if (!resp.IsSuccessStatusCode) return [];

        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(cancellationToken));
        if (!doc.RootElement.TryGetProperty("result", out var resultEl) || resultEl.ValueKind != JsonValueKind.Object)
        {
            return [];
        }

        var rendered = RenderRecordMarkdown(table, resultEl);
        var liveBytes = Encoding.UTF8.GetBytes(rendered);
        return liveBytes.Length <= maxBytes ? liveBytes : liveBytes[..maxBytes];
    }

    private async Task<ConnectorInventory> DiscoverLiveAsync(ConnectorContext context, CancellationToken ct)
    {
        var settings = context.Source.Settings;
        var baseUri = ValidateAndNormaliseEndpoint(settings.EndpointUrl);
        var (authHeader, _) = ResolveAuthHeader(settings);
        var region = settings.Region ?? "ap-southeast-2";
        var now = DateTimeOffset.UtcNow.ToString("O");

        var tables = Tables(settings);

        const string Kinds = "records and attachments";
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, authHeader));
        var principals = new Dictionary<string, PrincipalRecord>(StringComparer.Ordinal);
        var repositories = new List<RepositoryRecord>();
        var assets = new List<DiscoveredAsset>();

        IAsyncEnumerable<JsonElement> Query(string table, string query, string fields, string scope = CoverageScopes.Inventory) => api.ListAsync(
            new Uri(baseUri, $"api/now/{(table == "attachment" ? table : $"table/{table}")}?sysparm_query={Uri.EscapeDataString($"{query}ORDERBYsys_id")}&sysparm_display_value=true&sysparm_fields={fields}&sysparm_limit=1000"),
            PagedApi.In("result"), NextPage.Offset("sysparm_offset"), ct, scope);

        foreach (var table in tables)
        {
            var isKb = table == "kb_knowledge";
            var repoId = $"snow:table:{baseUri.Host}:{table}";
            var repoName = isKb ? $"ServiceNow Knowledge Base ({baseUri.Host})" : $"ServiceNow Table: {table} ({baseUri.Host})";
            repositories.Add(new RepositoryRecord(
                Id: repoId,
                SourceId: context.Source.Id,
                ConnectorType: ConnectorTypes.ServiceNowItsm,
                Name: repoName,
                Location: new Uri(baseUri, $"nav_to.do?uri={table}_list.do").AbsoluteUri,
                Kind: isKb ? "servicenow-kb" : "servicenow-table",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["instance"] = baseUri.Host, ["table"] = table, ["region"] = region },
                Grants: [],
                Region: region,
                EncryptionDetails: "Encrypted by ServiceNow at rest and in transit"));

            var throughRoles = isKb ? [] : await ReadRolesAsync(table, repoId);
            var accessByRecord = new Dictionary<string, List<AccessGrant>>(StringComparer.Ordinal);
            await foreach (var record in Query(table, string.Empty, isKb ? "sys_id,number,workflow_state,can_read_user_criteria,sys_updated_on" : "sys_id,number,sys_updated_on"))
            {
                if (api.IsFull(assets.Count, Kinds)) break;
                if (GetFieldString(record, "sys_id") is not { Length: > 0 } sysId) continue;
                var number = GetFieldString(record, "number") is { Length: > 0 } given ? given : sysId;
                var access = isKb ? ReadCriteria(record, repoId) : throughRoles;
                accessByRecord[sysId] = access;
                assets.Add(Asset($"snow:rec:{table}:{sysId}", $"{table}.do?sys_id={Uri.EscapeDataString(sysId)}", $"{number}.md", $"/{table}/{number}.md", "text/markdown", 0, record, access, new() { ["table"] = table, ["sysId"] = sysId }));
            }

            await foreach (var file in Query("attachment", $"table_name={table}^", "sys_id,file_name,content_type,size_bytes,table_sys_id,sys_updated_on"))
            {
                if (api.IsFull(assets.Count, Kinds)) break;
                if (GetFieldString(file, "sys_id") is not { Length: > 0 } fileId || GetFieldString(file, "file_name") is not { Length: > 0 } name) continue;
                var record = GetFieldString(file, "table_sys_id") ?? string.Empty;
                assets.Add(Asset(
                    $"snow:file:{fileId}", $"{table}.do?sys_id={Uri.EscapeDataString(record)}", name, $"/{table}/{record}/{name}", GetFieldString(file, "content_type") ?? LocalFilesystemConnector.InferMimeType(Path.GetExtension(name)),
                    long.TryParse(GetFieldString(file, "size_bytes"), out var size) ? size : 0, file, accessByRecord.GetValueOrDefault(record, throughRoles), new() { ["attachmentId"] = fileId }));
            }

            if (api.IsFull(assets.Count, Kinds)) break;

            DiscoveredAsset Asset(string id, string webPath, string name, string path, string mimeType, long size, JsonElement item, List<AccessGrant> grants, Dictionary<string, string> metadata) => new(
                Id: id,
                CanonicalUri: new Uri(baseUri, webPath).AbsoluteUri,
                SourceId: context.Source.Id,
                ConnectorType: ConnectorTypes.ServiceNowItsm,
                RepositoryId: repoId,
                RepositoryName: repoName,
                Name: name,
                Path: path,
                MimeType: mimeType,
                SizeBytes: size,
                LastModifiedAt: GetFieldString(item, "sys_updated_on") ?? string.Empty,
                Grants: grants,
                Encrypted: true,
                Metadata: metadata);
        }

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.ServiceNowItsm,
            SourceId: context.Source.Id,
            Mode: "live",
            CollectedAt: now,
            Principals: principals.Values.ToList(),
            Repositories: repositories,
            Assets: assets,
            Warnings: []);

        // An article names the criteria its readers must meet. Without any, everyone who signs in can read it.
        List<AccessGrant> ReadCriteria(JsonElement record, string repoId)
        {
            var criteria = (GetFieldString(record, "can_read_user_criteria") ?? string.Empty).Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            return criteria.Length == 0
                ? [Grant(new PrincipalRecord("snow:group:signed-in", "Everyone who can sign in to ServiceNow", "group", BroadScope: true), "servicenow-open-article", repoId)]
                : criteria.Select(name => Grant(new PrincipalRecord($"snow:criteria:{name}", $"People who meet the criteria {name}", "group", BroadScope: PrincipalNaming.LooksOrganisationWide(name)), "servicenow-criteria", repoId)).ToList();
        }

        // A table is read through roles. Its own rules say which, and another table says who holds them.
        async Task<List<AccessGrant>> ReadRolesAsync(string table, string repoId)
        {
            var roles = new HashSet<string>(StringComparer.Ordinal);
            await foreach (var rule in Query(
                "sys_security_acl_role", $"sys_security_acl.name={table}^sys_security_acl.operation=read^sys_security_acl.active=true^", "sys_user_role", CoverageScopes.Identity))
            {
                if (GetFieldString(rule, "sys_user_role") is { Length: > 0 } role) roles.Add(role);
            }

            if (roles.Count == 0)
            {
                api.Missed(CoverageScopes.Identity, $"ServiceNow did not say which roles can read {table}, so people with access are missing");
                return [];
            }

            var grants = new List<AccessGrant>();
            foreach (var role in roles)
            {
                var members = new List<string>();
                await foreach (var holder in Query("sys_user_has_role", $"role.name={role}^user.active=true^", "user.sys_id,user.name,user.email", CoverageScopes.Identity))
                {
                    if (GetFieldString(holder, "user.sys_id") is not { Length: > 0 } userId) continue;
                    var id = $"snow:user:{userId}";
                    principals.TryAdd(id, new PrincipalRecord(id, GetFieldString(holder, "user.name") ?? userId, "user", GetFieldString(holder, "user.email")));
                    members.Add(id);
                }

                grants.Add(Grant(
                    new PrincipalRecord($"snow:role:{role}", $"People with the role {role}", "group", MemberIds: members.Count > 0 ? members : null, MemberCount: members.Count > 0 ? members.Count : null),
                    "servicenow-role", repoId));
            }

            return grants;
        }

        AccessGrant Grant(PrincipalRecord who, string mechanism, string target)
        {
            principals.TryAdd(who.Id, who);
            return new AccessGrant($"{mechanism}:{target}:{who.Id}", who.Id, who.DisplayName, who.Type, "read", mechanism, target, $"{who.DisplayName} can read it");
        }
    }

    private static string RenderRecordMarkdown(string table, JsonElement rec)
    {
        var sb = new StringBuilder(1024);
        var number = GetFieldString(rec, "number") ?? "RECORD";
        var shortDesc = GetFieldString(rec, "short_description") ?? "";
        sb.Append("# ServiceNow ").Append(table).Append(": ").AppendLine(number);
        if (!string.IsNullOrWhiteSpace(shortDesc)) sb.Append("## ").AppendLine(shortDesc);
        sb.AppendLine();

        foreach (var field in new[] { "text", "description", "work_notes", "comments" })
        {
            var raw = GetFieldString(rec, field);
            if (!string.IsNullOrWhiteSpace(raw))
            {
                var clean = StripHtml(raw);
                if (!string.IsNullOrWhiteSpace(clean))
                {
                    sb.AppendLine(clean);
                    sb.AppendLine();
                }
            }
        }

        return sb.ToString();
    }

    private static string? GetFieldString(JsonElement rec, string prop)
    {
        if (!rec.TryGetProperty(prop, out var el)) return null;
        if (el.ValueKind == JsonValueKind.String) return el.GetString();
        if (el.ValueKind == JsonValueKind.Object &&
            el.TryGetProperty("display_value", out var dv) &&
            dv.ValueKind == JsonValueKind.String)
        {
            return dv.GetString();
        }

        return null;
    }

    private static string StripHtml(string raw) =>
        WebUtility.HtmlDecode(HtmlTagRegex().Replace(raw, " ")).Trim();

    private static List<string> Tables(SourceSettings settings)
    {
        var named = (settings.IncludeSites ?? []).Select(static s => s.Trim().ToLowerInvariant()).Where(static s => SafeTableNameRegex().IsMatch(s)).Distinct(StringComparer.Ordinal).ToList();
        return named.Count > 0 ? named : ["kb_knowledge", "incident"];
    }

    private static (AuthenticationHeaderValue Auth, string Identity) ResolveAuthHeader(SourceSettings settings)
    {
        if (!string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar))
        {
            var tok = Environment.GetEnvironmentVariable(settings.DelegatedTokenEnvVar);
            if (string.IsNullOrWhiteSpace(tok))
            {
                throw new InvalidOperationException($"Environment variable '{settings.DelegatedTokenEnvVar}' is not set.");
            }

            return (new AuthenticationHeaderValue("Bearer", tok.Trim()), $"bearer:{settings.DelegatedTokenEnvVar}");
        }

        var userVar = settings.UsernameEnvVar ?? "RIFFLE_SERVICENOW_USER";
        var passVar = settings.ClientSecretEnvVar ?? "RIFFLE_SERVICENOW_PASSWORD";
        var user = Environment.GetEnvironmentVariable(userVar);
        var pass = Environment.GetEnvironmentVariable(passVar);
        if (string.IsNullOrWhiteSpace(user) || string.IsNullOrWhiteSpace(pass))
        {
            throw new InvalidOperationException($"Set environment variable '{settings.DelegatedTokenEnvVar ?? "DelegatedTokenEnvVar"}' or '{userVar}' + '{passVar}' for ServiceNow live mode.");
        }

        var b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{user.Trim()}:{pass.Trim()}"));
        return (new AuthenticationHeaderValue("Basic", b64), $"basic:{user.Trim()}");
    }

    private static HttpRequestMessage CreateGetRequest(Uri uri, AuthenticationHeaderValue auth, string accept = "application/json")
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.Authorization = auth;
        req.Headers.Accept.ParseAdd(accept);
        return req;
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);

    private static ConnectorInventory BuildFixtureInventory(string sourceId, string region)
    {
        var now = DateTimeOffset.UtcNow;
        var recent = now.AddHours(-5).ToString("O");

        var principals = new List<PrincipalRecord>
        {
            new("snow:principal:public-portal", "ServiceNow Public Self-Service Portal", "anonymous", External: true, BroadScope: true),
            new("snow:group:itil-all", "ServiceNow Role: itil (Service Desk Staff)", "group", MemberCount: 140, BroadScope: true),
            new("snow:group:secops-cleared", "ServiceNow Group: SecOps-Cleared", "group", MemberCount: 5, BroadScope: false),
        };

        const string kbRepoId = "snow:table:sovereign:kb_knowledge";
        const string incRepoId = "snow:table:sovereign:incident";

        var repositories = new List<RepositoryRecord>
        {
            new(
                Id: kbRepoId,
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.ServiceNowItsm,
                Name: "ServiceNow Knowledge Base (Public Self-Service)",
                Location: "https://agency-au.service-now.com/kb_knowledge_list.do",
                Kind: "servicenow-kb",
                Encrypted: true,
                PublicAccessEnabled: true,
                Managed: true,
                Tags: new Dictionary<string, string> { ["table"] = "kb_knowledge", ["region"] = region },
                Grants:
                [
                    new("snow-g1", "snow:principal:public-portal", "ServiceNow Public Self-Service Portal", "anonymous", "read", "servicenow-public-kb", kbRepoId, "Public Knowledge Base readable without authentication", External: true, Anonymous: true, LinkScope: "anonymous"),
                ],
                Region: region,
                EncryptionDetails: "ServiceNow Australia Sovereign DC AES-256",
                PublicAccessReason: "Knowledge Base lacks restricting Can Read User Criteria",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: incRepoId,
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.ServiceNowItsm,
                Name: "ServiceNow Table: incident",
                Location: "https://agency-au.service-now.com/incident_list.do",
                Kind: "servicenow-table",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["table"] = "incident", ["region"] = region },
                Grants:
                [
                    new("snow-g2", "snow:group:itil-all", "ServiceNow Role: itil (Service Desk Staff)", "group", "read", "servicenow-table-acl", incRepoId, "140 ITIL service desk staff can view unrestricted incident work notes"),
                ],
                Region: region,
                EncryptionDetails: "ServiceNow Australia Sovereign DC AES-256",
                DeclaredClassification: PspfLevels.OfficialSensitive),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: "snow:asset:kb0014201",
                CanonicalUri: "https://agency-au.service-now.com/kb_knowledge.do?sys_id=kb0014201",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.ServiceNowItsm,
                RepositoryId: kbRepoId,
                RepositoryName: "ServiceNow Knowledge Base (Public Self-Service)",
                Name: "KB0014201.md",
                Path: "/kb_knowledge/KB0014201.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["snow:kb:14201"]).Length,
                LastModifiedAt: recent,
                Grants:
                [
                    new("snow-a1", "snow:principal:public-portal", "ServiceNow Public Self-Service Portal", "anonymous", "read", "servicenow-public-kb", "snow:asset:kb0014201", "Public KB article exposes SQL connection string and citizen TFN", External: true, Anonymous: true, LinkScope: "anonymous"),
                ],
                DeclaredLabel: PspfLevels.Official,
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "snow:kb:14201" }),
            new(
                Id: "snow:asset:inc0094812",
                CanonicalUri: "https://agency-au.service-now.com/incident.do?sys_id=inc0094812",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.ServiceNowItsm,
                RepositoryId: incRepoId,
                RepositoryName: "ServiceNow Table: incident",
                Name: "INC0094812.md",
                Path: "/incident/INC0094812.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["snow:inc:94812"]).Length,
                LastModifiedAt: recent,
                Grants:
                [
                    new("snow-a2", "snow:group:itil-all", "ServiceNow Role: itil (Service Desk Staff)", "group", "read", "servicenow-table-acl", "snow:asset:inc0094812", "All ITIL staff can read Medicare and BSB details in incident work notes"),
                ],
                DeclaredLabel: PspfLevels.OfficialSensitive,
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "snow:inc:94812" }),
            new(
                Id: "snow:asset:inc0094899",
                CanonicalUri: "https://agency-au.service-now.com/incident.do?sys_id=inc0094899",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.ServiceNowItsm,
                RepositoryId: incRepoId,
                RepositoryName: "ServiceNow Table: incident",
                Name: "INC0094899.md",
                Path: "/incident/INC0094899.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["snow:inc:94899"]).Length,
                LastModifiedAt: recent,
                Grants:
                [
                    new("snow-a3", "snow:group:secops-cleared", "ServiceNow Group: SecOps-Cleared", "group", "read", "servicenow-assignment-group", "snow:asset:inc0094899", "Restricted SecOps-Cleared ticket"),
                ],
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "snow:inc:94899" }),
        };

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.ServiceNowItsm,
            SourceId: sourceId,
            Mode: "fixture",
            CollectedAt: now.ToString("O"),
            Principals: principals,
            Repositories: repositories,
            Assets: assets,
            Warnings: []);
    }
}
