using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only Notion Workspace REST API connector (Notion-Version: 2022-06-28).
/// Uses only read-only endpoints (GET /v1/users/me, read-only POST /v1/search query, and
/// GET /v1/blocks/{id}/children). Detects Notion pages published to the public web (public_url),
/// workspace-wide top-level pages, and externally shared guest briefings. Never writes, edits,
/// or deletes pages or blocks; tokens come solely from environment variables, and SSRF targets are blocked.
/// </summary>
public sealed class NotionWorkspaceConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.NotionWorkspace;

    private const string NotionApiVersion = "2022-06-28";

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["notion:pub:grants"] =
            "# Community Grants Applicant Summary\n\n" +
            "| Reference ID | Applicant TFN | Medicare Number | Program |\n" +
            "| --- | --- | --- | --- |\n" +
            "| 865 414 088 | 123 456 782 | 2428 77910 1 | Regional Resilience Grant |\n",
        ["notion:ws:runbook"] =
            "# Production Deployment Runbook\n\n" +
            "PROTECTED // PERSONAL PRIVACY\n" +
            "Disbursement Account: BSB 062-000 Account 10482931\n" +
            "```bash\n" +
            "export NOTION_API_KEY=ntn_" + "492817365481927364518293746518293746518293aB\n" +
            "```\n",
        ["notion:ext:vendor"] =
            "# External Contractor Integration Notes\n\n" +
            "OFFICIAL: Sensitive\n" +
            "Supplier ABN: 51 824 753 556\n" +
            "Staging S3 Key: AKIA5RFL9K2M4P7W8X3Q\n",
        ["notion:priv:charter"] =
            "# SecOps Sovereign Architecture Charter\n\n" +
            "All sovereign telemetry and DSPM scanning remains strictly onshore within Australian tenancies.\n",
    };

    public static Uri ResolveApiBase(SourceSettings settings)
    {
        if (string.IsNullOrWhiteSpace(settings.EndpointUrl))
        {
            return new Uri("https://api.notion.com/");
        }

        return WebDavStoreConnector.ValidateAndNormaliseEndpoint(settings.EndpointUrl);
    }

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Notion", _ =>
        {
            var server = ResolveApiBase(context.Source.Settings);
            var (signIn, identity) = ResolveAuthHeader(context.Source.Settings);
            return new Question(server, () => CreateNotionGetRequest(new Uri(server, "v1/users/me"), signIn), identity);
        }, cancellationToken);

    public async Task<ConnectorInventory> DiscoverAsync(
        ConnectorContext context,
        CancellationToken cancellationToken = default)
    {
        if (IsFixtureMode(context.Source.Settings))
        {
            return BuildFixtureInventory(context.Source);
        }

        var now = DateTimeOffset.UtcNow.ToString("O");
        var apiBase = ResolveApiBase(context.Source.Settings);
        var (authHeader, _) = ResolveAuthHeader(context.Source.Settings);
        var region = string.IsNullOrWhiteSpace(context.Source.Settings.Region)
            ? "ap-southeast-2"
            : context.Source.Settings.Region.Trim();

        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateNotionGetRequest(uri, authHeader));
        var principals = new Dictionary<string, PrincipalRecord>(StringComparer.Ordinal);
        var assets = new List<DiscoveredAsset>();
        var repoId = $"notion:{context.Source.Id}:workspace";
        var repoName = $"Notion Workspace: {apiBase.Host}";

        var search = new Uri(apiBase, "v1/search");
        static string Ask(string? cursor) => cursor is null
            ? """{"filter":{"value":"page","property":"object"},"page_size":100}"""
            : $$"""{"filter":{"value":"page","property":"object"},"page_size":100,"start_cursor":"{{JsonEncodedText.Encode(cursor)}}"}""";
        await foreach (var page in api.QueryAsync(
            search, Ask(null), (uri, body) => CreateNotionSearchRequest(uri, authHeader, body), PagedApi.In("results"),
            root => root.Flag("has_more") == true && root.Text("next_cursor") is { } cursor ? (search, Ask(cursor)) : null, cancellationToken, required: true))
        {
            if (api.IsFull(assets.Count, "pages")) break;
            if (page.Text("id") is not { } pageId) continue;
            var title = SanitiseFileName(ExtractPageTitle(page, pageId));
            var parentType = page.Object("parent")?.Text("type") ?? "page_id";
            var publicUrl = page.Text("public_url") is { Length: > 0 } published ? published : null;

            // Notion says whether a page is on the web, and nothing about who else can open it.
            var who = publicUrl is not null
                ? new PrincipalRecord("public:notion-web", "Anyone, without signing in", "anonymous", External: true, BroadScope: true)
                : new PrincipalRecord("group:notion-workspace-some", "Some people in the Notion workspace (Notion does not say who)", "group");
            principals.TryAdd(who.Id, who);
            var metadata = new Dictionary<string, string> { ["notionPageId"] = pageId, ["parentType"] = parentType, ["region"] = region };
            if (publicUrl is not null) metadata["publicUrl"] = publicUrl;
            assets.Add(new DiscoveredAsset(
                Id: $"notion:{context.Source.Id}:{pageId}",
                CanonicalUri: publicUrl ?? page.Text("url") ?? new Uri(apiBase, pageId).ToString(),
                SourceId: context.Source.Id,
                ConnectorType: ConnectorTypes.NotionWorkspace,
                RepositoryId: repoId,
                RepositoryName: repoName,
                Name: $"{title}.md",
                Path: $"/notion/{parentType}/{title}.md",
                MimeType: "text/markdown",
                SizeBytes: 0,
                LastModifiedAt: page.Text("last_edited_time") ?? string.Empty,
                Grants:
                [
                    new AccessGrant(
                        $"notion:{pageId}:{who.Id}", who.Id, who.DisplayName, who.Type, "read", publicUrl is null ? "notion-workspace-member" : "notion-public-web", repoId,
                        publicUrl is null ? "Shared inside the workspace" : $"Published to the web at {publicUrl}",
                        External: who.External, Anonymous: publicUrl is not null, LinkScope: publicUrl is null ? null : "anonymous"),
                ],
                Encrypted: true,
                Metadata: metadata));
        }

        var anyPublic = assets.Any(static a => a.Grants[0].Anonymous);
        return new ConnectorInventory(
            ConnectorTypes.NotionWorkspace,
            context.Source.Id,
            "live",
            now,
            principals.Values.ToList(),
            [
                new RepositoryRecord(
                    repoId, context.Source.Id, ConnectorTypes.NotionWorkspace, repoName, apiBase.ToString(), "notion-workspace",
                    Encrypted: true,
                    PublicAccessEnabled: anyPublic,
                    Managed: true,
                    Tags: new Dictionary<string, string> { ["host"] = apiBase.Host, ["region"] = region },
                    Grants: [],
                    Region: region,
                    PublicAccessReason: anyPublic ? "One or more Notion pages are published to the public web (public_url active)" : null),
            ],
            assets,
            []);
    }

    public async Task<byte[]> ReadAssetSampleAsync(
        ConnectorContext context,
        DiscoveredAsset asset,
        int maxBytes,
        CancellationToken cancellationToken = default)
    {
        var bounded = Math.Clamp(maxBytes, 1024, 16 * 1024 * 1024);

        if (IsFixtureMode(context.Source.Settings))
        {
            var key = asset.Metadata is not null && asset.Metadata.TryGetValue("fixtureKey", out var k) ? k : "";
            var text = FixtureContentMap.TryGetValue(key, out var content) ? content : "";
            var raw = FixturePayloads.Utf8(text);
            return raw.Length > bounded ? raw[..bounded] : raw;
        }

        if (asset.Metadata is null || !asset.Metadata.TryGetValue("notionPageId", out var pageId) || string.IsNullOrWhiteSpace(pageId))
        {
            return [];
        }

        var apiBase = ResolveApiBase(context.Source.Settings);
        var (authHeader, _) = ResolveAuthHeader(context.Source.Settings);
        using var client = context.CreateHttpClient();

        var api = new PagedApi(client, context, uri => CreateNotionGetRequest(uri, authHeader));
        var sb = new StringBuilder($"# {Path.GetFileNameWithoutExtension(asset.Name)}\n\n");

        // An entry in a database keeps its values in properties, and often has nothing else.
        if (await api.GetAsync(new Uri(apiBase, $"v1/pages/{Uri.EscapeDataString(pageId)}"), cancellationToken, CoverageScopes.Content) is { } page && page.Object("properties") is { } properties)
        {
            foreach (var property in properties.EnumerateObject())
            {
                var values = PropertyValues(property.Value).ToList();
                if (values.Count > 0) sb.Append(property.Name).Append(": ").AppendLine(string.Join(", ", values));
            }

            sb.AppendLine();
        }

        await RenderChildrenAsync(pageId);
        var bytes = Encoding.UTF8.GetBytes(sb.ToString());
        return bytes.Length > bounded ? bytes[..bounded] : bytes;

        // Tables, toggles and columns hold their content in blocks of their own.
        async Task RenderChildrenAsync(string parentId)
        {
            var inTable = false;
            var children = new Uri(apiBase, $"v1/blocks/{Uri.EscapeDataString(parentId)}/children?page_size=100");
            var next = NextPage.Token("start_cursor", static root => root.Flag("has_more") == true ? root.Text("next_cursor") : null);
            await foreach (var block in api.ListAsync(children, PagedApi.In("results"), next, cancellationToken, CoverageScopes.Content))
            {
                if (sb.Length >= bounded) return;
                inTable = RenderNotionBlock(block, sb, inTable);

                // A page inside a page is listed as an item by itself.
                if (block.Flag("has_children") == true && block.Text("type") is not ("child_page" or "child_database") && block.Text("id") is { } id) await RenderChildrenAsync(id);
            }
        }
    }

    /// <summary>Every value in a property, whatever its type. Each type nests its values differently.</summary>
    private static IEnumerable<string> PropertyValues(JsonElement value)
    {
        switch (value.ValueKind)
        {
            case JsonValueKind.Array:
                foreach (var item in value.EnumerateArray().SelectMany(PropertyValues)) yield return item;
                break;
            case JsonValueKind.Object when value.Text("plain_text") is { Length: > 0 } text:
                yield return text;
                break;
            case JsonValueKind.Object:
                foreach (var part in value.EnumerateObject())
                {
                    if (part.Value.ValueKind is JsonValueKind.Object or JsonValueKind.Array)
                    {
                        foreach (var item in PropertyValues(part.Value)) yield return item;
                    }
                    else if (part.Name is "number" or "email" or "phone_number" or "url" or "name" or "start" or "end" or "string" && part.Value.ValueKind is JsonValueKind.String or JsonValueKind.Number)
                    {
                        yield return part.Value.ToString();
                    }
                }

                break;
        }
    }

    private static bool RenderNotionBlock(JsonElement block, StringBuilder sb, bool inTable)
    {
        if (!block.TryGetProperty("type", out var typeEl) || typeEl.ValueKind != JsonValueKind.String) return false;
        var type = typeEl.GetString() ?? "";
        if (!block.TryGetProperty(type, out var payload) || payload.ValueKind != JsonValueKind.Object) return false;

        if (string.Equals(type, "table_row", StringComparison.OrdinalIgnoreCase))
        {
            if (payload.TryGetProperty("cells", out var cells) && cells.ValueKind == JsonValueKind.Array)
            {
                var colCount = 0;
                sb.Append('|');
                foreach (var cell in cells.EnumerateArray())
                {
                    colCount++;
                    sb.Append(' ').Append(ExtractRichText(cell).Replace("|", "\\|", StringComparison.Ordinal)).Append(" |");
                }
                sb.AppendLine();

                if (!inTable && colCount > 0)
                {
                    sb.Append('|');
                    for (var i = 0; i < colCount; i++) sb.Append(" --- |");
                    sb.AppendLine();
                }

                return true;
            }
            return inTable;
        }

        if (!payload.TryGetProperty("rich_text", out var richText)) return false;
        var line = ExtractRichText(richText);
        if (string.IsNullOrWhiteSpace(line)) return false;

        switch (type)
        {
            case "heading_1":
                sb.Append("# ").AppendLine(line);
                break;
            case "heading_2":
                sb.Append("## ").AppendLine(line);
                break;
            case "heading_3":
                sb.Append("### ").AppendLine(line);
                break;
            case "code":
                sb.AppendLine("```");
                sb.AppendLine(line);
                sb.AppendLine("```");
                break;
            case "bulleted_list_item":
            case "numbered_list_item":
            case "to_do":
                sb.Append("- ").AppendLine(line);
                break;
            case "quote":
            case "callout":
                sb.Append("> ").AppendLine(line);
                break;
            default:
                sb.AppendLine(line);
                break;
        }

        return false;
    }

    private static string ExtractRichText(JsonElement richTextArray)
    {
        if (richTextArray.ValueKind != JsonValueKind.Array) return "";
        var sb = new StringBuilder();
        foreach (var segment in richTextArray.EnumerateArray())
        {
            if (segment.TryGetProperty("plain_text", out var ptEl) && ptEl.ValueKind == JsonValueKind.String)
            {
                sb.Append(ptEl.GetString());
            }
        }
        return sb.ToString();
    }

    private static string ExtractPageTitle(JsonElement page, string pageId)
    {
        if (page.TryGetProperty("properties", out var props) && props.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in props.EnumerateObject())
            {
                if (prop.Value.ValueKind == JsonValueKind.Object &&
                    prop.Value.TryGetProperty("type", out var tEl) &&
                    string.Equals(tEl.GetString(), "title", StringComparison.OrdinalIgnoreCase) &&
                    prop.Value.TryGetProperty("title", out var titleArr))
                {
                    var text = ExtractRichText(titleArr).Trim();
                    if (!string.IsNullOrWhiteSpace(text)) return text;
                }
            }
        }

        var shortId = pageId.Length > 8 ? pageId[..8] : pageId;
        return $"Untitled_{shortId}";
    }

    private static string SanitiseFileName(string title)
    {
        var sb = new StringBuilder(title.Length);
        foreach (var ch in title)
        {
            if (char.IsLetterOrDigit(ch) || ch is '-' or '_' or '.')
            {
                sb.Append(ch);
            }
            else if (char.IsWhiteSpace(ch))
            {
                sb.Append('_');
            }
        }

        var clean = sb.ToString().Trim('_', '.');
        if (string.IsNullOrWhiteSpace(clean)) return "Notion_Page";
        return clean.Length > 80 ? clean[..80] : clean;
    }

    private static ConnectorInventory BuildFixtureInventory(DataSourceConfig source)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");
        var sourceId = source.Id;
        var region = string.IsNullOrWhiteSpace(source.Settings.Region) ? "ap-southeast-2" : source.Settings.Region.Trim();

        var pub = new PrincipalRecord("public:notion-web", "Public Notion Web Page (Publish to Web)", "anonymous", External: true, BroadScope: true);
        var wsAll = new PrincipalRecord("group:notion-workspace-all", "All Agency Notion Workspace Members", "group", BroadScope: true);
        var guest = new PrincipalRecord("ext:contractor@partner.com.au", "External Delivery Contractor (Notion Guest)", "external-guest",
            Email: "contractor@partner.com.au", External: true, BroadScope: false);
        var secOps = new PrincipalRecord("group:notion-secops", "SecOps Sovereign Governance Teamspace", "group", BroadScope: false);

        var wsRepoId = $"notion:{sourceId}:agency-wiki";
        var secRepoId = $"notion:{sourceId}:secops-teamspace";

        var pubGrants = new List<AccessGrant>
        {
            new("notion-fix-pub", pub.Id, pub.DisplayName, pub.Type, "read", "notion-public-web", wsRepoId,
                "Notion page published to public web (Publish to Web enabled)", External: true, Anonymous: true, LinkScope: "anonymous"),
        };
        var wsGrants = new List<AccessGrant>
        {
            new("notion-fix-ws", wsAll.Id, wsAll.DisplayName, wsAll.Type, "read", "notion-workspace-parent", wsRepoId,
                "Top-level workspace page accessible to every member", LinkScope: "organization"),
        };
        var extGrants = new List<AccessGrant>
        {
            new("notion-fix-ext", guest.Id, guest.DisplayName, guest.Type, "read", "notion-guest-share", wsRepoId,
                "Shared directly with external Notion guest contractor@partner.com.au", External: true),
        };
        var secGrants = new List<AccessGrant>
        {
            new("notion-fix-sec", secOps.Id, secOps.DisplayName, secOps.Type, "read", "notion-teamspace-acl", secRepoId,
                "Restricted SecOps Notion teamspace"),
        };
        var baseWsGrants = new List<AccessGrant>
        {
            new("notion-fix-base", secOps.Id, secOps.DisplayName, secOps.Type, "read", "notion-workspace-baseline", wsRepoId,
                "Baseline Notion workspace members"),
        };

        var repositories = new List<RepositoryRecord>
        {
            new(wsRepoId, sourceId, ConnectorTypes.NotionWorkspace, "Notion Workspace: Agency Operations Wiki",
                "https://agency.notion.site/operations", "notion-workspace", true, true, true,
                new Dictionary<string, string> { ["workspace"] = "agency-ops", ["region"] = region },
                baseWsGrants, Region: region, PublicAccessReason: "Public 'Publish to Web' page active on citizen grant summary"),
            new(secRepoId, sourceId, ConnectorTypes.NotionWorkspace, "Notion Teamspace: SecOps Governance",
                "https://www.notion.so/agency/secops", "notion-teamspace", true, false, true,
                new Dictionary<string, string> { ["teamspace"] = "secops", ["region"] = region },
                secGrants, Region: region),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: $"notion:{sourceId}:pub-grants",
                CanonicalUri: "https://agency.notion.site/Public-Community-Grants-Portal-8a19c2",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.NotionWorkspace,
                RepositoryId: wsRepoId,
                RepositoryName: "Notion Workspace: Agency Operations Wiki",
                Name: "Public_Community_Grants_Portal.md",
                Path: "/notion/workspace/Public_Community_Grants_Portal.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["notion:pub:grants"]).Length,
                LastModifiedAt: now,
                Grants: pubGrants,
                OwnerDisplayName: "Grants Coordinator",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "notion:pub:grants", ["region"] = region }),
            new(
                Id: $"notion:{sourceId}:ws-runbook",
                CanonicalUri: "https://www.notion.so/agency/Workspace-Deployment-Runbook-4f82e1",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.NotionWorkspace,
                RepositoryId: wsRepoId,
                RepositoryName: "Notion Workspace: Agency Operations Wiki",
                Name: "Workspace_Deployment_Runbook.md",
                Path: "/notion/workspace/Workspace_Deployment_Runbook.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["notion:ws:runbook"]).Length,
                LastModifiedAt: now,
                Grants: wsGrants,
                OwnerDisplayName: "Platform Engineering",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "notion:ws:runbook", ["region"] = region }),
            new(
                Id: $"notion:{sourceId}:ext-vendor",
                CanonicalUri: "https://www.notion.so/agency/External-Contractor-Briefing-9d31b0",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.NotionWorkspace,
                RepositoryId: wsRepoId,
                RepositoryName: "Notion Workspace: Agency Operations Wiki",
                Name: "External_Contractor_Briefing.md",
                Path: "/notion/teamspace/External_Contractor_Briefing.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["notion:ext:vendor"]).Length,
                LastModifiedAt: now,
                Grants: extGrants,
                OwnerDisplayName: "Procurement Office",
                DeclaredLabel: "OFFICIAL: Sensitive",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "notion:ext:vendor", ["region"] = region }),
            new(
                Id: $"notion:{sourceId}:priv-charter",
                CanonicalUri: "https://www.notion.so/agency/SecOps-Sovereign-Charter-1c54a7",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.NotionWorkspace,
                RepositoryId: secRepoId,
                RepositoryName: "Notion Teamspace: SecOps Governance",
                Name: "SecOps_Sovereign_Charter.md",
                Path: "/notion/secops/SecOps_Sovereign_Charter.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["notion:priv:charter"]).Length,
                LastModifiedAt: now,
                Grants: secGrants,
                OwnerDisplayName: "SecOps",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "notion:priv:charter", ["region"] = region }),
        };

        return new ConnectorInventory(
            ConnectorTypes.NotionWorkspace,
            sourceId,
            "fixture",
            now,
            [pub, wsAll, guest, secOps],
            repositories,
            assets,
            []);
    }

    private static (AuthenticationHeaderValue AuthHeader, string Identity) ResolveAuthHeader(SourceSettings settings)
    {
        var envVar = string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar)
            ? "RIFFLE_NOTION_TOKEN"
            : settings.DelegatedTokenEnvVar.Trim();
        var raw = Environment.GetEnvironmentVariable(envVar);
        if (string.IsNullOrWhiteSpace(raw))
        {
            throw new InvalidOperationException($"Notion integration token environment variable '{envVar}' is not set.");
        }

        return (new AuthenticationHeaderValue("Bearer", raw.Trim()), $"notion-token-env:{envVar}");
    }

    private static HttpRequestMessage CreateNotionGetRequest(Uri uri, AuthenticationHeaderValue authHeader)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.UserAgent.ParseAdd("Riffle-Sovereign-DSPM/1.0");
        req.Headers.Authorization = authHeader;
        req.Headers.TryAddWithoutValidation("Notion-Version", NotionApiVersion);
        return req;
    }

    private static HttpRequestMessage CreateNotionSearchRequest(Uri uri, AuthenticationHeaderValue authHeader, string jsonBody)
    {
        var req = new HttpRequestMessage(HttpMethod.Post, uri);
        req.Headers.UserAgent.ParseAdd("Riffle-Sovereign-DSPM/1.0");
        req.Headers.Authorization = authHeader;
        req.Headers.TryAddWithoutValidation("Notion-Version", NotionApiVersion);
        req.Content = new StringContent(jsonBody, Encoding.UTF8, "application/json");
        return req;
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
