using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only Zendesk Support &amp; Help Center inspector
/// (REST API v2: GET /api/v2/users/me.json, /api/v2/help_center/articles.json,
/// /api/v2/tickets.json, and /api/v2/tickets/{id}/comments.json).
/// Detects citizen Australian PII (TFN, Medicare, driver licences, CRN, BSB) pasted into
/// public Help Center articles or broadly accessible Support Agent ticket queues.
/// Zero write verbs are ever issued, tokens are read solely from environment variables,
/// and SSRF cloud metadata endpoints are blocked.
/// </summary>
public sealed partial class ZendeskSupportConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.ZendeskSupport;


    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["zd:public:kb"] =
            "# Help Center Article #44102: Payment Verification Walkthrough\n\n" +
            "Example disbursement record (accidental production sample):\n" +
            "Tax File Number: 123 456 782\n" +
            "BSB: 062-000 Account Number: 10482931\n" +
            "STRIPE_WEBHOOK_SECRET=whsec_9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d\n",
        ["zd:broad:ticket"] =
            "# Zendesk Ticket #90418: Citizen Rebate Claim Escalation\n\n" +
            "OFFICIAL: Sensitive\n" +
            "Customer attached identity details in public reply:\n" +
            "Medicare Card Number: 2428 77910 1\n" +
            "NSW Driver Licence: AB123456\n" +
            "Centrelink CRN: 123-456-789A\n",
        ["zd:secops:clean"] =
            "# Zendesk Ticket #90425: Annual Privacy Policy Link Review\n\n" +
            "Routine confirmation that public privacy notice links resolve over HTTPS (no personal identifiers).\n",
    };

    public static Uri ValidateAndNormaliseEndpoint(string? rawEndpoint) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(rawEndpoint);

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Zendesk", _ =>
        {
            var server = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
            var (signIn, identity) = ResolveAuthHeader(context.Source.Settings);
            return new Question(server, () => CreateGetRequest(new Uri(server, "api/v2/incremental/tickets/cursor.json?start_time=1&per_page=1"), signIn), identity);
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

        if (asset.Metadata is null || !asset.Metadata.TryGetValue("inlineBody", out var inlineBody)) return [];
        var text = new StringBuilder(inlineBody);
        if (asset.Metadata.TryGetValue("ticketId", out var ticketId))
        {
            var baseUri = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
            var (authHeader, _) = ResolveAuthHeader(context.Source.Settings);
            using var client = context.CreateHttpClient();
            var api = new PagedApi(client, context, uri => CreateGetRequest(uri, authHeader));
            var comments = new Uri(baseUri, $"api/v2/tickets/{Uri.EscapeDataString(ticketId)}/comments.json?page[size]=100");
            await foreach (var comment in api.ListAsync(comments, PagedApi.In("comments"), Next, cancellationToken, CoverageScopes.Content))
            {
                if (text.Length >= maxBytes) break;
                if ((comment.Text("plain_body") ?? comment.Text("body")) is { Length: > 0 } body) text.Append("\n---\n").AppendLine(body);
            }
        }

        var written = Encoding.UTF8.GetBytes(text.ToString());
        return written.Length <= maxBytes ? written : written[..maxBytes];
    }

    private static readonly Func<ListPage, Uri?> Next = NextPage.Address(static root => root.Object("meta")?.Flag("has_more") == true ? root.Object("links")?.Text("next") : null);

    private async Task<ConnectorInventory> DiscoverLiveAsync(ConnectorContext context, CancellationToken ct)
    {
        var settings = context.Source.Settings;
        var baseUri = ValidateAndNormaliseEndpoint(settings.EndpointUrl);
        var (authHeader, _) = ResolveAuthHeader(settings);
        var region = settings.Region ?? "ap-southeast-2";
        var now = DateTimeOffset.UtcNow.ToString("O");
        var encrypted = baseUri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase);

        const string Kinds = "articles and tickets";
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, authHeader));
        var principals = new Dictionary<string, PrincipalRecord>(StringComparer.Ordinal);
        var assets = new List<DiscoveredAsset>();
        var helpCentreId = $"zendesk:help-center:{baseUri.Host}";
        var ticketsId = $"zendesk:tickets:{baseUri.Host}";

        // An agent can be limited to the tickets of their own groups.
        var agents = new List<string>();
        var groupNames = new Dictionary<string, string>(StringComparer.Ordinal);
        var groupMembers = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        await foreach (var user in api.ListAsync(new Uri(baseUri, "api/v2/users.json?role[]=agent&role[]=admin&page[size]=100"), PagedApi.In("users"), Next, ct, CoverageScopes.Identity))
        {
            if (Id(user, "id") is not { } userId || user.Flag("suspended") == true) continue;
            var id = $"zendesk:user:{userId}";
            principals.TryAdd(id, new PrincipalRecord(id, user.Text("name") ?? userId, "user", user.Text("email")));
            if (user.Text("role") == "admin" || user.Text("ticket_restriction") is null) agents.Add(id);
        }

        await foreach (var group in api.ListAsync(new Uri(baseUri, "api/v2/groups.json?page[size]=100"), PagedApi.In("groups"), Next, ct, CoverageScopes.Identity))
        {
            if (Id(group, "id") is { } groupId) groupNames[groupId] = group.Text("name") ?? groupId;
        }

        await foreach (var membership in api.ListAsync(new Uri(baseUri, "api/v2/group_memberships.json?page[size]=100"), PagedApi.In("group_memberships"), Next, ct, CoverageScopes.Identity))
        {
            if (Id(membership, "group_id") is not { } groupId || Id(membership, "user_id") is not { } userId || !principals.ContainsKey($"zendesk:user:{userId}")) continue;
            if (!groupMembers.TryGetValue(groupId, out var members)) groupMembers[groupId] = members = [];
            members.Add($"zendesk:user:{userId}");
        }

        var everyAgent = new PrincipalRecord(
            "zendesk:group:all-support-agents", "Agents who can see every ticket", "group", MemberIds: agents.Count > 0 ? agents : null, MemberCount: agents.Count > 0 ? agents.Count : null, BroadScope: agents.Count is 0 or >= 50);

        // Articles. One without a segment is for everyone, unless the help centre itself needs a sign-in.
        var segments = new Dictionary<string, PrincipalRecord>(StringComparer.Ordinal);
        bool? isOpen = null;
        await foreach (var article in api.ListAsync(new Uri(baseUri, "api/v2/help_center/articles.json?page[size]=100"), PagedApi.In("articles"), Next, ct))
        {
            if (api.IsFull(assets.Count, Kinds)) break;
            if (Id(article, "id") is not { } id) continue;
            PrincipalRecord audience;
            if (article.Flag("draft") == true)
            {
                audience = everyAgent;
            }
            else if (Id(article, "user_segment_id") is { } segmentId)
            {
                if (!segments.TryGetValue(segmentId, out audience!))
                {
                    var segment = (await api.GetAsync(new Uri(baseUri, $"api/v2/help_center/user_segments/{segmentId}.json"), ct, CoverageScopes.Identity))?.Object("user_segment");
                    var customers = segment?.Text("user_type") == "signed_in_users";
                    segments[segmentId] = audience = new PrincipalRecord($"zendesk:segment:{segmentId}", $"People in the segment {segment?.Text("name") ?? segmentId}", "group", External: customers, BroadScope: customers);
                }
            }
            else
            {
                isOpen ??= await api.AnyoneCanReadAsync(new Uri(baseUri, $"api/v2/help_center/articles/{id}.json"), ct);
                audience = isOpen.Value
                    ? new PrincipalRecord("zendesk:principal:public-help-center", "Anyone, without signing in", "anonymous", External: true, BroadScope: true)
                    : new PrincipalRecord("zendesk:principal:signed-in", "Everyone who can sign in to the help centre", "group", External: true, BroadScope: true);
            }

            var body = $"# Help Center Article #{id}: {article.Text("title")}\n\n{StripHtml(article.Text("body") ?? string.Empty)}\n";
            assets.Add(Asset($"zendesk:article:{id}", article.Text("html_url") ?? baseUri.AbsoluteUri, helpCentreId, $"Zendesk Help Center: {baseUri.Host}", $"KB-{id}.md", "help-center", body, article.Text("updated_at"),
                [Grant(audience, audience.Type == "anonymous" ? "zendesk-public-article" : "zendesk-article-segment", helpCentreId)], new() { ["inlineBody"] = body }));
        }

        // The export includes tickets that Zendesk has archived, which its ordinary list leaves out.
        var export = new Uri(baseUri, "api/v2/incremental/tickets/cursor.json?start_time=1");
        await foreach (var ticket in api.ListAsync(export, PagedApi.In("tickets"), NextPage.Address(static root => root.Flag("end_of_stream") == true ? null : root.Text("after_url")), ct))
        {
            if (api.IsFull(assets.Count, Kinds)) break;
            if (Id(ticket, "id") is not { } id || ticket.Text("status") == "deleted") continue;
            var grants = new List<AccessGrant> { Grant(everyAgent, "zendesk-all-agents-queue", ticketsId) };
            if (Id(ticket, "group_id") is { } groupId)
            {
                var members = groupMembers.GetValueOrDefault(groupId);
                grants.Add(Grant(
                    new PrincipalRecord($"zendesk:group:{groupId}", $"Zendesk group {groupNames.GetValueOrDefault(groupId, groupId)}", "group", MemberIds: members, MemberCount: members?.Count),
                    "zendesk-ticket-group", ticketsId));
            }

            var body = $"# Zendesk Ticket #{id}: {ticket.Text("subject")}\n\n{ticket.Text("description")}\n";
            assets.Add(Asset($"zendesk:ticket:{id}", new Uri(baseUri, $"agent/tickets/{id}").AbsoluteUri, ticketsId, $"Zendesk Support Tickets: {baseUri.Host}", $"ZD-{id}.md", "tickets", body, ticket.Text("updated_at"),
                grants, new() { ["inlineBody"] = body, ["ticketId"] = id }));
        }

        return new ConnectorInventory(
            ConnectorTypes.ZendeskSupport,
            context.Source.Id,
            "live",
            now,
            principals.Values.ToList(),
            [
                new RepositoryRecord(
                    helpCentreId, context.Source.Id, ConnectorTypes.ZendeskSupport, $"Zendesk Help Center: {baseUri.Host}",
                    new Uri(baseUri, "hc").AbsoluteUri, "zendesk-help-center", encrypted, isOpen == true, true,
                    new Dictionary<string, string> { ["host"] = baseUri.Host, ["region"] = region }, [], Region: region,
                    PublicAccessReason: isOpen == true ? "Published Help Center articles have no User Segment restriction" : null),
                new RepositoryRecord(
                    ticketsId, context.Source.Id, ConnectorTypes.ZendeskSupport, $"Zendesk Support Tickets: {baseUri.Host}",
                    new Uri(baseUri, "agent").AbsoluteUri, "zendesk-tickets", encrypted, false, true,
                    new Dictionary<string, string> { ["host"] = baseUri.Host, ["region"] = region }, [], Region: region),
            ],
            assets,
            []);

        static string? Id(JsonElement item, string name) => item.TryGetProperty(name, out var id) && id.ValueKind == JsonValueKind.Number ? id.ToString() : null;

        AccessGrant Grant(PrincipalRecord who, string mechanism, string target)
        {
            principals.TryAdd(who.Id, who);
            return new AccessGrant(
                $"{mechanism}:{target}:{who.Id}", who.Id, who.DisplayName, who.Type, "read", mechanism, target, $"{who.DisplayName} can read it",
                External: who.External, Anonymous: who.Type == "anonymous", LinkScope: who.Type == "anonymous" ? "anonymous" : null);
        }

        DiscoveredAsset Asset(string id, string uri, string repositoryId, string repositoryName, string name, string folder, string body, string? modified, List<AccessGrant> grants, Dictionary<string, string> metadata) => new(
            Id: id,
            CanonicalUri: uri,
            SourceId: context.Source.Id,
            ConnectorType: ConnectorTypes.ZendeskSupport,
            RepositoryId: repositoryId,
            RepositoryName: repositoryName,
            Name: name,
            Path: $"/{folder}/{name}",
            MimeType: "text/markdown",
            SizeBytes: Encoding.UTF8.GetByteCount(body),
            LastModifiedAt: modified ?? string.Empty,
            Grants: grants,
            Encrypted: encrypted,
            Metadata: metadata);
    }

    private static ConnectorInventory BuildFixtureInventory(string sourceId, string region)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");

        var anon = new PrincipalRecord("zendesk:principal:public-help-center", "Zendesk Public Help Center (Everyone)", "anonymous", External: true, BroadScope: true);
        var agents = new PrincipalRecord("zendesk:group:all-support-agents", "All Zendesk Support Agents", "group", BroadScope: true);
        var privacy = new PrincipalRecord("zendesk:group:privacy-secops-agents", "Restricted Privacy & SecOps Agents", "group", BroadScope: false);

        var kbRepoId = "zendesk:help-center:fixture";
        var tktRepoId = "zendesk:tickets:fixture";
        var privRepoId = "zendesk:tickets:fixture:privacy";

        var kbGrants = new List<AccessGrant>
        {
            new("zd-fix-kb-1", anon.Id, anon.DisplayName, anon.Type, "read", "zendesk-public-article", kbRepoId,
                "Public Help Center article accessible without sign-in (user_segment_id=null)", External: true, Anonymous: true, LinkScope: "anonymous"),
        };

        var agentGrants = new List<AccessGrant>
        {
            new("zd-fix-ag-1", agents.Id, agents.DisplayName, agents.Type, "read", "zendesk-all-agents-queue", tktRepoId,
                "Support ticket accessible across all Zendesk Support Agents"),
        };

        var privGrants = new List<AccessGrant>
        {
            new("zd-fix-pr-1", privacy.Id, privacy.DisplayName, privacy.Type, "read", "zendesk-restricted-group", privRepoId,
                "Restricted Privacy & SecOps Zendesk group"),
        };

        var repositories = new List<RepositoryRecord>
        {
            new(kbRepoId, sourceId, ConnectorTypes.ZendeskSupport, "Zendesk Help Center: support.agency.gov.au", "https://support.agency.gov.au/hc", "zendesk-help-center", true, true, true,
                new Dictionary<string, string> { ["portal"] = "help-center", ["region"] = region }, kbGrants, Region: region, PublicAccessReason: "Public Help Center article lacks User Segment restriction"),
            new(tktRepoId, sourceId, ConnectorTypes.ZendeskSupport, "Zendesk Support Tickets: General Queue", "https://support.agency.gov.au/agent", "zendesk-tickets", true, false, true,
                new Dictionary<string, string> { ["queue"] = "general", ["region"] = region }, agentGrants, Region: region),
            new(privRepoId, sourceId, ConnectorTypes.ZendeskSupport, "Zendesk Support Tickets: Privacy-Cleared", "https://support.agency.gov.au/agent/groups/privacy", "zendesk-tickets", true, false, true,
                new Dictionary<string, string> { ["queue"] = "privacy", ["region"] = region }, privGrants, Region: region),
        };

        var assets = new List<DiscoveredAsset>
        {
            new("zd:fix:kb:44102", "https://support.agency.gov.au/hc/en-au/articles/44102", sourceId, ConnectorTypes.ZendeskSupport, kbRepoId, "Zendesk Help Center: support.agency.gov.au", "KB-44102-Disbursement-Guide.md", "/help-center/KB-44102-Disbursement-Guide.md", "text/markdown", FixtureContentMap["zd:public:kb"].Length, now, kbGrants, Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "zd:public:kb" }),
            new("zd:fix:tkt:90418", "https://support.agency.gov.au/agent/tickets/90418", sourceId, ConnectorTypes.ZendeskSupport, tktRepoId, "Zendesk Support Tickets: General Queue", "ZD-90418-Medicare-Claim-Escalation.md", "/tickets/ZD-90418-Medicare-Claim-Escalation.md", "text/markdown", FixtureContentMap["zd:broad:ticket"].Length, now, agentGrants, Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "zd:broad:ticket" }),
            new("zd:fix:tkt:90425", "https://support.agency.gov.au/agent/tickets/90425", sourceId, ConnectorTypes.ZendeskSupport, privRepoId, "Zendesk Support Tickets: Privacy-Cleared", "ZD-90425-Privacy-Compliance-Check.md", "/tickets/ZD-90425-Privacy-Compliance-Check.md", "text/markdown", FixtureContentMap["zd:secops:clean"].Length, now, privGrants, Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "zd:secops:clean" }),
        };

        return new ConnectorInventory(ConnectorTypes.ZendeskSupport, sourceId, "fixture", now, [anon, agents, privacy], repositories, assets, []);
    }

    private static (AuthenticationHeaderValue Auth, string Identity) ResolveAuthHeader(SourceSettings settings)
    {
        var envVar = settings.DelegatedTokenEnvVar?.Trim();
        if (string.IsNullOrWhiteSpace(envVar))
        {
            throw new InvalidOperationException("Zendesk live mode requires Settings.DelegatedTokenEnvVar ('email/token:api_token' or Bearer OAuth token).");
        }

        var raw = Environment.GetEnvironmentVariable(envVar);
        if (string.IsNullOrWhiteSpace(raw))
        {
            throw new InvalidOperationException($"Zendesk credential environment variable '{envVar}' is not set.");
        }

        var trimmed = raw.Trim();
        if (trimmed.Contains(':', StringComparison.Ordinal) && !trimmed.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            return (new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes(trimmed))), $"env:{envVar} (Basic)");
        }

        var bearer = trimmed.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)
            ? trimmed["Bearer ".Length..].Trim()
            : trimmed;
        return (new AuthenticationHeaderValue("Bearer", bearer), $"env:{envVar} (Bearer)");
    }

    private static HttpRequestMessage CreateGetRequest(Uri uri, AuthenticationHeaderValue auth)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.UserAgent.ParseAdd("Riffle-DSPM-Scanner/1.0");
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        req.Headers.Authorization = auth;
        return req;
    }

    private static string StripHtml(string html)
    {
        if (string.IsNullOrWhiteSpace(html)) return string.Empty;
        var text = HtmlTagRegex().Replace(html, " ");
        return System.Net.WebUtility.HtmlDecode(text).Trim();
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);

    [GeneratedRegex(@"<[^>]+>", RegexOptions.CultureInvariant)]
    private static partial Regex HtmlTagRegex();
}
