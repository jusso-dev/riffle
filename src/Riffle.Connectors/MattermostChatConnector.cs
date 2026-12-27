using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only Mattermost Self-Hosted / Team / Enterprise Edition connector
/// (REST API v4: GET /api/v4/users/me, /api/v4/teams, /api/v4/teams/{id}/channels,
/// /api/v4/channels/{id}/posts?per_page=N).
/// Zero write verbs are ever issued, credentials are read only from environment variables,
/// SSRF cloud metadata targets are blocked, and made-up Australian fixtures work offline.
/// </summary>
public sealed class MattermostChatConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.MattermostChat;

    /// <summary>How far back to read in each channel, newest first, unless the source says otherwise.</summary>
    private const int DefaultPosts = 5_000;

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["mm:ops:support"] =
            "# Mattermost Channel: agency-ops / ops-support (Open Channel)\n\n" +
            "- [2026-12-25T01:10:00Z] helpdesk.agent: OFFICIAL: Sensitive - Escalated payroll import ticket.\n" +
            "- [2026-12-25T01:11:00Z] payroll.eng: Failing citizen Tax File Number: 123 456 782 (Order Ref: 865 414 088).\n" +
            "- [2026-12-25T01:12:00Z] dba.oncall: Repro connection string: postgresql://payroll_svc:S3cur3MmDb99!@db-sydney.internal:5432/payroll\n",
        ["mm:ops:incident"] =
            "# Mattermost Channel: agency-public-collab / incident-triage (Open Invite Team)\n\n" +
            "- [2026-12-25T03:05:00Z] triage.lead: Shared patient record sample: Medicare Number 2428 77910 1.\n" +
            "- [2026-12-25T03:06:00Z] triage.lead: Temporary export link: https://agency-payroll-au.s3.ap-southeast-2.amazonaws.com/export.csv?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIA3X9Q7M2N4P8R6T1W%2F20261225%2Fap-southeast-2%2Fs3%2Faws4_request&X-Amz-Signature=9f3c7e1a5b2d8046e1c9a3f7d5b208469f3c7e1a5b2d8046e1c9a3f7d5b20846\n",
        ["mm:secops:cleared"] =
            "# Mattermost Channel: secops / secops-cleared (Private Channel)\n\n" +
            "- [2026-12-25T04:00:00Z] secops.lead: Weekly ISM-1815 audit hash-chain verification passed with zero anomalies.\n",
    };

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Mattermost", _ =>
        {
            var server = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
            var (signIn, identity) = ResolveAuthHeader(context.Source.Settings);
            return new Question(server, () => CreateGetRequest(new Uri(server, "api/v4/teams?page=0&per_page=1"), signIn), identity);
        }, cancellationToken);

    public async Task<ConnectorInventory> DiscoverAsync(
        ConnectorContext context,
        CancellationToken cancellationToken = default)
    {
        if (IsFixtureMode(context.Source.Settings))
        {
            return BuildFixtureInventory(context.Source.Id, context.Source.Settings.Region ?? "sovereign-onprem");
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

        if (asset.Metadata is null || !asset.Metadata.TryGetValue("channelId", out var channelId))
        {
            return [];
        }

        var baseUri = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
        var (authHeader, _) = ResolveAuthHeader(context.Source.Settings);
        var limit = context.Source.Settings.MaxSampleRows ?? DefaultPosts;
        var channelLabel = asset.Metadata.TryGetValue("channelLabel", out var lbl) ? lbl : asset.Name;
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, authHeader));
        var transcript = new StringBuilder($"# Mattermost Channel: {channelLabel}\n\n");
        var read = 0;
        var posts = new Uri(baseUri, $"api/v4/channels/{Uri.EscapeDataString(channelId)}/posts?page=0&per_page=200");
        await foreach (var post in api.ListAsync(posts, Posts, NextPage.PageNumber("page", 0), cancellationToken, CoverageScopes.Content))
        {
            if (read >= limit || transcript.Length >= maxBytes)
            {
                asset.MarkSampled();
                break;
            }

            read++;
            if (post.Text("type") is { Length: > 0 } || post.Text("message") is not { Length: > 0 } message) continue; // Joins, leaves and other system posts.
            var at = post.Whole("create_at") is { } ms ? DateTimeOffset.FromUnixTimeMilliseconds(ms).ToString("O") : string.Empty;
            transcript.Append("- [").Append(at).Append("] ").Append(post.Text("user_id") ?? "member").Append(": ").AppendLine(message.Trim());
        }

        var raw = Encoding.UTF8.GetBytes(transcript.ToString());
        return raw.Length <= maxBytes ? raw : raw[..maxBytes];
    }

    /// <summary>Posts come as a set, with their order listed beside it.</summary>
    private static IEnumerable<JsonElement> Posts(JsonElement root) =>
        root.Object("posts") is { } posts ? root.Strings("order").Where(id => posts.TryGetProperty(id, out _)).Select(id => posts.GetProperty(id)) : [];

    public static Uri ValidateAndNormaliseEndpoint(string? rawEndpoint) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(rawEndpoint);

    private async Task<ConnectorInventory> DiscoverLiveAsync(
        ConnectorContext context,
        CancellationToken cancellationToken)
    {
        var baseUri = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
        var (authHeader, _) = ResolveAuthHeader(context.Source.Settings);
        var region = context.Source.Settings.Region ?? "sovereign-onprem";
        var encrypted = baseUri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase);
        var allowlist = context.Source.Settings.IncludeSites is { Count: > 0 }
            ? new HashSet<string>(context.Source.Settings.IncludeSites.Select(static s => s.Trim()), StringComparer.OrdinalIgnoreCase)
            : null;

        var nowIso = DateTimeOffset.UtcNow.ToString("O");
        var repositories = new List<RepositoryRecord>();
        var assets = new List<DiscoveredAsset>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var principals = new Dictionary<string, PrincipalRecord>(StringComparer.Ordinal);

        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, authHeader));
        await foreach (var team in api.ListAsync(new Uri(baseUri, "api/v4/teams?page=0&per_page=200"), PagedApi.Array, NextPage.PageNumber("page", 0), cancellationToken, required: true))
        {
            if (team.Text("id") is not { } teamId || team.Text("name") is not { Length: > 0 } teamName) continue;
            var teamDisplay = team.Text("display_name") is { Length: > 0 } display ? display : teamName;
            var repoId = $"mm:{context.Source.Id}:team:{teamName}";
            var repoName = $"Mattermost Team: {teamDisplay} ({teamName})";

            // Anyone with an account can join such a team by themselves, which is not the same as being public.
            var open = team.Flag("allow_open_invite") == true;
            var people = open
                ? new PrincipalRecord("principal:mm:everyone", "Everyone with a Mattermost account", "group", BroadScope: true)
                : new PrincipalRecord($"principal:mm:team:{teamId}", $"Everyone in the team {teamDisplay}", "group", BroadScope: true, MemberIds: await ReadMembersAsync($"in_team={Uri.EscapeDataString(teamId)}"));

            repositories.Add(new RepositoryRecord(
                Id: repoId,
                SourceId: context.Source.Id,
                ConnectorType: ConnectorType,
                Name: repoName,
                Location: new Uri(baseUri, teamName).AbsoluteUri,
                Kind: "mattermost-team",
                Encrypted: encrypted,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string>(StringComparer.Ordinal) { ["teamId"] = teamId, ["teamName"] = teamName, ["allowOpenInvite"] = open ? "true" : "false" },
                Grants: [],
                Region: region,
                EncryptionDetails: encrypted ? "HTTPS TLS in transit" : "Plaintext HTTP endpoint (unencrypted)"));

            // Mattermost lists private channels apart from the others, and only to an administrator.
            foreach (var kind in new[] { "channels", "channels/private" })
            {
                var channels = new Uri(baseUri, $"api/v4/teams/{Uri.EscapeDataString(teamId)}/{kind}?page=0&per_page=200");
                await foreach (var channel in api.ListAsync(channels, PagedApi.Array, NextPage.PageNumber("page", 0), cancellationToken))
                {
                    if (api.IsFull(assets.Count, "channels")) break;
                    if (channel.Text("id") is not { } channelId || channel.Text("name") is not { Length: > 0 } channelName || channel.Text("type") is not ("O" or "P")) continue;
                    if (allowlist is not null && !allowlist.Contains(teamName) && !allowlist.Contains(channelName) && !allowlist.Contains($"{teamName}/{channelName}")) continue;

                    var assetId = $"mm:{context.Source.Id}:ch:{channelId}";
                    if (!seen.Add(assetId)) continue;
                    var isOpen = channel.Text("type") == "O";
                    var audience = isOpen
                        ? people
                        : new PrincipalRecord($"principal:mm:channel:{channelId}", $"People in the private channel {channelName}", "group", MemberIds: await ReadMembersAsync($"in_channel={Uri.EscapeDataString(channelId)}"));
                    principals.TryAdd(audience.Id, audience);
                    assets.Add(new DiscoveredAsset(
                        Id: assetId,
                        CanonicalUri: new Uri(baseUri, $"{teamName}/channels/{channelName}").AbsoluteUri,
                        SourceId: context.Source.Id,
                        ConnectorType: ConnectorType,
                        RepositoryId: repoId,
                        RepositoryName: repoName,
                        Name: $"{channelName}.md",
                        Path: $"{teamName}/channels/{channelName}.md",
                        MimeType: "text/markdown",
                        SizeBytes: 0,
                        LastModifiedAt: channel.Whole("last_post_at") is { } ms && ms > 0 ? DateTimeOffset.FromUnixTimeMilliseconds(ms).ToString("O") : string.Empty,
                        Grants:
                        [
                            new AccessGrant(
                                $"grant:{assetId}:{audience.Id}", audience.Id, audience.DisplayName, audience.Type, "read", isOpen ? "mattermost-open-channel" : "mattermost-private-channel", assetId,
                                $"{audience.DisplayName} can read {channelName}"),
                        ],
                        OwnerDisplayName: teamDisplay,
                        Encrypted: encrypted,
                        Metadata: new Dictionary<string, string>(StringComparer.Ordinal)
                        {
                            ["channelId"] = channelId,
                            ["channelLabel"] = $"{teamName} / {channelName} ({(isOpen ? "Open Channel" : "Private Channel")})",
                        }));
                }
            }

            if (api.IsFull(assets.Count, "channels")) break;
        }

        return new ConnectorInventory(ConnectorType, context.Source.Id, "live", nowIso, principals.Values.ToList(), repositories, assets, []);

        async Task<List<string>?> ReadMembersAsync(string where)
        {
            var members = new List<string>();
            await foreach (var user in api.ListAsync(new Uri(baseUri, $"api/v4/users?{where}&page=0&per_page=200"), PagedApi.Array, NextPage.PageNumber("page", 0), cancellationToken, CoverageScopes.Identity))
            {
                if (user.Text("id") is not { } userId) continue;
                var guest = user.Text("roles")?.Contains("system_guest", StringComparison.Ordinal) == true;
                var id = $"principal:mm:user:{userId}";
                principals.TryAdd(id, new PrincipalRecord(id, user.Text("username") ?? userId, guest ? "external-guest" : "user", user.Text("email"), External: guest));
                members.Add(id);
            }

            return members.Count > 0 ? members : null;
        }
    }

    private ConnectorInventory BuildFixtureInventory(string sourceId, string region)
    {
        var now = DateTimeOffset.UtcNow;
        var nowIso = now.ToString("O");

        var opsRepoId = $"mm:{sourceId}:team:agency-ops";
        var collabRepoId = $"mm:{sourceId}:team:agency-public-collab";
        var secopsRepoId = $"mm:{sourceId}:team:secops";

        var secopsLead = new PrincipalRecord("principal:mm:secops-lead", "SecOps Duty Lead", "user", Email: "secops.lead@sovereign-agency.gov.au");
        var allStaff = new PrincipalRecord("principal:mm:all-agency-ops", "All Agency Ops Mattermost Members", "group", MemberIds: [secopsLead.Id], MemberCount: 310, BroadScope: true);
        var openInvite = new PrincipalRecord("principal:mm:open-invite", "Open-Invite Mattermost Team (Self-Registration)", "anonymous-link", External: true, BroadScope: true);
        var secopsGroup = new PrincipalRecord("principal:mm:secops-cleared", "SecOps Cleared Channel Members", "group", MemberIds: [secopsLead.Id], MemberCount: 8, BroadScope: false);

        var opsGrant = new AccessGrant($"grant:{opsRepoId}:all", allStaff.Id, allStaff.DisplayName, "group", "read", "group-acl", opsRepoId, "Open channel readable by all Agency Ops members");
        var collabAnonGrant = new AccessGrant($"grant:{collabRepoId}:anon", openInvite.Id, openInvite.DisplayName, "anonymous-link", "read", "anonymous-link", collabRepoId, "Open-invite team permits unvetted self-registration", External: true, Anonymous: true, LinkScope: "anonymous");
        var collabAllGrant = new AccessGrant($"grant:{collabRepoId}:all", allStaff.Id, allStaff.DisplayName, "group", "read", "group-acl", collabRepoId, "Open channel readable by all collaboration members");
        var secopsGrant = new AccessGrant($"grant:{secopsRepoId}:priv", secopsGroup.Id, secopsGroup.DisplayName, "group", "read", "group-acl", secopsRepoId, "Private SecOps channel limited to cleared personnel");

        var repositories = new List<RepositoryRecord>
        {
            new(opsRepoId, sourceId, ConnectorType, "Mattermost Team: Agency Ops (agency-ops)", "https://chat.sovereign-agency.gov.au/agency-ops", "mattermost-team", Encrypted: true, PublicAccessEnabled: false, Managed: true, Tags: new Dictionary<string, string>(StringComparer.Ordinal) { ["teamName"] = "agency-ops" }, Grants: [opsGrant], Region: region, EncryptionDetails: "HTTPS TLS 1.3 + sovereign DB encryption"),
            new(collabRepoId, sourceId, ConnectorType, "Mattermost Team: Public Collaboration (agency-public-collab)", "https://chat.sovereign-agency.gov.au/agency-public-collab", "mattermost-team", Encrypted: true, PublicAccessEnabled: true, Managed: true, Tags: new Dictionary<string, string>(StringComparer.Ordinal) { ["teamName"] = "agency-public-collab" }, Grants: [collabAnonGrant, collabAllGrant], Region: region, EncryptionDetails: "HTTPS TLS 1.3", PublicAccessReason: "Open team invite enabled (allow_open_invite=true)"),
            new(secopsRepoId, sourceId, ConnectorType, "Mattermost Team: SecOps (secops)", "https://chat.sovereign-agency.gov.au/secops", "mattermost-team", Encrypted: true, PublicAccessEnabled: false, Managed: true, Tags: new Dictionary<string, string>(StringComparer.Ordinal) { ["teamName"] = "secops" }, Grants: [secopsGrant], Region: region, EncryptionDetails: "HTTPS TLS 1.3 + sovereign DB encryption"),
        };

        var supportId = $"mm:{sourceId}:ch:ops-support";
        var incidentId = $"mm:{sourceId}:ch:incident-triage";
        var clearedId = $"mm:{sourceId}:ch:secops-cleared";

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: supportId,
                CanonicalUri: "https://chat.sovereign-agency.gov.au/agency-ops/channels/ops-support",
                SourceId: sourceId,
                ConnectorType: ConnectorType,
                RepositoryId: opsRepoId,
                RepositoryName: "Mattermost Team: Agency Ops (agency-ops)",
                Name: "ops-support.md",
                Path: "agency-ops/channels/ops-support.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["mm:ops:support"]).Length,
                LastModifiedAt: now.AddHours(-3).ToString("O"),
                Grants: [opsGrant with { Id = $"grant:{supportId}:all", TargetResourceId = supportId }],
                OwnerDisplayName: "Agency Ops",
                Encrypted: true,
                Metadata: new Dictionary<string, string>(StringComparer.Ordinal) { ["fixtureKey"] = "mm:ops:support" }),
            new(
                Id: incidentId,
                CanonicalUri: "https://chat.sovereign-agency.gov.au/agency-public-collab/channels/incident-triage",
                SourceId: sourceId,
                ConnectorType: ConnectorType,
                RepositoryId: collabRepoId,
                RepositoryName: "Mattermost Team: Public Collaboration (agency-public-collab)",
                Name: "incident-triage.md",
                Path: "agency-public-collab/channels/incident-triage.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["mm:ops:incident"]).Length,
                LastModifiedAt: now.AddHours(-1).ToString("O"),
                Grants:
                [
                    collabAnonGrant with { Id = $"grant:{incidentId}:anon", TargetResourceId = incidentId },
                    collabAllGrant with { Id = $"grant:{incidentId}:all", TargetResourceId = incidentId },
                ],
                OwnerDisplayName: "Public Collaboration",
                Encrypted: true,
                Metadata: new Dictionary<string, string>(StringComparer.Ordinal) { ["fixtureKey"] = "mm:ops:incident" }),
            new(
                Id: clearedId,
                CanonicalUri: "https://chat.sovereign-agency.gov.au/secops/channels/secops-cleared",
                SourceId: sourceId,
                ConnectorType: ConnectorType,
                RepositoryId: secopsRepoId,
                RepositoryName: "Mattermost Team: SecOps (secops)",
                Name: "secops-cleared.md",
                Path: "secops/channels/secops-cleared.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["mm:secops:cleared"]).Length,
                LastModifiedAt: now.AddMinutes(-30).ToString("O"),
                Grants: [secopsGrant with { Id = $"grant:{clearedId}:priv", TargetResourceId = clearedId }],
                OwnerPrincipalId: secopsLead.Id,
                OwnerDisplayName: secopsLead.DisplayName,
                DeclaredLabel: PspfLevels.Official,
                Encrypted: true,
                Metadata: new Dictionary<string, string>(StringComparer.Ordinal) { ["fixtureKey"] = "mm:secops:cleared" }),
        };

        return new ConnectorInventory(ConnectorType, sourceId, "fixture", nowIso, [allStaff, openInvite, secopsGroup, secopsLead], repositories, assets, []);
    }

    private static (AuthenticationHeaderValue Auth, string Identity) ResolveAuthHeader(SourceSettings settings)
    {
        var tokenEnv = string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar)
            ? "RIFFLE_MATTERMOST_TOKEN"
            : settings.DelegatedTokenEnvVar.Trim();

        var token = Environment.GetEnvironmentVariable(tokenEnv);
        if (string.IsNullOrWhiteSpace(token))
        {
            throw new InvalidOperationException($"Mattermost bearer token environment variable '{tokenEnv}' is not set.");
        }

        return (new AuthenticationHeaderValue("Bearer", token.Trim()), $"env:{tokenEnv}");
    }

    private static HttpRequestMessage CreateGetRequest(Uri url, AuthenticationHeaderValue auth)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, url);
        req.Headers.Authorization = auth;
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        req.Headers.UserAgent.ParseAdd("Riffle-DSPM-Scanner/1.0");
        return req;
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
