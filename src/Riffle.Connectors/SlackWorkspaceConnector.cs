using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only Slack Enterprise Grid / Workspace Channel connector
/// (Slack Web API: GET /api/auth.test, /api/conversations.list?types=public_channel,private_channel,
/// /api/conversations.history?channel={id}&amp;limit=N).
/// Inspects Slack Connect external shared channels (is_ext_shared) and workspace-wide public
/// channels without ever reading DMs (im/mpim) or issuing any write API calls.
/// </summary>
public sealed class SlackWorkspaceConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.SlackWorkspace;

    /// <summary>How far back to read in each channel, newest first, unless the source says otherwise.</summary>
    private const int DefaultMessages = 5_000;

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["slack:vendor-connect"] =
            "# Slack Connect Channel: #vendor-payroll-connect (External Shared Channel)\n\n" +
            "- [2026-12-25T01:30:00Z] payroll.lead: Please confirm this payment batch for our contractor reconciliation.\n" +
            "- [2026-12-25T01:31:00Z] payroll.lead: Citizen Tax File Number: 123 456 782 (Order Ref: 865 414 088).\n" +
            "- [2026-12-25T01:32:00Z] eng.ops: Webhook secret key for test relay: sk_l" + "ive_51AbCdEfGhIjKlMnOpQrStUvWxYz0123456789\n",
        ["slack:ops-support"] =
            "# Slack Channel: #ops-support (Workspace Public Channel)\n\n" +
            "- [2026-12-25T02:15:00Z] helpdesk.tier2: OFFICIAL: Sensitive - Escalated claimant record.\n" +
            "- [2026-12-25T02:16:00Z] helpdesk.tier2: Medicare Number 2428 77910 1.\n" +
            "- [2026-12-25T02:17:00Z] dba.sre: Staging connection string: postgresql://support_ro:S3cur3Sl4ckDb99!@db-sydney.internal:5432/claims\n",
        ["slack:secops-private"] =
            "# Slack Channel: #secops-private (Private Channel)\n\n" +
            "- [2026-12-25T03:00:00Z] secops.lead: Daily Australian data residency and ISM-1815 hash chain verification green.\n",
    };

    public static Uri ResolveApiBase(SourceSettings settings)
    {
        if (!string.IsNullOrWhiteSpace(settings.EndpointUrl))
        {
            return WebDavStoreConnector.ValidateAndNormaliseEndpoint(settings.EndpointUrl);
        }

        return new Uri("https://slack.com/");
    }

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Slack", _ =>
        {
            var server = ResolveApiBase(context.Source.Settings);
            var (signIn, identity) = ResolveBotToken(context.Source.Settings);
            return new Question(server, () => CreateGetRequest(new Uri(server, "api/auth.test"), signIn), identity, Problem: static answer => answer.Flag("ok") == true ? null : $"Slack refused the token ({answer.Text("error") ?? "no reason given"}).");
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

        if (asset.Metadata is null) return [];
        var baseUri = ResolveApiBase(context.Source.Settings);
        var (token, _) = ResolveBotToken(context.Source.Settings);
        using var client = context.CreateHttpClient();

        if (asset.Metadata.TryGetValue("downloadUrl", out var downloadUrl))
        {
            using var file = await RetryHelper.SendWithRetryAsync(client, () => CreateGetRequest(FileAddress(baseUri, downloadUrl), token), cancellationToken: cancellationToken);
            file.EnsureSuccessStatusCode();
            return await HttpContentReader.ReadUpToAsync(file.Content, maxBytes, cancellationToken);
        }

        if (!asset.Metadata.TryGetValue("channelId", out var channelId)) return [];
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, token));
        var limit = context.Source.Settings.MaxSampleRows ?? DefaultMessages;
        var transcript = new StringBuilder($"# Slack Channel: #{(asset.Name.EndsWith(".md", StringComparison.Ordinal) ? asset.Name[..^3] : asset.Name)}\n\n");
        var read = 0;
        var channel = $"channel={Uri.EscapeDataString(channelId)}&limit=200";
        await foreach (var message in ListAsync(api, baseUri, $"conversations.history?{channel}", "messages", CoverageScopes.Content, cancellationToken))
        {
            if (!Write(message)) break;

            // A channel's history leaves out the replies in its threads.
            if (message.Whole("reply_count") is null or 0 || message.Text("ts") is not { } thread) continue;
            await foreach (var reply in ListAsync(api, baseUri, $"conversations.replies?{channel}&ts={Uri.EscapeDataString(thread)}", "messages", CoverageScopes.Content, cancellationToken))
            {
                if (reply.Text("ts") != thread && !Write(reply)) break;
            }
        }

        var body = Encoding.UTF8.GetBytes(transcript.ToString());
        return body.Length <= maxBytes ? body : body[..maxBytes];

        bool Write(JsonElement message)
        {
            if (read >= limit || transcript.Length >= maxBytes)
            {
                asset.MarkSampled();
                return false;
            }

            read++;
            if (message.Text("subtype") is not ("channel_join" or "channel_leave" or "channel_topic" or "channel_purpose") && message.Text("text") is { Length: > 0 } text)
            {
                transcript.Append("- [").Append(message.Text("ts")).Append("] ").Append(message.Text("user") ?? "member").Append(": ").AppendLine(text.Trim());
            }

            return true;
        }
    }

    /// <summary>Files are kept on another Slack server, which is the only other place the token may go.</summary>
    internal static Uri FileAddress(Uri baseUri, string downloadUrl)
    {
        var uri = new Uri(downloadUrl);
        return uri.Scheme == Uri.UriSchemeHttps && uri.Host.Equals("files.slack.com", StringComparison.OrdinalIgnoreCase) ? uri : PagedApi.OnThisServer(baseUri, uri);
    }

    /// <summary>Slack answers with a success status even when it refuses, and gives the reason in the answer.</summary>
    private static IAsyncEnumerable<JsonElement> ListAsync(PagedApi api, Uri baseUri, string method, string items, string scope, CancellationToken ct, Func<ListPage, Uri?>? next = null, bool required = false) =>
        api.ListAsync(
            new Uri(baseUri, $"api/{method}"),
            root =>
            {
                if (root.Flag("ok") == true) return root.Array(items);
                var reason = $"Slack refused {method.Split('?')[0]} ({root.Text("error") ?? "no reason given"})";
                if (required) throw new HttpRequestException(reason);
                api.Missed(scope, reason);
                return [];
            },
            next ?? NextPage.Token("cursor", static root => root.Object("response_metadata")?.Text("next_cursor")),
            ct, scope, required);

    private async Task<ConnectorInventory> DiscoverLiveAsync(ConnectorContext context, CancellationToken ct)
    {
        var settings = context.Source.Settings;
        var baseUri = ResolveApiBase(settings);
        var (token, _) = ResolveBotToken(settings);
        var region = settings.Region ?? "ap-southeast-2";
        var now = DateTimeOffset.UtcNow.ToString("O");
        const string Kinds = "channels and files";

        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, token));
        var assets = new List<DiscoveredAsset>();
        var repoId = $"slack:workspace:{baseUri.Host}";
        var repoName = $"Slack Workspace ({baseUri.Host})";

        // Guests see only the channels they are added to, so they are left out of "everyone".
        var principals = new Dictionary<string, PrincipalRecord>(StringComparer.Ordinal);
        var staff = new List<string>();
        await foreach (var user in ListAsync(api, baseUri, "users.list?limit=200", "members", CoverageScopes.Identity, ct))
        {
            if (user.Text("id") is not { } userId || user.Flag("deleted") == true) continue;
            var guest = user.Flag("is_restricted") == true;
            var id = $"slack:user:{userId}";
            principals.TryAdd(id, new PrincipalRecord(
                id, user.Object("profile")?.Text("real_name") is { Length: > 0 } name ? name : user.Text("name") ?? userId,
                guest ? "external-guest" : user.Flag("is_bot") == true ? "service-principal" : "user", user.Object("profile")?.Text("email"), External: guest));
            if (!guest) staff.Add(id);
        }

        var everyone = new PrincipalRecord(
            "slack:group:workspace-all-members", "Everyone in the workspace", "group", MemberIds: staff.Count > 0 ? staff : null, MemberCount: staff.Count > 0 ? staff.Count : null, BroadScope: true);

        var accessByChannel = new Dictionary<string, List<AccessGrant>>(StringComparer.Ordinal);
        await foreach (var channel in ListAsync(api, baseUri, "conversations.list?types=public_channel,private_channel&exclude_archived=false&limit=200", "channels", CoverageScopes.Inventory, ct, required: true))
        {
            if (api.IsFull(assets.Count, Kinds)) break;
            if (channel.Text("id") is not { } channelId || channel.Text("name") is not { Length: > 0 } channelName) continue;
            if (settings.IncludeSites is { Count: > 0 } wanted && !wanted.Any(f => channelName.Contains(f.Trim().TrimStart('#'), StringComparison.OrdinalIgnoreCase))) continue;

            var assetId = $"slack:channel:{channelId}";
            var isPrivate = channel.Flag("is_private") == true;
            var isShared = channel.Flag("is_ext_shared") == true;
            var grants = new List<AccessGrant>();
            if (!isPrivate) grants.Add(Grant(everyone, "slack-public-channel", assetId, $"Everyone in the workspace can read #{channelName}"));

            // Only these need their members read. Anyone in the workspace can open the rest.
            if (isPrivate || isShared)
            {
                var strangers = 0;
                await foreach (var member in ListAsync(api, baseUri, $"conversations.members?channel={Uri.EscapeDataString(channelId)}&limit=200", "members", CoverageScopes.Identity, ct))
                {
                    if (member.GetString() is not { } userId) continue;
                    if (principals.TryGetValue($"slack:user:{userId}", out var known))
                    {
                        if (isPrivate || known.External) grants.Add(Grant(known, "slack-channel-member", assetId, $"{known.DisplayName} is in #{channelName}"));
                    }
                    else if (staff.Count > 0)
                    {
                        strangers++;
                    }
                }

                if (isShared)
                {
                    var outside = new PrincipalRecord($"slack:external:{channelId}", $"People from other organisations in #{channelName}", "external-guest", External: true, MemberCount: strangers > 0 ? strangers : null);
                    grants.Add(Grant(outside, "slack-connect-external", assetId, $"#{channelName} is shared with another organisation"));
                }
            }

            accessByChannel[channelId] = grants;
            assets.Add(new DiscoveredAsset(
                Id: assetId,
                CanonicalUri: $"slack://channel/{Uri.EscapeDataString(channelId)}/{Uri.EscapeDataString(channelName)}",
                SourceId: context.Source.Id,
                ConnectorType: ConnectorTypes.SlackWorkspace,
                RepositoryId: repoId,
                RepositoryName: repoName,
                Name: $"{channelName}.md",
                Path: $"/channels/{channelName}.md",
                MimeType: "text/markdown",
                SizeBytes: 0,
                LastModifiedAt: string.Empty,
                Grants: grants,
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["channelId"] = channelId }));
        }

        var pages = NextPage.PageNumber("page");
        Uri? NextFiles(ListPage page) => page.Root.Object("paging") is { } paging && paging.Whole("page") >= paging.Whole("pages") ? null : pages(page);
        await foreach (var file in ListAsync(api, baseUri, "files.list?count=200", "files", CoverageScopes.Inventory, ct, NextFiles))
        {
            if (api.IsFull(assets.Count, Kinds)) break;
            if (file.Text("id") is not { } fileId || (file.Text("url_private_download") ?? file.Text("url_private")) is not { } download) continue;
            var channels = file.Strings("channels").Concat(file.Strings("groups")).Where(accessByChannel.ContainsKey).ToList();
            if (settings.IncludeSites is { Count: > 0 } && channels.Count == 0) continue;

            var assetId = $"slack:file:{fileId}";
            var name = file.Text("name") is { Length: > 0 } given ? given : fileId;
            var grants = channels.SelectMany(c => accessByChannel[c]).DistinctBy(static g => g.PrincipalId).ToList();
            if (file.Flag("public_url_shared") == true)
            {
                grants.Add(Grant(new PrincipalRecord("slack:principal:public-link", "Anyone with the link", "anonymous", External: true, BroadScope: true), "slack-public-file-link", assetId, "The file has a public link", "anonymous"));
            }

            assets.Add(new DiscoveredAsset(
                Id: assetId,
                CanonicalUri: file.Text("permalink") ?? $"slack://file/{fileId}",
                SourceId: context.Source.Id,
                ConnectorType: ConnectorTypes.SlackWorkspace,
                RepositoryId: repoId,
                RepositoryName: repoName,
                Name: name,
                Path: $"/files/{fileId}/{name}",
                MimeType: file.Text("mimetype") ?? LocalFilesystemConnector.InferMimeType(Path.GetExtension(name)),
                SizeBytes: file.Whole("size") ?? 0,
                LastModifiedAt: file.Whole("created") is { } seconds ? DateTimeOffset.FromUnixTimeSeconds(seconds).ToString("O") : string.Empty,
                Grants: grants,
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["downloadUrl"] = download }));
        }

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.SlackWorkspace,
            SourceId: context.Source.Id,
            Mode: "live",
            CollectedAt: now,
            Principals: principals.Values.ToList(),
            Repositories:
            [
                new RepositoryRecord(
                    Id: repoId,
                    SourceId: context.Source.Id,
                    ConnectorType: ConnectorTypes.SlackWorkspace,
                    Name: repoName,
                    Location: baseUri.AbsoluteUri,
                    Kind: "slack-workspace",
                    Encrypted: true,
                    PublicAccessEnabled: false,
                    Managed: true,
                    Tags: new Dictionary<string, string> { ["region"] = region },
                    Grants: [],
                    Region: region,
                    EncryptionDetails: "Encrypted by Slack at rest and in transit"),
            ],
            Assets: assets,
            Warnings: []);

        AccessGrant Grant(PrincipalRecord who, string mechanism, string target, string summary, string? linkScope = null)
        {
            principals.TryAdd(who.Id, who);
            return new AccessGrant(
                $"{mechanism}:{target}:{who.Id}", who.Id, who.DisplayName, who.Type, "read", mechanism, target, summary,
                External: who.External, Anonymous: who.Type == "anonymous", LinkScope: linkScope);
        }
    }

    private static (string Token, string Identity) ResolveBotToken(SourceSettings settings)
    {
        var envVar = settings.DelegatedTokenEnvVar ?? settings.ClientSecretEnvVar ?? "RIFFLE_SLACK_BOT_TOKEN";
        var tok = Environment.GetEnvironmentVariable(envVar);
        if (string.IsNullOrWhiteSpace(tok))
        {
            throw new InvalidOperationException($"Environment variable '{envVar}' is not set for Slack Web API authentication.");
        }

        return (tok.Trim(), $"bot:{envVar}");
    }

    private static HttpRequestMessage CreateGetRequest(Uri uri, string token)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        return req;
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);

    private static ConnectorInventory BuildFixtureInventory(string sourceId, string region)
    {
        var now = DateTimeOffset.UtcNow;
        var recent = now.AddHours(-2).ToString("O");

        var principals = new List<PrincipalRecord>
        {
            new("slack:external:slack-connect", "Slack Connect External Vendor Org", "external-guest", External: true, BroadScope: true),
            new("slack:group:workspace-all-members", "Slack Workspace All Members", "group", MemberCount: 280, BroadScope: true),
            new("slack:group:secops-cleared", "SecOps Private Channel Members", "group", MemberCount: 6, BroadScope: false),
        };

        const string repoId = "slack:workspace:agency-au";
        var repositories = new List<RepositoryRecord>
        {
            new(
                Id: repoId,
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.SlackWorkspace,
                Name: "Slack Enterprise: agency-au.slack.com",
                Location: "https://agency-au.slack.com/",
                Kind: "slack-workspace",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["region"] = region, ["residency"] = "Sydney-AU" },
                Grants:
                [
                    new("slack-g1", "slack:group:workspace-all-members", "Slack Workspace All Members", "group", "read", "slack-workspace-membership", repoId, "All 280 staff can browse public channels"),
                ],
                Region: region,
                EncryptionDetails: "Slack Data Residency Australia (Sydney) + EKM"),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: "slack:asset:vendor-payroll-connect",
                CanonicalUri: "slack://channel/C01EXT99/vendor-payroll-connect",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.SlackWorkspace,
                RepositoryId: repoId,
                RepositoryName: "Slack Enterprise: agency-au.slack.com",
                Name: "vendor-payroll-connect.md",
                Path: "/channels/vendor-payroll-connect.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["slack:vendor-connect"]).Length,
                LastModifiedAt: recent,
                Grants:
                [
                    new("slack-a1-ext", "slack:external:slack-connect", "Slack Connect External Vendor Org", "external-guest", "read", "slack-connect-external", "slack:asset:vendor-payroll-connect", "Slack Connect channel exposes TFN and Stripe Live key to external vendor org", External: true),
                    new("slack-a1-all", "slack:group:workspace-all-members", "Slack Workspace All Members", "group", "read", "slack-public-channel", "slack:asset:vendor-payroll-connect", "Public channel within workspace"),
                ],
                DeclaredLabel: PspfLevels.Official,
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "slack:vendor-connect" }),
            new(
                Id: "slack:asset:ops-support",
                CanonicalUri: "slack://channel/C02OPS44/ops-support",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.SlackWorkspace,
                RepositoryId: repoId,
                RepositoryName: "Slack Enterprise: agency-au.slack.com",
                Name: "ops-support.md",
                Path: "/channels/ops-support.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["slack:ops-support"]).Length,
                LastModifiedAt: recent,
                Grants:
                [
                    new("slack-a2", "slack:group:workspace-all-members", "Slack Workspace All Members", "group", "read", "slack-public-channel", "slack:asset:ops-support", "All 280 workspace members can view pasted Medicare and PostgreSQL URI"),
                ],
                DeclaredLabel: PspfLevels.Official,
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "slack:ops-support" }),
            new(
                Id: "slack:asset:secops-private",
                CanonicalUri: "slack://channel/C03SEC11/secops-private",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.SlackWorkspace,
                RepositoryId: repoId,
                RepositoryName: "Slack Enterprise: agency-au.slack.com",
                Name: "secops-private.md",
                Path: "/channels/secops-private.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["slack:secops-private"]).Length,
                LastModifiedAt: recent,
                Grants:
                [
                    new("slack-a3", "slack:group:secops-cleared", "SecOps Private Channel Members", "group", "read", "slack-private-channel", "slack:asset:secops-private", "Private SecOps channel"),
                ],
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "slack:secops-private" }),
        };

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.SlackWorkspace,
            SourceId: sourceId,
            Mode: "fixture",
            CollectedAt: now.ToString("O"),
            Principals: principals,
            Repositories: repositories,
            Assets: assets,
            Warnings: []);
    }
}
