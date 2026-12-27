using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only Microsoft Teams &amp; Exchange Online Mailbox connector
/// (Microsoft Graph REST v1.0: GET /v1.0/organization, /v1.0/teams, /v1.0/teams/{id}/channels,
/// /v1.0/teams/{id}/channels/{cid}/messages, /v1.0/users, /v1.0/users/{id}/messages).
/// Inspects Australian PSPF X-Protective-Marking email headers, external email recipients,
/// and org-wide Teams channels without ever sending, modifying, or deleting content.
/// </summary>
public sealed partial class M365TeamsMailConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.M365TeamsMail;
    public bool SharesAccounts => true;

    private readonly EntraTokenProvider _tokens = new();

    /// <summary>How far back to read in each channel, newest first, unless the source says otherwise.</summary>
    private const int DefaultPosts = 5_000;

    /// <summary>How many messages to list in each mailbox, newest first, unless the source says otherwise.</summary>
    private const int DefaultMessages = 500;


    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["m365tm:teams:general"] =
            "# Microsoft Teams Channel: Agency Operations / General (Org-Wide Public Team)\n\n" +
            "- [2026-12-25T01:15:00Z] claire.barton@agency.gov.au: OFFICIAL: Sensitive - Payroll import retry.\n" +
            "- [2026-12-25T01:16:00Z] claire.barton@agency.gov.au: Affected Tax File Number: 123 456 782 (Ticket Ref: 865 414 088).\n" +
            "- [2026-12-25T01:17:00Z] ops.bot@agency.gov.au: Staging download link: https://agencypayrollau.blob.core.windows.net/exports/fy26.csv?sv=2022-11-02&ss=b&srt=sco&sp=rl&se=2027-01-01T00:00:00Z&sig=" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789ABCDEF%3D\n",
        ["m365tm:mail:forwarded-brief"] =
            "From: payroll-inbox@agency.gov.au\r\n" +
            "To: partner@external-vendor.com.au\r\n" +
            "Subject: FW: FY26 Citizen Reimbursement Run\r\n" +
            "Date: Fri, 25 Dec 2026 02:30:00 +0000\r\n" +
            "X-Protective-Marking: VER=2018.4, NS=gov.au, SEC=PROTECTED, CAVEAT=SH:CABINET\r\n" +
            "Content-Type: text/plain; charset=utf-8\r\n" +
            "\r\n" +
            "Hi team, please verify this claimant reimbursement before EFT processing.\r\n" +
            "Medicare Number: 2428 77910 1\r\n" +
            "BSB: 062-000 Account Number: 1234 5678\r\n",
        ["m365tm:teams:secops"] =
            "# Microsoft Teams Channel: SecOps Operations / Weekly-Status (Private Team)\n\n" +
            "- [2026-12-25T04:10:00Z] secops.lead@agency.gov.au: Weekly Essential Eight maturity check completed with zero critical exposures.\n",
    };

    [GeneratedRegex(@"<[^>]+>", RegexOptions.Compiled)]
    private static partial Regex HtmlTagRegex();

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Microsoft 365", async client =>
        {
            var graph = ResolveGraphBase(context.Source.Settings);
            var token = await _tokens.GetAsync(client, context.Source.Settings, graph, EntraTokenProvider.GraphSecretVariable, cancellationToken);
            // Names with an @ are mailboxes. Naming only those leaves Teams out.
            var onlyMail = context.Source.Settings.IncludeSites is { Count: > 0 } wanted && wanted.All(static w => w.Contains('@', StringComparison.Ordinal));
            return new Question(new Uri(graph), () => CreateGetRequest($"{graph}/v1.0/{(onlyMail ? "users" : "teams")}?$top=1&$select=id", token));
        }, cancellationToken);

    public async Task<ConnectorInventory> DiscoverAsync(
        ConnectorContext context,
        CancellationToken cancellationToken = default)
    {
        if (IsFixtureMode(context.Source.Settings))
        {
            return BuildFixtureInventory(context.Source.Id, context.Source.Settings.Region ?? "australia-east");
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

        if (asset.Metadata is null || !asset.Metadata.TryGetValue("kind", out var kind))
        {
            return [];
        }

        using var client = context.CreateHttpClient();
        using var graph = Graph(client, context.Source.Settings);

        if (kind == "teams-channel" && asset.Metadata.TryGetValue("teamId", out var teamId) && asset.Metadata.TryGetValue("channelId", out var channelId))
        {
            var limit = context.Source.Settings.MaxSampleRows ?? DefaultPosts;
            var transcript = new StringBuilder($"# Microsoft Teams Channel: {asset.RepositoryName} / {asset.Name}\n\n");
            var read = 0;
            var url = $"/teams/{Uri.EscapeDataString(teamId)}/channels/{Uri.EscapeDataString(channelId)}/messages?$top=50&$expand=replies";
            await foreach (var message in graph.ListAsync(url, CoverageScopes.Content, cancellationToken))
            {
                if (read >= limit || transcript.Length >= maxBytes)
                {
                    asset.MarkSampled();
                    break;
                }

                foreach (var post in message.Array("replies").Prepend(message)) Write(post);
                if (message.Text("replies@odata.nextLink") is { } more)
                {
                    await foreach (var post in graph.ListAsync(more, CoverageScopes.Content, cancellationToken)) Write(post);
                }
            }

            return UpTo(maxBytes, transcript.ToString());

            void Write(JsonElement post)
            {
                read++;
                if (post.Text("messageType") is not (null or "message") || StripHtml(post.Object("body")?.Text("content") ?? string.Empty) is not { Length: > 0 } text) return;
                transcript.Append("- [").Append(post.Text("createdDateTime")).Append("] ").Append(post.Object("from")?.Object("user")?.Text("displayName") ?? "user").Append(": ").AppendLine(text);
            }
        }

        if (!asset.Metadata.TryGetValue("userId", out var userId) || !asset.Metadata.TryGetValue("messageId", out var messageId)) return [];
        var mail = $"/users/{Uri.EscapeDataString(userId)}/messages/{Uri.EscapeDataString(messageId)}";
        if (kind == "exchange-attachment" && asset.Metadata.TryGetValue("attachmentId", out var attachmentId))
        {
            using var file = await graph.SendAsync($"{mail}/attachments/{Uri.EscapeDataString(attachmentId)}/$value", CoverageScopes.Content, cancellationToken);
            file.EnsureSuccessStatusCode();
            return await HttpContentReader.ReadUpToAsync(file.Content, maxBytes, cancellationToken);
        }

        var found = await graph.GetAsync($"{mail}?$select=subject,body,from,toRecipients,ccRecipients,receivedDateTime,internetMessageHeaders", CoverageScopes.Content, cancellationToken);
        return found is null ? [] : UpTo(maxBytes, FormatGraphMessageAsEml(found.Value));
    }

    private static byte[] UpTo(int maxBytes, string text)
    {
        var bytes = Encoding.UTF8.GetBytes(text);
        return bytes.Length <= maxBytes ? bytes : bytes[..maxBytes];
    }

    private EntraRestClient Graph(HttpClient client, SourceSettings settings)
    {
        var graph = ResolveGraphBase(settings);
        return new EntraRestClient(client, _tokens, settings, graph, graph, EntraTokenProvider.GraphSecretVariable, "/v1.0");
    }

    private async Task<ConnectorInventory> DiscoverLiveAsync(ConnectorContext context, CancellationToken ct)
    {
        var settings = context.Source.Settings;
        var region = settings.Region ?? "australia-east";
        using var client = context.CreateHttpClient();
        using var graph = Graph(client, settings);
        var api = new PagedApi(client, context, static uri => new HttpRequestMessage(HttpMethod.Get, uri));
        var directory = new EntraDirectory();
        var repositories = new List<RepositoryRecord>();
        var assets = new List<DiscoveredAsset>();

        // Names with an @ are mailboxes and the rest are teams. Naming only one kind leaves the other out.
        var named = (settings.IncludeSites ?? []).Where(static s => !string.IsNullOrWhiteSpace(s)).Select(static s => s.Trim()).ToList();
        var teamNames = named.Where(static s => !s.Contains('@')).ToList();
        var mailboxNames = named.Where(static s => s.Contains('@')).ToList();
        if (named.Count == 0 || teamNames.Count > 0) await ScanTeamsAsync();
        if (named.Count == 0 || mailboxNames.Count > 0) await ScanMailAsync();
        await directory.ExpandGroupsAsync(graph, ct);

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.M365TeamsMail,
            SourceId: context.Source.Id,
            Mode: "live",
            CollectedAt: DateTimeOffset.UtcNow.ToString("O"),
            Principals: directory.Principals.Values.ToList(),
            Repositories: repositories,
            Assets: assets,
            Warnings: []);

        async Task ScanTeamsAsync()
        {
            string? homeTenant = null;
            await foreach (var organisation in graph.ListAsync("/organization?$select=id", CoverageScopes.Identity, ct)) homeTenant ??= organisation.Text("id");

            await foreach (var team in graph.ListAsync("/teams?$top=999&$select=id,displayName,visibility", CoverageScopes.Inventory, ct))
            {
                if (team.Text("id") is not { } teamId) continue;
                var teamName = team.Text("displayName") ?? teamId;
                if (teamNames.Count > 0 && !teamNames.Any(n => teamName.Contains(n, StringComparison.OrdinalIgnoreCase))) continue;

                // Anyone in the organisation can join a public team by themselves.
                var isPublic = string.Equals(team.Text("visibility"), "public", StringComparison.OrdinalIgnoreCase);
                var audience = isPublic
                    ? directory.Principals.GetOrAdd("m365:org:everyone", static id => new PrincipalRecord(id, "Everyone in the organisation", "group", BroadScope: true))
                    : directory.AddGroup(teamId, teamName);
                var repoId = $"m365tm:team:{teamId}";
                var repoName = $"Microsoft Teams: {teamName}";
                repositories.Add(Repository(repoId, repoName, $"https://teams.microsoft.com/l/team/{Uri.EscapeDataString(teamId)}", "teams-workspace", new() { ["visibility"] = team.Text("visibility") ?? "private" }, "Microsoft 365 service encryption"));

                await foreach (var channel in graph.ListAsync($"/teams/{Uri.EscapeDataString(teamId)}/channels?$select=id,displayName,membershipType", CoverageScopes.Inventory, ct))
                {
                    if (channel.Text("id") is not { } channelId) continue;
                    var channelName = channel.Text("displayName") ?? channelId;
                    var assetId = $"m365tm:channel:{teamId}:{channelId}";

                    // Private and shared channels have members of their own. A shared one can include other organisations.
                    var grants = channel.Text("membershipType") is "private" or "shared"
                        ? await ReadChannelMembersAsync(teamId, channelId, assetId, homeTenant)
                        : [Grant(audience, isPublic ? "teams-public-workspace" : "teams-private-membership", assetId)];
                    var fileName = $"{SanitiseFileName(channelName)}.md";
                    assets.Add(new DiscoveredAsset(
                        Id: assetId,
                        CanonicalUri: $"teams://{Uri.EscapeDataString(teamId)}/channels/{Uri.EscapeDataString(channelId)}",
                        SourceId: context.Source.Id,
                        ConnectorType: ConnectorTypes.M365TeamsMail,
                        RepositoryId: repoId,
                        RepositoryName: repoName,
                        Name: fileName,
                        Path: $"/teams/{SanitiseFileName(teamName)}/{fileName}",
                        MimeType: "text/markdown",
                        SizeBytes: 0,
                        LastModifiedAt: string.Empty,
                        Grants: grants,
                        Encrypted: true,
                        Metadata: new Dictionary<string, string> { ["kind"] = "teams-channel", ["teamId"] = teamId, ["channelId"] = channelId }));
                }
            }
        }

        async Task<List<AccessGrant>> ReadChannelMembersAsync(string teamId, string channelId, string assetId, string? homeTenant)
        {
            var grants = new List<AccessGrant>();
            await foreach (var member in graph.ListAsync($"/teams/{Uri.EscapeDataString(teamId)}/channels/{Uri.EscapeDataString(channelId)}/allMembers", CoverageScopes.Identity, ct))
            {
                if (member.Text("userId") is not { } userId) continue;
                var name = member.Text("displayName") ?? member.Text("email") ?? userId;
                var elsewhere = homeTenant is not null && member.Text("tenantId") is { } tenant && tenant != homeTenant;
                var guest = elsewhere || member.Strings("roles").Contains("guest", StringComparer.OrdinalIgnoreCase);
                var id = elsewhere ? $"entra:external:{member.Text("tenantId")}:{userId}" : EntraDirectory.UserId(userId);
                var who = directory.Principals.GetOrAdd(id, key => new PrincipalRecord(key, name, guest ? "external-guest" : "user", member.Text("email"), External: guest));
                grants.Add(Grant(who, elsewhere ? "teams-shared-channel" : "teams-channel-member", assetId));
            }

            return grants;
        }

        async Task ScanMailAsync()
        {
            var mailboxes = mailboxNames.Select(static address => (Id: address, Address: address, Name: address)).ToList();
            if (mailboxes.Count == 0)
            {
                await foreach (var user in graph.ListAsync("/users?$top=999&$select=id,displayName,mail,userPrincipalName,userType", CoverageScopes.Inventory, ct))
                {
                    // Without a mail address there is no mailbox, and a guest's is in their own organisation.
                    if (user.Text("id") is { } id && user.Text("mail") is { Length: > 0 } mail && user.Text("userType") != "Guest") mailboxes.Add((id, mail, user.Text("displayName") ?? mail));
                }
            }

            var limit = settings.MaxItemsPerRepository ?? DefaultMessages;
            foreach (var (userId, address, name) in mailboxes)
            {
                var owner = directory.Principals.GetOrAdd(userId.Contains('@') ? $"m365tm:user:{userId}" : EntraDirectory.UserId(userId), id => new PrincipalRecord(id, name, "user", address));
                var repoId = $"m365tm:mailbox:{userId}";
                var repoName = $"Exchange Mailbox: {address}";
                repositories.Add(Repository(repoId, repoName, $"exchange://{address}", "exchange-mailbox", new() { ["mailbox"] = address }, "Exchange Online service encryption"));

                var mailbox = $"/users/{Uri.EscapeDataString(userId)}/messages";
                var count = 0;
                await foreach (var message in graph.ListAsync($"{mailbox}?$top=100&$orderby=receivedDateTime desc&$select=id,subject,receivedDateTime,toRecipients,ccRecipients,internetMessageHeaders,hasAttachments", CoverageScopes.Inventory, ct))
                {
                    if (++count > limit)
                    {
                        api.Missed(CoverageScopes.Inventory, $"Some mailboxes hold more than {limit:N0} messages, and only the latest were listed. Raise maxItemsPerRepository on this source to go further back");
                        break;
                    }

                    if (message.Text("id") is not { } messageId) continue;
                    var received = message.Text("receivedDateTime") ?? string.Empty;
                    var marking = message.Array("internetMessageHeaders")
                        .Where(static h => string.Equals(h.Text("name"), "X-Protective-Marking", StringComparison.OrdinalIgnoreCase))
                        .Select(static h => PspfLevels.TryParseLabel(h.Text("value")))
                        .LastOrDefault(static level => level is not null);

                    // Whoever a message was sent to has a copy of it.
                    var grants = new List<AccessGrant> { Grant(owner, "mailbox-owner", repoId, "admin") };
                    foreach (var recipient in ExtractRecipientAddresses(message).Distinct(StringComparer.OrdinalIgnoreCase))
                    {
                        if (!PrincipalNaming.IsOutside(recipient, PrincipalNaming.DomainOf(address))) continue;
                        var outsider = directory.Principals.GetOrAdd($"m365tm:external:{recipient.ToLowerInvariant()}", id => new PrincipalRecord(id, recipient, "external-guest", recipient, External: true));
                        grants.Add(Grant(outsider, "external-email-recipient", repoId));
                    }

                    var subject = SanitiseFileName(message.Text("subject") ?? "Untitled-Message");
                    Add($"m365tm:msg:{userId}:{messageId}", $"{subject}.eml", "message/rfc822", 0, new() { ["kind"] = "exchange-message", ["userId"] = userId, ["messageId"] = messageId });
                    if (message.Flag("hasAttachments") != true) continue;
                    await foreach (var file in graph.ListAsync($"{mailbox}/{Uri.EscapeDataString(messageId)}/attachments?$select=id,name,contentType,size,isInline", CoverageScopes.Inventory, ct))
                    {
                        // A link to a file in OneDrive has no content here, and the file itself belongs to SharePoint.
                        if (file.Text("id") is not { } fileId || file.Text("name") is not { Length: > 0 } fileName || file.Text("@odata.type") == "#microsoft.graph.referenceAttachment") continue;
                        Add(
                            $"m365tm:att:{userId}:{messageId}:{fileId}", fileName, file.Text("contentType") ?? LocalFilesystemConnector.InferMimeType(Path.GetExtension(fileName)),
                            file.Whole("size") ?? 0,
                            new() { ["kind"] = "exchange-attachment", ["userId"] = userId, ["messageId"] = messageId, ["attachmentId"] = fileId });
                    }

                    void Add(string id, string itemName, string mimeType, long bytes, Dictionary<string, string> metadata) => assets.Add(new DiscoveredAsset(
                        Id: id,
                        CanonicalUri: $"exchange://{Uri.EscapeDataString(address)}/messages/{Uri.EscapeDataString(messageId)}{(metadata.ContainsKey("attachmentId") ? $"/{Uri.EscapeDataString(itemName)}" : string.Empty)}",
                        SourceId: context.Source.Id,
                        ConnectorType: ConnectorTypes.M365TeamsMail,
                        RepositoryId: repoId,
                        RepositoryName: repoName,
                        Name: itemName,
                        Path: $"/mailboxes/{SanitiseFileName(address)}/{itemName}",
                        MimeType: mimeType,
                        SizeBytes: bytes,
                        LastModifiedAt: received,
                        Grants: grants,
                        OwnerPrincipalId: owner.Id,
                        OwnerDisplayName: name,
                        DeclaredLabel: marking,
                        Encrypted: true,
                        Metadata: metadata));
                }
            }
        }

        RepositoryRecord Repository(string id, string name, string location, string kind, Dictionary<string, string> tags, string encryption)
        {
            tags["region"] = region;
            return new RepositoryRecord(
                Id: id, SourceId: context.Source.Id, ConnectorType: ConnectorTypes.M365TeamsMail, Name: name, Location: location, Kind: kind,
                Encrypted: true, PublicAccessEnabled: false, Managed: true, Tags: tags, Grants: [], Region: region, EncryptionDetails: encryption);
        }

        static AccessGrant Grant(PrincipalRecord who, string mechanism, string target, string permission = "read") => new(
            $"{mechanism}:{target}:{who.Id}", who.Id, who.DisplayName, who.Type, permission, mechanism, target, $"{who.DisplayName} can {permission}", External: who.External);
    }

    public static string ResolveGraphBase(SourceSettings settings)
    {
        if (!string.IsNullOrWhiteSpace(settings.EndpointUrl))
        {
            var validated = WebDavStoreConnector.ValidateAndNormaliseEndpoint(settings.EndpointUrl);
            return validated.AbsoluteUri.TrimEnd('/');
        }

        return settings.Cloud?.ToLowerInvariant().Replace('_', '-') switch
        {
            "gcc-high" => "https://graph.microsoft.us",
            "dod" => "https://dod-graph.microsoft.us",
            _ => "https://graph.microsoft.com",
        };
    }

    private static HttpRequestMessage CreateGetRequest(string url, string token)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, url);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        return req;
    }

    private static string FormatGraphMessageAsEml(JsonElement msg)
    {
        var sb = new StringBuilder(1024);
        var from = msg.TryGetProperty("from", out var fromEl) && fromEl.ValueKind == JsonValueKind.Object &&
                   fromEl.TryGetProperty("emailAddress", out var fea) && fea.TryGetProperty("address", out var fa)
            ? fa.GetString() ?? "unknown@agency.gov.au"
            : "unknown@agency.gov.au";
        var subject = msg.TryGetProperty("subject", out var sEl) ? sEl.GetString() ?? "" : "";
        var received = msg.TryGetProperty("receivedDateTime", out var rEl) ? rEl.GetString() ?? "" : "";
        var recipients = ExtractRecipientAddresses(msg);

        sb.Append("From: ").AppendLine(from);
        if (recipients.Count > 0)
        {
            sb.Append("To: ").AppendLine(string.Join(", ", recipients));
        }

        sb.Append("Subject: ").AppendLine(subject);
        if (!string.IsNullOrWhiteSpace(received))
        {
            sb.Append("Date: ").AppendLine(received);
        }

        if (msg.TryGetProperty("internetMessageHeaders", out var headersEl) && headersEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var h in headersEl.EnumerateArray())
            {
                var hName = h.TryGetProperty("name", out var hnEl) ? hnEl.GetString() : null;
                var hVal = h.TryGetProperty("value", out var hvEl) ? hvEl.GetString() : null;
                if (string.Equals(hName, "X-Protective-Marking", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(hVal))
                {
                    sb.Append("X-Protective-Marking: ").AppendLine(hVal);
                }
            }
        }

        sb.AppendLine("Content-Type: text/plain; charset=utf-8");
        sb.AppendLine();

        if (msg.TryGetProperty("body", out var bodyEl) && bodyEl.ValueKind == JsonValueKind.Object &&
            bodyEl.TryGetProperty("content", out var cEl))
        {
            sb.AppendLine(StripHtml(cEl.GetString() ?? ""));
        }

        return sb.ToString();
    }

    private static List<string> ExtractRecipientAddresses(JsonElement msg)
    {
        var result = new List<string>();
        foreach (var field in new[] { "toRecipients", "ccRecipients" })
        {
            if (msg.TryGetProperty(field, out var arr) && arr.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in arr.EnumerateArray())
                {
                    if (item.TryGetProperty("emailAddress", out var ea) &&
                        ea.TryGetProperty("address", out var addrEl) &&
                        addrEl.ValueKind == JsonValueKind.String)
                    {
                        var addr = addrEl.GetString();
                        if (!string.IsNullOrWhiteSpace(addr))
                        {
                            result.Add(addr.Trim());
                        }
                    }
                }
            }
        }

        return result;
    }

    private static string StripHtml(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return "";
        var stripped = HtmlTagRegex().Replace(raw, " ");
        return WebUtility.HtmlDecode(stripped).Trim();
    }

    private static string SanitiseFileName(string name)
    {
        var sb = new StringBuilder(Math.Min(name.Length, 64));
        foreach (var ch in name)
        {
            if (sb.Length >= 64) break;
            sb.Append(char.IsLetterOrDigit(ch) || ch is '-' or '_' or '.' ? ch : '-');
        }

        var clean = sb.ToString().Trim('-');
        return string.IsNullOrWhiteSpace(clean) ? "item" : clean;
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);

    private static ConnectorInventory BuildFixtureInventory(string sourceId, string region)
    {
        var now = DateTimeOffset.UtcNow;
        var recent = now.AddHours(-4).ToString("O");

        var principals = new List<PrincipalRecord>
        {
            new("m365tm:group:all-staff", "Entra Group: Agency-All-Staff", "group", MemberIds: ["m365tm:user:claire.barton", "m365tm:user:secops.lead"], MemberCount: 310, BroadScope: true),
            new("m365tm:group:secops-cleared", "Entra Group: SecOps-Cleared", "group", MemberIds: ["m365tm:user:secops.lead"], MemberCount: 6, BroadScope: false),
            new("m365tm:user:claire.barton", "Claire Barton (Payroll Lead)", "user", Email: "claire.barton@agency.gov.au"),
            new("m365tm:user:secops.lead", "SecOps Lead", "user", Email: "secops.lead@agency.gov.au"),
            new("m365tm:user:payroll.shared", "Shared Mailbox: Payroll Inbox", "service-principal", Email: "payroll-inbox@agency.gov.au"),
            new("m365tm:guest:external-vendor", "External Advisory Recipient (partner@external-vendor.com.au)", "external-guest", Email: "partner@external-vendor.com.au", External: true),
        };

        const string opsTeamId = "m365tm:team:agency-ops";
        const string payrollMailboxId = "m365tm:mailbox:payroll-inbox";
        const string secopsTeamId = "m365tm:team:secops-private";

        var repositories = new List<RepositoryRecord>
        {
            new(
                Id: opsTeamId,
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.M365TeamsMail,
                Name: "Microsoft Teams: Agency Operations (Org-Wide)",
                Location: "https://teams.microsoft.com/l/team/agency-ops",
                Kind: "teams-workspace",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["visibility"] = "public", ["region"] = region },
                Grants:
                [
                    new("m365tm-g1", "m365tm:group:all-staff", "Entra Group: Agency-All-Staff", "group", "read", "teams-public-workspace", opsTeamId, "Org-wide public Team readable by all 310 agency staff"),
                ],
                Region: region,
                EncryptionDetails: "Microsoft 365 Australia East Service Encryption",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: payrollMailboxId,
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.M365TeamsMail,
                Name: "Exchange Shared Mailbox: payroll-inbox@agency.gov.au",
                Location: "exchange://payroll-inbox@agency.gov.au",
                Kind: "exchange-mailbox",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["mailbox"] = "payroll-inbox@agency.gov.au", ["region"] = region },
                Grants:
                [
                    new("m365tm-g2", "m365tm:user:payroll.shared", "Shared Mailbox: Payroll Inbox", "service-principal", "admin", "mailbox-owner", payrollMailboxId, "Shared mailbox delegate access"),
                ],
                Region: region,
                EncryptionDetails: "Exchange Online Service Encryption + TLS 1.3",
                DeclaredClassification: PspfLevels.OfficialSensitive),
            new(
                Id: secopsTeamId,
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.M365TeamsMail,
                Name: "Microsoft Teams: SecOps Operations (Private)",
                Location: "https://teams.microsoft.com/l/team/secops-private",
                Kind: "teams-workspace",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["visibility"] = "private", ["region"] = region },
                Grants:
                [
                    new("m365tm-g3", "m365tm:group:secops-cleared", "Entra Group: SecOps-Cleared", "group", "read", "teams-private-membership", secopsTeamId, "Cleared SecOps private membership (6 users)"),
                ],
                Region: region,
                EncryptionDetails: "Microsoft 365 Australia East Service Encryption",
                DeclaredClassification: PspfLevels.OfficialSensitive),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: "m365tm:asset:teams-general",
                CanonicalUri: "teams://agency-ops/channels/general",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.M365TeamsMail,
                RepositoryId: opsTeamId,
                RepositoryName: "Microsoft Teams: Agency Operations (Org-Wide)",
                Name: "General.md",
                Path: "/teams/agency-ops/General.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["m365tm:teams:general"]).Length,
                LastModifiedAt: recent,
                Grants:
                [
                    new("m365tm-a1", "m365tm:group:all-staff", "Entra Group: Agency-All-Staff", "group", "read", "teams-public-workspace", "m365tm:asset:teams-general", "All 310 staff can view TFN and Azure SAS link posted in General channel"),
                ],
                OwnerPrincipalId: "m365tm:user:claire.barton",
                OwnerDisplayName: "Claire Barton (Payroll Lead)",
                DeclaredLabel: PspfLevels.Official,
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "m365tm:teams:general" }),
            new(
                Id: "m365tm:asset:mail-forwarded-brief",
                CanonicalUri: "exchange://payroll-inbox@agency.gov.au/messages/msg-fy26-reimbursement",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.M365TeamsMail,
                RepositoryId: payrollMailboxId,
                RepositoryName: "Exchange Shared Mailbox: payroll-inbox@agency.gov.au",
                Name: "FW-FY26-Citizen-Reimbursement-Run.eml",
                Path: "/mailboxes/payroll-inbox/FW-FY26-Citizen-Reimbursement-Run.eml",
                MimeType: "message/rfc822",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["m365tm:mail:forwarded-brief"]).Length,
                LastModifiedAt: recent,
                Grants:
                [
                    new("m365tm-a2-owner", "m365tm:user:payroll.shared", "Shared Mailbox: Payroll Inbox", "service-principal", "admin", "mailbox-owner", "m365tm:asset:mail-forwarded-brief", "Shared payroll mailbox"),
                    new("m365tm-a2-ext", "m365tm:guest:external-vendor", "External Advisory Recipient (partner@external-vendor.com.au)", "external-guest", "read", "external-email-recipient", "m365tm:asset:mail-forwarded-brief", "PROTECTED email transmitted to external domain external-vendor.com.au", External: true),
                ],
                OwnerPrincipalId: "m365tm:user:payroll.shared",
                OwnerDisplayName: "Shared Mailbox: Payroll Inbox",
                DeclaredLabel: PspfLevels.OfficialSensitive,
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "m365tm:mail:forwarded-brief" }),
            new(
                Id: "m365tm:asset:teams-secops",
                CanonicalUri: "teams://secops-private/channels/weekly-status",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.M365TeamsMail,
                RepositoryId: secopsTeamId,
                RepositoryName: "Microsoft Teams: SecOps Operations (Private)",
                Name: "Weekly-Status.md",
                Path: "/teams/secops-private/Weekly-Status.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["m365tm:teams:secops"]).Length,
                LastModifiedAt: recent,
                Grants:
                [
                    new("m365tm-a3", "m365tm:group:secops-cleared", "Entra Group: SecOps-Cleared", "group", "read", "teams-private-membership", "m365tm:asset:teams-secops", "Private SecOps channel"),
                ],
                OwnerPrincipalId: "m365tm:user:secops.lead",
                OwnerDisplayName: "SecOps Lead",
                DeclaredLabel: PspfLevels.OfficialSensitive,
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "m365tm:teams:secops" }),
        };

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.M365TeamsMail,
            SourceId: sourceId,
            Mode: "fixture",
            CollectedAt: now.ToString("O"),
            Principals: principals,
            Repositories: repositories,
            Assets: assets,
            Warnings: []);
    }
}
