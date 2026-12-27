using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only Sentry Self-Hosted Error &amp; Event Payload Inspector.
/// Uses ONLY HTTP GET endpoints (GET /api/0/, GET /api/0/projects/, GET /api/0/projects/{org}/{proj}/issues/,
/// and GET /api/0/issues/{id}/events/latest/) to detect shadow PII and credentials leaking into crash traces,
/// HTTP request dumps, and breadcrumbs. Flags publicly shared issues (isPublic=true) and projects with
/// Relay Data Scrubbing disabled; never modifies or deletes issues.
/// </summary>
public sealed class SentryEventsConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.SentryEvents;


    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["sentry:pub:grants"] =
            "{\"event_id\":\"evt-9101\",\"culprit\":\"GrantsController.Submit\",\"order_id\":\"865 414 088\",\"applicant_tfn\":\"123 456 782\",\"medicare_number\":\"2428 77910 1\",\"http_authorization\":\"Authorization: Basic c3ZjX2dyYW50czpTM2N1cjNTZW50cnk5OSE=\"}\n",
        ["sentry:unscrub:payroll"] =
            "{\"event_id\":\"evt-9102\",\"marking\":\"PROTECTED // PERSONAL PRIVACY\",\"bank_bsb\":\"062-000\",\"account_number\":\"10482931\",\"db_dsn\":\"postgresql://payroll_api:S3cur3Pay99!@pg-syd.internal:5432/payroll\"}\n",
        ["sentry:unscrub:billing"] =
            "{\"event_id\":\"evt-9103\",\"marking\":\"OFFICIAL: Sensitive\",\"supplier_abn\":\"51 824 753 556\",\"webhook_secret\":\"whsec_9kP2mX7vQ4nT8wZ1bC5dF0gH3jL6yN2a\"}\n",
        ["sentry:priv:scrubbed"] =
            "{\"event_id\":\"evt-9104\",\"culprit\":\"HealthCheckController.Ping\",\"status\":\"[Filtered]\",\"region\":\"ap-southeast-2\"}\n",
    };

    public static Uri ResolveApiBase(SourceSettings settings) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(settings.EndpointUrl);

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Sentry", _ =>
        {
            var server = ResolveApiBase(context.Source.Settings);
            var (signIn, identity) = ResolveAuthHeader(context.Source.Settings);
            return new Question(server, () => CreateSentryGetRequest(new Uri(server, "api/0/projects/"), signIn), identity);
        }, cancellationToken);

    public async Task<ConnectorInventory> DiscoverAsync(
        ConnectorContext context,
        CancellationToken cancellationToken = default)
    {
        if (IsFixtureMode(context.Source.Settings))
        {
            return BuildFixtureInventory(context.Source);
        }

        var settings = context.Source.Settings;
        var server = ResolveApiBase(settings);
        var (authHeader, _) = ResolveAuthHeader(settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateSentryGetRequest(uri, authHeader));
        var found = new LiveInventory(context, api, "issues");
        var teams = new Dictionary<string, PrincipalRecord>(StringComparer.Ordinal);
        var openMembership = new Dictionary<string, bool>(StringComparer.Ordinal);

        await foreach (var project in api.ListAsync(new Uri(server, "api/0/projects/"), PagedApi.Array, NextPage.Link, cancellationToken, required: true))
        {
            if (found.IsFull()) break;
            if (project.Text("slug") is not { Length: > 0 } slug || project.Object("organization")?.Text("slug") is not { Length: > 0 } organisation) continue;
            if (settings.IncludeSites is { Count: > 0 } wanted && !wanted.Any(w => w.Trim().Equals(slug, StringComparison.OrdinalIgnoreCase))) continue;

            var home = $"api/0/projects/{Uri.EscapeDataString(organisation)}/{Uri.EscapeDataString(slug)}/";
            var id = $"sentry:{context.Source.Id}:{organisation}/{slug}";
            var details = await api.GetAsync(new Uri(server, home), cancellationToken, CoverageScopes.Posture);
            if (details?.Flag("dataScrubber") == false) found.Warnings.Add($"Sentry project '{slug}' does not hide passwords and other sensitive values before it stores events.");
            var repository = found.Repository(
                id, $"Sentry: {project.Text("name") ?? slug}", new Uri(server, $"organizations/{organisation}/projects/{slug}/").AbsoluteUri, "sentry-project", await ReadersAsync(organisation, home, id), encrypted: server.Scheme == Uri.UriSchemeHttps,
                tags: new() { ["host"] = server.Host, ["organisation"] = organisation });

            // An empty question lists resolved issues too. Their events are still kept.
            await foreach (var issue in api.ListAsync(new Uri(server, $"{home}issues/?query=&limit=100"), PagedApi.Array, NextPage.Link, cancellationToken))
            {
                if (found.IsFull()) break;
                if (issue.Text("id") is not { Length: > 0 } issueId) continue;
                var name = issue.Text("shortId") ?? issueId;
                var assetId = $"sentry:{context.Source.Id}:issue:{issueId}";
                found.Item(
                    repository, assetId, $"issue-{name}.jsonl", $"/{organisation}/{slug}/issue-{name}.jsonl", issue.Text("permalink") ?? new Uri(server, $"organizations/{organisation}/issues/{issueId}/").AbsoluteUri, "application/x-ndjson",
                    issue.Flag("isPublic") == true ? [found.Grant(LiveInventory.Anyone, "sentry-public-issue", assetId, summary: "Anyone with the link can read this issue, because it is shared publicly")] : [],
                    new() { ["sentryIssueId"] = issueId }, modified: issue.Text("lastSeen"), created: issue.Text("firstSeen"));
            }
        }

        return found.Build();

        async Task<List<AccessGrant>> ReadersAsync(string organisation, string home, string id)
        {
            var grants = new List<AccessGrant>();
            if (!openMembership.TryGetValue(organisation, out var isOpen))
            {
                var about = await api.GetAsync(new Uri(server, $"api/0/organizations/{Uri.EscapeDataString(organisation)}/"), cancellationToken, CoverageScopes.Identity);
                openMembership[organisation] = isOpen = about?.Flag("openMembership") == true;
            }

            // With open membership, anyone in the organisation can join any team, and so see any project.
            if (isOpen) grants.Add(found.Grant(new PrincipalRecord($"sentry:organisation:{organisation}", $"Everyone in the Sentry organisation {organisation}", "group", BroadScope: true), "sentry-open-membership", id));
            await foreach (var team in api.ListAsync(new Uri(server, $"{home}teams/"), PagedApi.Array, NextPage.Link, cancellationToken, CoverageScopes.Identity))
            {
                if (team.Text("slug") is { } slug) grants.Add(found.Grant(await ReadTeamAsync(organisation, slug, team), "sentry-team", id));
            }

            return grants;
        }

        async Task<PrincipalRecord> ReadTeamAsync(string organisation, string slug, JsonElement team)
        {
            var key = $"{organisation}/{slug}";
            if (teams.TryGetValue(key, out var known)) return known;
            var members = new List<string>();
            await foreach (var member in api.ListAsync(new Uri(server, $"api/0/teams/{Uri.EscapeDataString(organisation)}/{Uri.EscapeDataString(slug)}/members/"), PagedApi.Array, NextPage.Link, cancellationToken, CoverageScopes.Identity))
            {
                if (member.Text("email") is { Length: > 0 } email) members.Add(found.Know(new PrincipalRecord($"sentry:user:{email}", member.Text("name") ?? email, "user", email)).Id);
            }

            var name = team.Text("name") ?? slug;
            return teams[key] = new PrincipalRecord($"sentry:team:{key}", $"{name} (Sentry team)", "group", MemberIds: members, MemberCount: (int?)team.Whole("memberCount"), BroadScope: PrincipalNaming.LooksOrganisationWide(name));
        }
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

        if (asset.Metadata is null || !asset.Metadata.TryGetValue("sentryIssueId", out var issueId) || string.IsNullOrWhiteSpace(issueId))
        {
            return [];
        }

        var server = ResolveApiBase(context.Source.Settings);
        var (authHeader, _) = ResolveAuthHeader(context.Source.Settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateSentryGetRequest(uri, authHeader));

        // Each event can hold a different person's details, so they are read until the size limit, newest first.
        var events = new StringBuilder();
        await foreach (var item in api.ListAsync(new Uri(server, $"api/0/issues/{Uri.EscapeDataString(issueId)}/events/?full=true"), PagedApi.Array, NextPage.Link, cancellationToken, CoverageScopes.Content))
        {
            // One event to a line, so the names of values stay next to them.
            events.Append(item.GetRawText().Replace('\r', ' ').Replace('\n', ' ')).Append('\n');
            if (events.Length >= bounded) break;
        }

        return LiveInventory.Cut(Encoding.UTF8.GetBytes(events.ToString()), bounded);
    }

    private static ConnectorInventory BuildFixtureInventory(DataSourceConfig source)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");
        var sourceId = source.Id;
        var region = string.IsNullOrWhiteSpace(source.Settings.Region) ? "sovereign-onprem" : source.Settings.Region.Trim();

        var pub = new PrincipalRecord("public:sentry-shared-issue", "Public Sentry Shared Issue Link (isPublic=true)", "anonymous", External: true, BroadScope: true);
        var orgDevs = new PrincipalRecord("group:sentry-org-members", "All Sentry Organisation Developers (Unscrubbed Project)", "group", BroadScope: true);
        var secOps = new PrincipalRecord("group:sentry-secops-team", "Sentry SecOps Team (Relay PII Scrubbing Active)", "group", BroadScope: false);

        var repoId = $"sentry:{sourceId}:agency-sentry";
        var secRepoId = $"sentry:{sourceId}:secops-sentry";

        var pubGrants = new List<AccessGrant>
        {
            new("sentry-fix-pub", pub.Id, pub.DisplayName, pub.Type, "read", "sentry-public-issue", repoId,
                "Sentry crash event issue is publicly shared (isPublic=true)", External: true, Anonymous: true, LinkScope: "anonymous"),
        };
        var unscrubGrants = new List<AccessGrant>
        {
            new("sentry-fix-unscrub", orgDevs.Id, orgDevs.DisplayName, orgDevs.Type, "read", "sentry-data-scrubber-disabled", repoId,
                "Sentry project has server-side Data Scrubbing disabled across all engineering teams"),
        };
        var secGrants = new List<AccessGrant>
        {
            new("sentry-fix-sec", secOps.Id, secOps.DisplayName, secOps.Type, "read", "sentry-team-acl", secRepoId,
                "Scoped SecOps Sentry project with Relay PII scrubbing enabled"),
        };
        var baseGrants = new List<AccessGrant>
        {
            new("sentry-fix-base", secOps.Id, secOps.DisplayName, secOps.Type, "read", "sentry-instance-baseline", repoId,
                "Sentry self-hosted baseline team scope"),
        };

        var repositories = new List<RepositoryRecord>
        {
            new(repoId, sourceId, ConnectorTypes.SentryEvents, "Sentry Self-Hosted: Agency Applications",
                "https://sentry.internal.gov.au/agency/", "sentry-instance", true, true, true,
                new Dictionary<string, string> { ["org"] = "agency", ["region"] = region },
                baseGrants, Region: region, PublicAccessReason: "Publicly shared Sentry issue (isPublic=true) exposes citizen crash payload"),
            new(secRepoId, sourceId, ConnectorTypes.SentryEvents, "Sentry Self-Hosted: SecOps Hardened",
                "https://sentry.internal.gov.au/secops/", "sentry-project", true, false, true,
                new Dictionary<string, string> { ["org"] = "secops", ["region"] = region },
                secGrants, Region: region),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: $"sentry:{sourceId}:pub-grants",
                CanonicalUri: "https://sentry.internal.gov.au/share/issue/9101abcdef/",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.SentryEvents,
                RepositoryId: repoId,
                RepositoryName: "Sentry Self-Hosted: Agency Applications",
                Name: "issue-public-grants-500.jsonl",
                Path: "/agency/grants-portal/issue-public-grants-500.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["sentry:pub:grants"]).Length,
                LastModifiedAt: now,
                Grants: pubGrants,
                OwnerDisplayName: "Grants Engineering",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "sentry:pub:grants", ["region"] = region }),
            new(
                Id: $"sentry:{sourceId}:unscrub-payroll",
                CanonicalUri: "https://sentry.internal.gov.au/organizations/agency/issues/9102/",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.SentryEvents,
                RepositoryId: repoId,
                RepositoryName: "Sentry Self-Hosted: Agency Applications",
                Name: "issue-unscrubbed-payroll-timeout.jsonl",
                Path: "/agency/payroll-api/issue-unscrubbed-payroll-timeout.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["sentry:unscrub:payroll"]).Length,
                LastModifiedAt: now,
                Grants: unscrubGrants,
                OwnerDisplayName: "Payroll Engineering",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "sentry:unscrub:payroll", ["region"] = region }),
            new(
                Id: $"sentry:{sourceId}:unscrub-billing",
                CanonicalUri: "https://sentry.internal.gov.au/organizations/agency/issues/9103/",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.SentryEvents,
                RepositoryId: repoId,
                RepositoryName: "Sentry Self-Hosted: Agency Applications",
                Name: "issue-unscrubbed-billing-webhook.jsonl",
                Path: "/agency/billing-worker/issue-unscrubbed-billing-webhook.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["sentry:unscrub:billing"]).Length,
                LastModifiedAt: now,
                Grants: unscrubGrants,
                OwnerDisplayName: "Billing Platform",
                DeclaredLabel: "OFFICIAL: Sensitive",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "sentry:unscrub:billing", ["region"] = region }),
            new(
                Id: $"sentry:{sourceId}:priv-scrubbed",
                CanonicalUri: "https://sentry.internal.gov.au/organizations/secops/issues/9104/",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.SentryEvents,
                RepositoryId: secRepoId,
                RepositoryName: "Sentry Self-Hosted: SecOps Hardened",
                Name: "issue-secops-scrubbed-404.jsonl",
                Path: "/secops/health-api/issue-secops-scrubbed-404.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["sentry:priv:scrubbed"]).Length,
                LastModifiedAt: now,
                Grants: secGrants,
                OwnerDisplayName: "SecOps",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "sentry:priv:scrubbed", ["region"] = region }),
        };

        return new ConnectorInventory(
            ConnectorTypes.SentryEvents,
            sourceId,
            "fixture",
            now,
            [pub, orgDevs, secOps],
            repositories,
            assets,
            []);
    }

    private static (AuthenticationHeaderValue AuthHeader, string Identity) ResolveAuthHeader(SourceSettings settings)
    {
        var envVar = string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar)
            ? "RIFFLE_SENTRY_TOKEN"
            : settings.DelegatedTokenEnvVar.Trim();
        var raw = Environment.GetEnvironmentVariable(envVar);
        if (string.IsNullOrWhiteSpace(raw))
        {
            throw new InvalidOperationException($"Sentry Bearer token environment variable '{envVar}' is not set.");
        }

        return (new AuthenticationHeaderValue("Bearer", raw.Trim()), $"sentry-token-env:{envVar}");
    }

    private static HttpRequestMessage CreateSentryGetRequest(Uri uri, AuthenticationHeaderValue authHeader)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.UserAgent.ParseAdd("Riffle-Sovereign-DSPM/1.0");
        req.Headers.Authorization = authHeader;
        return req;
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
