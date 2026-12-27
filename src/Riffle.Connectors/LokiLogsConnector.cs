using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only Grafana Loki / VictoriaLogs Log Stream Sampler.
/// Uses ONLY HTTP GET endpoints (GET /loki/api/v1/labels, GET /loki/api/v1/label/{name}/values,
/// and bounded GET /loki/api/v1/query_range) with strict LogQL label-value allowlisting to prevent
/// query injection. Emits bounded log slices as .log files so Riffle's logfmt &amp; URL query-string
/// isolation detects shadow PII and leaked credentials in application logs.
/// </summary>
public sealed class LokiLogsConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.LokiLogs;

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["loki:unauth:grants-api"] =
            "ts=2026-12-25T10:15:01Z level=info service=grants-api order_id=865414088 status=200\n" +
            "ts=2026-12-25T10:15:02Z level=warn service=grants-api applicant_tfn=\"123 456 782\" medicare=\"2428 77910 1\" msg=\"validation timeout\"\n" +
            "ts=2026-12-25T10:15:03Z level=error service=grants-api header=\"Authorization: Basic Z3JhbnRzX2FwaTpTM2N1cjNMb2tpOTkh\"\n",
        ["loki:broad:payroll-worker"] =
            "ts=2026-12-25T10:20:00Z level=warn classification=\"PROTECTED // PERSONAL PRIVACY\" bsb=062-000 account=10482931\n" +
            "ts=2026-12-25T10:20:05Z level=error db_dsn=\"postgresql://payroll_ro:S3cur3Loki99!@pg-syd.internal:5432/payroll\"\n",
        ["loki:broad:billing-webhook"] =
            "ts=2026-12-25T10:25:00Z level=info marking=\"OFFICIAL: Sensitive\" supplier_abn=\"51 824 753 556\"\n" +
            "ts=2026-12-25T10:25:02Z level=debug webhook_secret=whsec_aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX2yZ4\n",
        ["loki:clean:secops-scrubbed"] =
            "ts=2026-12-25T10:30:00Z level=info service=secops-gateway status=200 latency_ms=14 region=ap-southeast-2\n" +
            "ts=2026-12-25T10:30:01Z level=info service=secops-gateway msg=\"alloy regex scrubber active\"\n",
    };

    public static Uri ResolveApiBase(SourceSettings settings) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(settings.EndpointUrl);

    public static bool IsSafeLogQlLabelValue(string value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 128) return false;
        foreach (var ch in value)
        {
            if (!(char.IsLetterOrDigit(ch) || ch is '.' or '_' or '-' or '/'))
            {
                return false;
            }
        }

        return true;
    }

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Loki", _ =>
        {
            var server = ResolveApiBase(context.Source.Settings);
            var (token, tenant, identity) = ResolveOptionalAuth(context.Source.Settings);
            return new Question(server, () => CreateGetRequest(new Uri(server, "loki/api/v1/labels"), token, tenant), identity, NoSignIn: token is null);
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
        var (token, tenant, _) = ResolveOptionalAuth(settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, token, tenant));
        var found = new LiveInventory(context, api, "log streams");
        var labels = new Uri(server, $"loki/api/v1/labels?start={Since()}");

        // The tenant is a name, not a secret. Loki leaves sign-in to whatever stands in front of it.
        var isOpen = await new PagedApi(client, context, uri => CreateGetRequest(uri, null, tenant)).GetAsync(labels, cancellationToken, CoverageRecorder.NotCounted) is not null;
        var id = $"loki:{context.Source.Id}";
        var grant = isOpen
            ? found.Grant(LiveInventory.Anyone, "loki-anonymous-api", id)
            : found.Grant(new PrincipalRecord("loki:permitted", "People who can sign in to Loki", "group"), "loki-sign-in", id);
        var repository = found.Repository(
            id, $"Loki: {server.Host}", server.AbsoluteUri, "loki-logs", [grant], encrypted: server.Scheme == Uri.UriSchemeHttps,
            publicReason: isOpen ? "Loki answers anyone who can reach it, without signing in" : null, tags: new() { ["host"] = server.Host });

        // Every stream has at least one label. Going through them all, and leaving out streams that an
        // earlier label covered, reaches every stream once.
        var names = new List<string>();
        await foreach (var label in api.ListAsync(labels, PagedApi.In("data"), NextPage.None, cancellationToken, required: true)) names.Add(label.ToString());
        var covered = string.Empty;
        foreach (var name in names.Where(static n => n is not ("" or "__stream_shard__")).OrderBy(static n => Array.IndexOf(PreferredLabels, n) is var at and >= 0 ? at : PreferredLabels.Length).ThenBy(static n => n, StringComparer.Ordinal))
        {
            var values = new SortedSet<string>(StringComparer.Ordinal);
            var question = NextPage.With(new Uri(server, $"loki/api/v1/series?start={Since()}"), "match[]", $"{{{name}=~\".+\"{covered}}}");
            await foreach (var stream in api.ListAsync(question, PagedApi.In("data"), NextPage.None, cancellationToken)) values.Add(stream.Text(name) ?? string.Empty);
            foreach (var value in values)
            {
                if (found.IsFull()) return found.Build();
                if (value.Length == 0 || (settings.IncludeSites is { Count: > 0 } wanted && !wanted.Any(w => w.Trim().Equals(value, StringComparison.OrdinalIgnoreCase)))) continue;
                if (!IsSafeLogQlLabelValue(value))
                {
                    api.Missed(CoverageScopes.Inventory, "Some log streams have names with characters that Riffle does not put in a question");
                    continue;
                }

                // Logs go on for ever, so only the newest lines are read.
                var file = value.Replace('/', '-');
                found.Item(
                    repository, $"{id}:{name}:{value}", $"stream-{file}.log", $"/{name}/{value}.log", server.AbsoluteUri, "text/plain", [],
                    new() { ["query"] = $"{{{name}=\"{value}\"{covered}}}", [DiscoveredAsset.SampledKey] = "true" });
            }

            covered += $", {name}=\"\"";
        }

        return found.Build();
    }

    private static readonly string[] PreferredLabels = ["job", "service_name", "app", "container", "namespace"];

    /// <summary>Thirty days ago, which is as far back as Loki answers in one question unless it is told otherwise.</summary>
    private static string Since() => $"{DateTimeOffset.UtcNow.Date.AddDays(-30).Subtract(DateTime.UnixEpoch).Ticks * 100}";

    public async Task<byte[]> ReadAssetSampleAsync(
        ConnectorContext context,
        DiscoveredAsset asset,
        int maxBytes,
        CancellationToken cancellationToken = default)
    {
        var bounded = Math.Clamp(maxBytes, 1024, 16 * 1024 * 1024);
        if (asset.Metadata is null) return [];
        if (asset.Metadata.TryGetValue("fixtureKey", out var fKey) && FixtureContentMap.TryGetValue(fKey, out var fixtureBody)) return LiveInventory.Cut(FixturePayloads.Utf8(fixtureBody), bounded);
        if (!asset.Metadata.TryGetValue("query", out var query)) return [];

        var settings = context.Source.Settings;
        var (token, tenant, _) = ResolveOptionalAuth(settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, token, tenant));
        var limit = Math.Clamp(settings.MaxSampleRows ?? 1_000, 10, 5_000);
        var question = NextPage.With(new Uri(ResolveApiBase(settings), $"loki/api/v1/query_range?limit={limit}&direction=backward&start={Since()}"), "query", query);
        var text = new StringBuilder();
        if (await api.GetAsync(question, cancellationToken, CoverageScopes.Content) is { } answer)
        {
            foreach (var line in (answer.Object("data")?.Array("result") ?? []).SelectMany(static stream => stream.Array("values")).Where(static entry => entry.ValueKind == JsonValueKind.Array && entry.GetArrayLength() >= 2))
            {
                text.Append(line[1].ToString().Replace('\r', ' ').Replace('\n', ' ')).Append('\n');
            }
        }

        return LiveInventory.Cut(Encoding.UTF8.GetBytes(text.ToString()), bounded);
    }

    private static HttpRequestMessage CreateGetRequest(Uri uri, string? token, string? orgId)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        req.Headers.UserAgent.ParseAdd("Riffle-Sovereign-DSPM/1.0");
        if (!string.IsNullOrWhiteSpace(token))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }

        if (!string.IsNullOrWhiteSpace(orgId))
        {
            req.Headers.TryAddWithoutValidation("X-Scope-OrgID", orgId);
        }

        return req;
    }

    private static (string? Token, string? OrgId, string Identity) ResolveOptionalAuth(SourceSettings settings)
    {
        string? token = null;
        if (!string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar))
        {
            var envVar = settings.DelegatedTokenEnvVar.Trim();
            var raw = Environment.GetEnvironmentVariable(envVar);
            if (string.IsNullOrWhiteSpace(raw))
            {
                throw new InvalidOperationException($"Loki bearer token environment variable '{envVar}' is not set.");
            }

            token = raw.Trim();
        }

        var orgId = string.IsNullOrWhiteSpace(settings.ProjectId) ? null : settings.ProjectId.Trim();
        var identity = token is not null
            ? $"loki-token-env:{settings.DelegatedTokenEnvVar}" + (orgId is not null ? $" (org:{orgId})" : "")
            : orgId is not null
                ? $"loki-org:{orgId}"
                : "loki-unauthenticated";
        return (token, orgId, identity);
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);

    private static ConnectorInventory BuildFixtureInventory(DataSourceConfig source)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");
        var sourceId = source.Id;
        var region = string.IsNullOrWhiteSpace(source.Settings.Region) ? "sovereign-onprem" : source.Settings.Region.Trim();

        var anon = new PrincipalRecord("public:loki-unauth", "Unauthenticated Loki Port 3100 (auth_enabled=false)", "anonymous", External: true, BroadScope: true);
        var sreUser = new PrincipalRecord("loki:user:alex.chen", "Alex Chen (SRE Engineer)", "user", Email: "alex.chen@agency.gov.au");
        var obsGroup = new PrincipalRecord("loki:group:observability-viewers", "Observability All-Org Log Viewers", "group", MemberIds: [sreUser.Id], BroadScope: true);
        var secOps = new PrincipalRecord("loki:role:secops-ro", "SecOps Scoped Log Auditor", "service-principal", BroadScope: false);

        var unauthRepoId = $"loki:{sourceId}:legacy-3100";
        var tlsRepoId = $"loki:{sourceId}:sovereign-tls";

        var anonGrants = new List<AccessGrant>
        {
            new("loki-fix-anon", anon.Id, anon.DisplayName, anon.Type, "read", "loki-unauthenticated", unauthRepoId,
                "Single-tenant Loki HTTP 3100 responds to unauthenticated LogQL queries without TLS", External: true, Anonymous: true, LinkScope: "anonymous"),
        };
        var broadGrants = new List<AccessGrant>
        {
            new("loki-fix-broad", obsGroup.Id, obsGroup.DisplayName, obsGroup.Type, "read", "loki-org-viewer", tlsRepoId,
                "All-org Grafana/Loki viewers can read unscrubbed payroll and billing log streams"),
        };
        var secGrants = new List<AccessGrant>
        {
            new("loki-fix-sec", secOps.Id, secOps.DisplayName, secOps.Type, "read", "loki-scoped-tenant", tlsRepoId,
                "Scoped SecOps tenant with Alloy PII regex scrubbing enabled"),
        };

        var repositories = new List<RepositoryRecord>
        {
            new(unauthRepoId, sourceId, ConnectorTypes.LokiLogs, "Grafana Loki Legacy Collector (HTTP 3100)",
                "http://loki-legacy.internal.gov.au:3100/", "loki-logs", false, true, true,
                new Dictionary<string, string> { ["cluster"] = "legacy-logs", ["region"] = region },
                anonGrants, Region: region, EncryptionDetails: "Plaintext HTTP port 3100", PublicAccessReason: "Loki auth_enabled: false exposes all application logs without credentials"),
            new(tlsRepoId, sourceId, ConnectorTypes.LokiLogs, "Grafana Loki Sovereign Multi-Tenant Gateway",
                "https://loki.internal.gov.au/", "loki-logs", true, false, true,
                new Dictionary<string, string> { ["cluster"] = "sovereign-logs", ["region"] = region },
                secGrants, Region: region, EncryptionDetails: "TLS 1.3 with X-Scope-OrgID tenant isolation"),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: $"loki:{sourceId}:grants-api",
                CanonicalUri: "http://loki-legacy.internal.gov.au:3100/loki/api/v1/query_range?query=%7Bjob%3D%22grants-api%22%7D",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.LokiLogs,
                RepositoryId: unauthRepoId,
                RepositoryName: repositories[0].Name,
                Name: "stream-grants-api.log",
                Path: "/streams/job/grants-api/stream-grants-api.log",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["loki:unauth:grants-api"]).Length,
                LastModifiedAt: now,
                Grants: anonGrants,
                OwnerDisplayName: "Log Stream: job=grants-api",
                DeclaredLabel: "OFFICIAL",
                Encrypted: false,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "loki:unauth:grants-api", ["region"] = region }),
            new(
                Id: $"loki:{sourceId}:payroll-worker",
                CanonicalUri: "https://loki.internal.gov.au/loki/api/v1/query_range?query=%7Bjob%3D%22payroll-worker%22%7D",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.LokiLogs,
                RepositoryId: tlsRepoId,
                RepositoryName: repositories[1].Name,
                Name: "stream-payroll-worker.log",
                Path: "/streams/job/payroll-worker/stream-payroll-worker.log",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["loki:broad:payroll-worker"]).Length,
                LastModifiedAt: now,
                Grants: broadGrants,
                OwnerDisplayName: "Log Stream: job=payroll-worker",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "loki:broad:payroll-worker", ["region"] = region }),
            new(
                Id: $"loki:{sourceId}:billing-webhook",
                CanonicalUri: "https://loki.internal.gov.au/loki/api/v1/query_range?query=%7Bjob%3D%22billing-webhook%22%7D",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.LokiLogs,
                RepositoryId: tlsRepoId,
                RepositoryName: repositories[1].Name,
                Name: "stream-billing-webhook.log",
                Path: "/streams/job/billing-webhook/stream-billing-webhook.log",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["loki:broad:billing-webhook"]).Length,
                LastModifiedAt: now,
                Grants: broadGrants,
                OwnerDisplayName: "Log Stream: job=billing-webhook",
                DeclaredLabel: PspfLevels.OfficialSensitive,
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "loki:broad:billing-webhook", ["region"] = region }),
            new(
                Id: $"loki:{sourceId}:secops-scrubbed",
                CanonicalUri: "https://loki.internal.gov.au/loki/api/v1/query_range?query=%7Bjob%3D%22secops-scrubbed%22%7D",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.LokiLogs,
                RepositoryId: tlsRepoId,
                RepositoryName: repositories[1].Name,
                Name: "stream-secops-scrubbed.log",
                Path: "/streams/job/secops-scrubbed/stream-secops-scrubbed.log",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["loki:clean:secops-scrubbed"]).Length,
                LastModifiedAt: now,
                Grants: secGrants,
                OwnerDisplayName: "Log Stream: job=secops-scrubbed",
                DeclaredLabel: PspfLevels.Official,
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "loki:clean:secops-scrubbed", ["region"] = region }),
        };

        return new ConnectorInventory(
            ConnectorTypes.LokiLogs,
            sourceId,
            "fixture",
            now,
            [anon, sreUser, obsGroup, secOps],
            repositories,
            assets,
            [
                "Grafana Loki Legacy Collector (HTTP 3100) runs with auth_enabled: false and plaintext HTTP.",
            ]);
    }
}
