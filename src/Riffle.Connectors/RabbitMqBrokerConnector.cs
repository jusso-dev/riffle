using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only RabbitMQ Management API Posture &amp; Shovel/Federation Inspector.
/// Uses ONLY HTTP GET control-plane endpoints (GET /api/overview, GET /api/users, GET /api/permissions,
/// and GET /api/parameters) and NEVER consumes, publishes, or deletes queue messages. Detects default
/// 'guest' accounts, plaintext HTTP 15672 management listeners, wildcard '.*' vhost permissions, and
/// embedded amqp:// / amqps:// credentials inside Shovel and Federation runtime parameters.
/// </summary>
public sealed class RabbitMqBrokerConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.RabbitMqBroker;

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["rmq:guest:shovel"] =
            "# RabbitMQ Shovel Runtime Parameters (vhost: /)\n" +
            "ORDER_ID=865 414 088\n" +
            "DEFAULT_TFN=123 456 782\n" +
            "MEDICARE_SAMPLE=2428 77910 1\n" +
            "SHOVEL_DEST_URI=amqps://rmq_grants:S3cur3Rmq99!@broker-syd.internal:5671/grants\n",
        ["rmq:broad:federation"] =
            "# PROTECTED // PERSONAL PRIVACY\n" +
            "PAYROLL_BSB=062-000\n" +
            "PAYROLL_ACCOUNT=10482931\n" +
            "FEDERATION_UPSTREAM_URI=amqps://rmq_payroll:S3cur3Fed99!@broker-cbr.internal:5671/payroll\n",
        ["rmq:broad:billing"] =
            "# OFFICIAL: Sensitive\n" +
            "SUPPLIER_ABN=51 824 753 556\n" +
            "AWS_ACCESS_KEY_ID=AKIA5RFL9K2M4P7W8X3Q\n",
        ["rmq:clean:secops"] =
            "# Scoped SecOps vhost (guest deleted, mTLS EXTERNAL auth enabled)\n" +
            "VHOST_NAME=secops-audit\n" +
            "AUTH_MECHANISM=EXTERNAL\n",
    };

    public static Uri ResolveApiBase(SourceSettings settings) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(settings.EndpointUrl);

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "RabbitMQ", _ =>
        {
            var server = ResolveApiBase(context.Source.Settings);
            var (signIn, identity) = SignIn.Read(context.Source.Settings);
            return new Question(server, () => CreateGetRequest(new Uri(server, "api/overview"), signIn), identity, NoSignIn: signIn is null);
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
        var (authHeader, _) = SignIn.Read(settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, authHeader));
        var found = new LiveInventory(context, api, "settings");
        var id = $"rmq:{context.Source.Id}";

        // RabbitMQ is installed with the account guest and the password guest. Being able to use them is the
        // problem, not an account of that name, which by default only works on the server itself.
        var guest = new AuthenticationHeaderValue("Basic", Convert.ToBase64String("guest:guest"u8));
        var isOpen = await new PagedApi(client, context, uri => CreateGetRequest(uri, guest)).GetAsync(new Uri(server, "api/whoami"), cancellationToken, CoverageRecorder.NotCounted) is not null;
        if (isOpen) found.Warnings.Add("RabbitMQ accepts the account and password it was installed with (guest and guest). Delete that account.");
        var users = await ReadUsersAsync();

        var repository = found.Repository(
            id, $"RabbitMQ: {server.Host}", server.AbsoluteUri, "rabbitmq-broker", isOpen ? [found.Grant(LiveInventory.Anyone, "rabbitmq-default-password", id, "admin", "Anyone can sign in with the password RabbitMQ was installed with")] : [],
            encrypted: server.Scheme == Uri.UriSchemeHttps, publicReason: isOpen ? "RabbitMQ accepts the password it was installed with" : null, tags: new() { ["host"] = server.Host });

        // Links to other brokers, and the limits on queues. Links hold the address and password of the other end.
        foreach (var (path, kind) in new[] { ("api/parameters", "parameters"), ("api/global-parameters", "parameters"), ("api/policies", "policies") })
        {
            await foreach (var item in api.ListAsync(new Uri(server, path), PagedApi.Array, NextPage.None, cancellationToken, required: path == "api/parameters"))
            {
                if (found.IsFull()) break;
                if (item.Text("name") is not { Length: > 0 } name) continue;
                var place = item.Text("vhost") ?? "all";
                var component = item.Text("component") ?? kind;
                var target = $"{id}:{kind}:{place}:{component}:{name}";
                var text = new StringBuilder($"# RabbitMQ {component}/{name} ({place})\n");
                foreach (var entry in (item.Object("value") ?? item.Object("definition"))?.EnumerateObject() ?? default)
                {
                    text.Append(entry.Name.Replace('-', '_').Replace('.', '_')).Append('=').Append(entry.Value.ToString().Replace('\r', ' ').Replace('\n', ' ')).Append('\n');
                }

                List<AccessGrant> grants = users is null
                    ? [found.Grant(new PrincipalRecord("rmq:permitted", "People who RabbitMQ lets read this", "group"), "rabbitmq-permission", target)]
                    : [.. users.Where(u => u.Reads(place)).Select(u => found.Grant(u.Who, "rabbitmq-permission", target))];
                var file = $"{component}-{name}.env";
                found.Text(repository, target, file, $"/{kind}/{place.Trim('/')}/{file}", new Uri(server, kind == "policies" ? "#/policies" : "#/").AbsoluteUri, "text/plain", grants, text.ToString());
            }
        }

        return found.Build();

        // Settings are shown to administrators, and to policy makers in the virtual hosts they can use.
        async Task<List<(PrincipalRecord Who, Func<string, bool> Reads)>?> ReadUsersAsync()
        {
            if (await api.GetAsync(new Uri(server, "api/users"), cancellationToken, CoverageScopes.Identity) is not { } answer) return null;
            var places = new HashSet<(string User, string Place)>();
            await foreach (var permission in api.ListAsync(new Uri(server, "api/permissions"), PagedApi.Array, NextPage.None, cancellationToken, CoverageScopes.Identity)) places.Add((permission.Text("user") ?? string.Empty, permission.Text("vhost") ?? string.Empty));
            var all = new List<(PrincipalRecord, Func<string, bool>)>();
            foreach (var user in PagedApi.Array(answer))
            {
                if (user.Text("name") is not { Length: > 0 } name) continue;
                var tags = user.Text("tags")?.Split(',', StringSplitOptions.TrimEntries) ?? [.. user.Strings("tags")];
                var who = new PrincipalRecord($"rmq:user:{name}", $"{name} (RabbitMQ user)", "user");
                if (tags.Contains("administrator")) all.Add((who, static _ => true));
                else if (tags.Contains("policymaker")) all.Add((who, place => places.Contains((name, place))));
            }

            return all;
        }
    }

    public Task<byte[]> ReadAssetSampleAsync(
        ConnectorContext context,
        DiscoveredAsset asset,
        int maxBytes,
        CancellationToken cancellationToken = default)
    {
        var bounded = Math.Clamp(maxBytes, 1024, 16 * 1024 * 1024);
        if (LiveInventory.ListedText(asset, bounded) is { } listed) return Task.FromResult(listed);
        return Task.FromResult(asset.Metadata?.TryGetValue("fixtureKey", out var key) == true && FixtureContentMap.TryGetValue(key, out var text) ? LiveInventory.Cut(FixturePayloads.Utf8(text), bounded) : []);
    }

    private static HttpRequestMessage CreateGetRequest(Uri uri, AuthenticationHeaderValue? authHeader)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        req.Headers.UserAgent.ParseAdd("Riffle-Sovereign-DSPM/1.0");
        if (authHeader is not null)
        {
            req.Headers.Authorization = authHeader;
        }

        return req;
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);

    private static ConnectorInventory BuildFixtureInventory(DataSourceConfig source)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");
        var sourceId = source.Id;
        var region = string.IsNullOrWhiteSpace(source.Settings.Region) ? "sovereign-onprem" : source.Settings.Region.Trim();

        var guest = new PrincipalRecord("public:rmq-guest", "RabbitMQ Default 'guest' User (HTTP 15672)", "anonymous", External: true, BroadScope: true);
        var mqEng = new PrincipalRecord("rmq:user:taylor.smith", "Taylor Smith (Integration Engineer)", "user", Email: "taylor.smith@agency.gov.au");
        var wildcardGroup = new PrincipalRecord("rmq:role:wildcard-vhost-users", "RabbitMQ Wildcard (.*) Default Vhost Users", "group", MemberIds: [mqEng.Id], BroadScope: true);
        var secOps = new PrincipalRecord("rmq:role:monitoring-ro", "RabbitMQ Scoped Monitoring Auditor", "service-principal", BroadScope: false);

        var legacyRepoId = $"rmq:{sourceId}:legacy-15672";
        var tlsRepoId = $"rmq:{sourceId}:sovereign-15671";

        var guestGrants = new List<AccessGrant>
        {
            new("rmq-fix-guest", guest.Id, guest.DisplayName, guest.Type, "read", "rmq-default-guest", legacyRepoId,
                "Legacy RabbitMQ HTTP 15672 exposes Shovel AMQP credentials with default 'guest' account active", External: true, Anonymous: true, LinkScope: "anonymous"),
        };
        var broadGrants = new List<AccessGrant>
        {
            new("rmq-fix-broad", wildcardGroup.Id, wildcardGroup.DisplayName, wildcardGroup.Type, "read", "rmq-wildcard-vhost", tlsRepoId,
                "Wildcard '.*' vhost permissions expose Federation upstream credentials"),
        };
        var secGrants = new List<AccessGrant>
        {
            new("rmq-fix-sec", secOps.Id, secOps.DisplayName, secOps.Type, "read", "rmq-monitoring-ro", tlsRepoId,
                "Scoped SecOps mTLS EXTERNAL auth vhost with zero plaintext credentials"),
        };

        var repositories = new List<RepositoryRecord>
        {
            new(legacyRepoId, sourceId, ConnectorTypes.RabbitMqBroker, "RabbitMQ Legacy Broker (HTTP 15672)",
                "http://rmq-legacy.internal.gov.au:15672/", "rabbitmq-broker", false, true, true,
                new Dictionary<string, string> { ["cluster"] = "legacy-mq", ["region"] = region },
                guestGrants, Region: region, EncryptionDetails: "Plaintext HTTP port 15672", PublicAccessReason: "Default 'guest' account active on legacy Management API"),
            new(tlsRepoId, sourceId, ConnectorTypes.RabbitMqBroker, "RabbitMQ Sovereign Cluster (TLS 15671)",
                "https://rabbitmq.internal.gov.au:15671/", "rabbitmq-broker", true, false, true,
                new Dictionary<string, string> { ["cluster"] = "sovereign-mq", ["region"] = region },
                secGrants, Region: region, EncryptionDetails: "TLS 1.3 + x509 EXTERNAL auth"),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: $"rmq:{sourceId}:shovel-grants",
                CanonicalUri: "http://rmq-legacy.internal.gov.au:15672/api/parameters/shovel/%2F/grants-replication",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.RabbitMqBroker,
                RepositoryId: legacyRepoId,
                RepositoryName: repositories[0].Name,
                Name: "shovel-grants-replication.env",
                Path: "/parameters/shovel/grants-replication/shovel-grants-replication.env",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["rmq:guest:shovel"]).Length,
                LastModifiedAt: now,
                Grants: guestGrants,
                OwnerDisplayName: "RabbitMQ vhost: /",
                DeclaredLabel: "OFFICIAL",
                Encrypted: false,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "rmq:guest:shovel", ["region"] = region }),
            new(
                Id: $"rmq:{sourceId}:fed-payroll",
                CanonicalUri: "https://rabbitmq.internal.gov.au:15671/api/parameters/federation-upstream/%2F/payroll",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.RabbitMqBroker,
                RepositoryId: tlsRepoId,
                RepositoryName: repositories[1].Name,
                Name: "federation-payroll-upstream.env",
                Path: "/parameters/federation-upstream/payroll/federation-payroll-upstream.env",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["rmq:broad:federation"]).Length,
                LastModifiedAt: now,
                Grants: broadGrants,
                OwnerDisplayName: "RabbitMQ vhost: /",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "rmq:broad:federation", ["region"] = region }),
            new(
                Id: $"rmq:{sourceId}:pol-billing",
                CanonicalUri: "https://rabbitmq.internal.gov.au:15671/api/parameters/shovel/billing/export",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.RabbitMqBroker,
                RepositoryId: tlsRepoId,
                RepositoryName: repositories[1].Name,
                Name: "policies-billing-vhost.env",
                Path: "/parameters/shovel/billing/policies-billing-vhost.env",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["rmq:broad:billing"]).Length,
                LastModifiedAt: now,
                Grants: broadGrants,
                OwnerDisplayName: "RabbitMQ vhost: billing",
                DeclaredLabel: PspfLevels.OfficialSensitive,
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "rmq:broad:billing", ["region"] = region }),
            new(
                Id: $"rmq:{sourceId}:secops-vhost",
                CanonicalUri: "https://rabbitmq.internal.gov.au:15671/api/vhosts/secops-audit",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.RabbitMqBroker,
                RepositoryId: tlsRepoId,
                RepositoryName: repositories[1].Name,
                Name: "vhost-secops-hardened.env",
                Path: "/vhosts/secops-audit/vhost-secops-hardened.env",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["rmq:clean:secops"]).Length,
                LastModifiedAt: now,
                Grants: secGrants,
                OwnerDisplayName: "RabbitMQ vhost: secops-audit",
                DeclaredLabel: PspfLevels.Official,
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "rmq:clean:secops", ["region"] = region }),
        };

        return new ConnectorInventory(
            ConnectorTypes.RabbitMqBroker,
            sourceId,
            "fixture",
            now,
            [guest, mqEng, wildcardGroup, secOps],
            repositories,
            assets,
            [
                "RabbitMQ Legacy Broker (HTTP 15672) retains default 'guest' account and plaintext Shovel AMQP URIs.",
            ]);
    }
}
