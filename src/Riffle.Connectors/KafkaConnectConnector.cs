using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only Apache Kafka Connect Cluster Inspector.
/// Uses ONLY HTTP GET endpoints (GET / and GET /connectors?expand=info&amp;expand=status or
/// GET /connectors/{name}/config) and NEVER creates, updates, pauses, or deletes connectors.
/// Flattens each connector's configuration map into line-isolated .env segments so plaintext
/// JDBC passwords, SASL JAAS credentials, S3 keys, and PII defaults are caught while ConfigProvider
/// references (${vault:...}) remain cleanly noise-free.
/// </summary>
public sealed class KafkaConnectConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.KafkaConnect;

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["kc:unauth:jdbc-grants-source"] =
            "# Connector: jdbc-grants-source\n" +
            "ORDER_ID=865 414 088\n" +
            "DEFAULT_TFN=123 456 782\n" +
            "MEDICARE_SAMPLE=2428 77910 1\n" +
            "CONNECTION_URL=jdbc:postgresql://pg-syd.internal:5432/grants?user=kc_grants&password=S3cur3Kafka99!\n",
        ["kc:broad:s3-payroll-sink"] =
            "# PROTECTED // PERSONAL PRIVACY\n" +
            "PAYROLL_BSB=062-000\n" +
            "PAYROLL_ACCOUNT=10482931\n" +
            "AWS_ACCESS_KEY_ID=AKIA5RFL9K2M4P7W8X3Q\n" +
            "AWS_SECRET_ACCESS_KEY=k9P3mX7qR2vT8wZ4bN6cF1hJ5dL0yS9uA3eG7iK2\n",
        ["kc:broad:debezium-billing-cdc"] =
            "# OFFICIAL: Sensitive\n" +
            "SUPPLIER_ABN=51 824 753 556\n" +
            "SASL_PASSWORD=K9!fKa#2vR7@qL4zW8nP3\n" +
            "CACHE_REDIS_URL=rediss://default:S3cur3Red1s99!@redis-syd.internal:6380/0\n",
        ["kc:tls:secops-audit-sink"] =
            "# Sovereign Audit Sink using Vault ConfigProvider\n" +
            "TOPICS=audit.ism0580.events\n" +
            "SASL_PASSWORD=${vault:secret/data/kafka/connect:audit_token}\n" +
            "CONNECTION_PASSWORD=${file:/run/secrets/connect.properties:db_pass}\n",
    };

    public static Uri ResolveApiBase(SourceSettings settings) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(settings.EndpointUrl);

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Kafka Connect", _ =>
        {
            var server = ResolveApiBase(context.Source.Settings);
            var (signIn, identity) = SignIn.Read(context.Source.Settings);
            return new Question(server, () => CreateGetRequest(new Uri(server, "connectors"), signIn), identity, NoSignIn: signIn is null);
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
        var visitor = new PagedApi(client, context, static uri => CreateGetRequest(uri, null));
        var found = new LiveInventory(context, api, "connectors");
        var id = $"kc:{context.Source.Id}";

        // Kafka Connect has no accounts of its own, so whoever gets in can read every connector.
        var isOpen = await visitor.AnyoneCanReadAsync(new Uri(server, "connectors"), cancellationToken);
        var grant = isOpen
            ? found.Grant(LiveInventory.Anyone, "kafka-connect-anonymous", id)
            : found.Grant(new PrincipalRecord("kc:permitted", "People who can sign in to Kafka Connect", "group"), "kafka-connect-sign-in", id);
        var repository = found.Repository(
            id, $"Kafka Connect: {server.Host}", server.AbsoluteUri, "kafka-connect-cluster", [grant], encrypted: server.Scheme == Uri.UriSchemeHttps,
            publicReason: isOpen ? "Kafka Connect answers anyone who can reach it, without signing in" : null, tags: new() { ["host"] = server.Host });

        // Older servers only list the names.
        await foreach (var item in api.ListAsync(new Uri(server, "connectors?expand=info"), static root => root.ValueKind == JsonValueKind.Object ? root.EnumerateObject().Select(static p => p.Value) : PagedApi.Array(root), NextPage.None, cancellationToken, required: true))
        {
            if (found.IsFull()) break;
            var details = item.Object("info");
            if ((details?.Text("name") ?? item.ToString()) is not { Length: > 0 } name) continue;
            if (settings.IncludeSites is { Count: > 0 } wanted && !wanted.Any(w => w.Trim().Equals(name, StringComparison.OrdinalIgnoreCase))) continue;
            if ((details?.Object("config") ?? await api.GetAsync(new Uri(server, $"connectors/{Uri.EscapeDataString(name)}/config"), cancellationToken)) is not { ValueKind: JsonValueKind.Object } answer) continue;
            var config = new Dictionary<string, string>(StringComparer.Ordinal);
            var kind = "unknown";
            ExtractConfigMap(answer, config, ref kind);
            found.Text(repository, $"{id}:conn:{name}", $"connector-{name}.env", $"/connectors/{name}.env", new Uri(server, $"connectors/{Uri.EscapeDataString(name)}/config").AbsoluteUri, "text/plain", [], FormatConnectorEnv(name, kind, config));
        }

        return found.Build();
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

    private static void ExtractConfigMap(
        JsonElement cfgEl,
        Dictionary<string, string> target,
        ref string connClass)
    {
        foreach (var kv in cfgEl.EnumerateObject())
        {
            var val = kv.Value.ValueKind == JsonValueKind.String
                ? kv.Value.GetString() ?? string.Empty
                : kv.Value.GetRawText();

            if (kv.Name.Equals("connector.class", StringComparison.OrdinalIgnoreCase))
            {
                connClass = val;
                continue;
            }

            if (kv.Name.Equals("name", StringComparison.OrdinalIgnoreCase) ||
                kv.Name.Equals("tasks.max", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            target[kv.Name] = val;
        }
    }

    private static string FormatConnectorEnv(
        string name,
        string connClass,
        Dictionary<string, string> config)
    {
        var sb = new StringBuilder();
        sb.Append("# Kafka Connect Connector: ").AppendLine(name);
        sb.Append("# Class: ").AppendLine(connClass);
        foreach (var kv in config.OrderBy(static p => p.Key, StringComparer.Ordinal))
        {
            var envKey = kv.Key.Replace('.', '_').Replace('-', '_');
            var cleanVal = kv.Value.Replace('\r', ' ').Replace('\n', ' ');
            sb.Append(envKey).Append('=').AppendLine(cleanVal);
        }

        return sb.ToString();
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

        var anon = new PrincipalRecord("public:kc-unauth", "Unauthenticated Connect REST (HTTP 8083)", "anonymous", External: true, BroadScope: true);
        var engUser = new PrincipalRecord("kc:user:jordan.hayes", "Jordan Hayes (Data Engineer)", "user", Email: "jordan.hayes@agency.gov.au");
        var opsGroup = new PrincipalRecord("kc:group:streaming-operators", "Streaming Data Platform Operators", "group", MemberIds: [engUser.Id], BroadScope: true);
        var secOps = new PrincipalRecord("kc:role:secops-admin", "Sovereign SecOps Administrators", "service-principal", BroadScope: false);

        var unauthRepoId = $"kc:{sourceId}:legacy-8083";
        var tlsRepoId = $"kc:{sourceId}:sovereign-8443";

        var anonGrants = new List<AccessGrant>
        {
            new("kc-fix-anon", anon.Id, anon.DisplayName, anon.Type, "read", "kc-unauthenticated-rest", unauthRepoId,
                "Legacy Kafka Connect cluster exposes plaintext HTTP 8083 without authentication", External: true, Anonymous: true, LinkScope: "anonymous"),
        };
        var broadGrants = new List<AccessGrant>
        {
            new("kc-fix-broad", opsGroup.Id, opsGroup.DisplayName, opsGroup.Type, "read", "kc-broad-operator", tlsRepoId,
                "Broad streaming operator group can read plaintext S3 and Debezium connector secrets"),
        };
        var secGrants = new List<AccessGrant>
        {
            new("kc-fix-sec", secOps.Id, secOps.DisplayName, secOps.Type, "read", "kc-configprovider-scoped", tlsRepoId,
                "Scoped SecOps mTLS connector using Vault ConfigProvider secret indirection"),
        };

        var repositories = new List<RepositoryRecord>
        {
            new(unauthRepoId, sourceId, ConnectorTypes.KafkaConnect, "Kafka Connect Legacy Cluster (HTTP 8083)",
                "http://connect-legacy.internal.gov.au:8083/", "kafka-connect-cluster", false, true, true,
                new Dictionary<string, string> { ["cluster"] = "legacy-connect", ["region"] = region },
                anonGrants, Region: region, EncryptionDetails: "Plaintext HTTP port 8083 without TLS", PublicAccessReason: "Kafka Connect REST API accepts unauthenticated requests"),
            new(tlsRepoId, sourceId, ConnectorTypes.KafkaConnect, "Kafka Connect Sovereign Cluster (TLS 8443)",
                "https://connect.internal.gov.au:8443/", "kafka-connect-cluster", true, false, true,
                new Dictionary<string, string> { ["cluster"] = "sovereign-connect", ["region"] = region },
                secGrants, Region: region, EncryptionDetails: "mTLS 1.3 with ConfigProvider secret indirection"),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: $"kc:{sourceId}:grants-jdbc",
                CanonicalUri: "http://connect-legacy.internal.gov.au:8083/connectors/jdbc-grants-source/config",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.KafkaConnect,
                RepositoryId: unauthRepoId,
                RepositoryName: repositories[0].Name,
                Name: "connector-jdbc-grants-source.env",
                Path: "/connectors/jdbc-grants-source/connector-jdbc-grants-source.env",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["kc:unauth:jdbc-grants-source"]).Length,
                LastModifiedAt: now,
                Grants: anonGrants,
                OwnerDisplayName: "Streaming Data Platform Operators",
                DeclaredLabel: "OFFICIAL",
                Encrypted: false,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "kc:unauth:jdbc-grants-source", ["region"] = region }),
            new(
                Id: $"kc:{sourceId}:payroll-s3",
                CanonicalUri: "https://connect.internal.gov.au:8443/connectors/s3-payroll-sink/config",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.KafkaConnect,
                RepositoryId: tlsRepoId,
                RepositoryName: repositories[1].Name,
                Name: "connector-s3-payroll-sink.env",
                Path: "/connectors/s3-payroll-sink/connector-s3-payroll-sink.env",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["kc:broad:s3-payroll-sink"]).Length,
                LastModifiedAt: now,
                Grants: broadGrants,
                OwnerDisplayName: "Streaming Data Platform Operators",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "kc:broad:s3-payroll-sink", ["region"] = region }),
            new(
                Id: $"kc:{sourceId}:billing-cdc",
                CanonicalUri: "https://connect.internal.gov.au:8443/connectors/debezium-billing-cdc/config",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.KafkaConnect,
                RepositoryId: tlsRepoId,
                RepositoryName: repositories[1].Name,
                Name: "connector-debezium-billing-cdc.env",
                Path: "/connectors/debezium-billing-cdc/connector-debezium-billing-cdc.env",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["kc:broad:debezium-billing-cdc"]).Length,
                LastModifiedAt: now,
                Grants: broadGrants,
                OwnerDisplayName: "Streaming Data Platform Operators",
                DeclaredLabel: PspfLevels.OfficialSensitive,
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "kc:broad:debezium-billing-cdc", ["region"] = region }),
            new(
                Id: $"kc:{sourceId}:secops-audit",
                CanonicalUri: "https://connect.internal.gov.au:8443/connectors/secops-audit-sink/config",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.KafkaConnect,
                RepositoryId: tlsRepoId,
                RepositoryName: repositories[1].Name,
                Name: "connector-secops-audit-sink.env",
                Path: "/connectors/secops-audit-sink/connector-secops-audit-sink.env",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["kc:tls:secops-audit-sink"]).Length,
                LastModifiedAt: now,
                Grants: secGrants,
                OwnerDisplayName: "Sovereign SecOps Administrators",
                DeclaredLabel: PspfLevels.Official,
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "kc:tls:secops-audit-sink", ["region"] = region }),
        };

        return new ConnectorInventory(
            ConnectorTypes.KafkaConnect,
            sourceId,
            "fixture",
            now,
            [anon, opsGroup, secOps, engUser],
            repositories,
            assets,
            [
                "Kafka Connect Legacy Cluster (HTTP 8083) exposes connector configurations without TLS or REST authentication.",
            ]);
    }
}
