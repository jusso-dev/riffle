using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only Apache Kafka / Confluent / Redpanda Schema Registry connector
/// (GET /config, /subjects, /subjects/{subject}/versions/latest).
/// Inspects Avro, JSON Schema, and Protobuf streaming topic schemas for embedded PII examples,
/// undocumented sensitive fields, leaked database URIs in schema docs, and unauthenticated
/// Schema Registry exposure.
/// </summary>
public sealed class SchemaRegistryConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.SchemaRegistry;

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["sr:payroll"] =
            """
            {
              "type": "record",
              "name": "CitizenPayrollEvent",
              "namespace": "au.gov.agency.payroll",
              "doc": "Source pipeline: postgresql://payroll_cdc:S3cur3K4fk4Db99!@cdc-sydney.internal:5432/payroll",
              "fields": [
                { "name": "order_id", "type": "string", "default": "865 414 088" },
                { "name": "employee_tfn", "type": "string", "default": "123 456 782" }
              ]
            }
            """,
        ["sr:claims"] =
            """
            {
              "$schema": "https://json-schema.org/draft/2020-12/schema",
              "title": "OFFICIAL: Sensitive - Citizen Claims Intake Event",
              "type": "object",
              "properties": {
                "medicare_number": { "type": "string", "examples": ["2428 77910 1"] },
                "bank_routing": { "type": "string", "description": "BSB: 062-000 Account Number: 10482931" }
              }
            }
            """,
        ["sr:heartbeat"] =
            """
            {
              "type": "record",
              "name": "PlatformHeartbeat",
              "namespace": "au.gov.agency.telemetry",
              "fields": [
                { "name": "node_id", "type": "string" },
                { "name": "region", "type": "string", "default": "ap-southeast-2" }
              ]
            }
            """,
    };

    public static Uri ValidateAndNormaliseEndpoint(string? rawEndpoint) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(rawEndpoint);

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "the schema registry", _ =>
        {
            var server = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
            var (signIn, identity) = SignIn.Read(context.Source.Settings);
            return new Question(server, () => CreateGetRequest(new Uri(server, "subjects"), signIn), identity, NoSignIn: signIn is null);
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

    public Task<byte[]> ReadAssetSampleAsync(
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
                var bytes = FixturePayloads.Utf8(NormaliseAvroSchemaForInspection(content));
                return Task.FromResult(LiveInventory.Cut(bytes, maxBytes));
            }

            return Task.FromResult<byte[]>([]);
        }

        return Task.FromResult(LiveInventory.ListedText(asset, maxBytes) ?? []);
    }

    /// <summary>
    /// Enriches Avro JSON schemas by pairing each fields[].name with its default/doc values under
    /// avroFieldDefaults / avroFieldDocs so Riffle's structured JSON extractor preserves exact
    /// field-name context (isolating order_id while detecting employee_tfn defaults).
    /// </summary>
    internal static string NormaliseAvroSchemaForInspection(string rawSchema)
    {
        if (string.IsNullOrWhiteSpace(rawSchema) || !rawSchema.TrimStart().StartsWith('{'))
        {
            return rawSchema;
        }

        try
        {
            using var doc = JsonDocument.Parse(rawSchema);
            if (doc.RootElement.ValueKind != JsonValueKind.Object ||
                !doc.RootElement.TryGetProperty("fields", out var fieldsEl) ||
                fieldsEl.ValueKind != JsonValueKind.Array)
            {
                return rawSchema;
            }

            var defaults = new Dictionary<string, string>(StringComparer.Ordinal);
            var docs = new Dictionary<string, string>(StringComparer.Ordinal);

            Collect(doc.RootElement, string.Empty);

            if (defaults.Count == 0 && docs.Count == 0) return rawSchema;

            // A record can hold other records, in a list of choices, an array or a map.
            void Collect(JsonElement type, string path)
            {
                if (type.ValueKind == JsonValueKind.Array)
                {
                    foreach (var choice in type.EnumerateArray()) Collect(choice, path);
                    return;
                }

                foreach (var field in type.Array("fields"))
                {
                    if (field.Text("name") is not { Length: > 0 } name) continue;
                    if (field.TryGetProperty("default", out var value) && value.ValueKind is JsonValueKind.String or JsonValueKind.Number && value.ToString().Trim().Length > 0) defaults[path + name] = value.ToString();
                    if (field.Text("doc") is { Length: > 0 } note) docs[path + name] = note;
                    if (field.TryGetProperty("type", out var inner)) Collect(inner, $"{path}{name}.");
                }

                foreach (var part in new[] { "type", "items", "values" })
                {
                    if (type.ValueKind == JsonValueKind.Object && type.TryGetProperty(part, out var inner) && inner.ValueKind is JsonValueKind.Object or JsonValueKind.Array) Collect(inner, path);
                }
            }

            using var ms = new MemoryStream();
            using (var writer = new Utf8JsonWriter(ms))
            {
                writer.WriteStartObject();
                foreach (var prop in doc.RootElement.EnumerateObject())
                {
                    prop.WriteTo(writer);
                }

                if (defaults.Count > 0)
                {
                    writer.WriteStartObject("avroFieldDefaults");
                    foreach (var (k, v) in defaults) writer.WriteString(k, v);
                    writer.WriteEndObject();
                }

                if (docs.Count > 0)
                {
                    writer.WriteStartObject("avroFieldDocs");
                    foreach (var (k, v) in docs) writer.WriteString(k, v);
                    writer.WriteEndObject();
                }

                writer.WriteEndObject();
            }

            return Encoding.UTF8.GetString(ms.ToArray());
        }
        catch (JsonException)
        {
            return rawSchema;
        }
    }

    private async Task<ConnectorInventory> DiscoverLiveAsync(ConnectorContext context, CancellationToken ct)
    {
        var settings = context.Source.Settings;
        var server = ValidateAndNormaliseEndpoint(settings.EndpointUrl);
        var (authHeader, _) = SignIn.Read(settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, authHeader));
        var visitor = new PagedApi(client, context, static uri => CreateGetRequest(uri, null));
        var found = new LiveInventory(context, api, "schemas");
        var id = $"sr:{context.Source.Id}";
        var isOpen = await visitor.AnyoneCanReadAsync(new Uri(server, "subjects"), ct);
        var grant = isOpen
            ? found.Grant(LiveInventory.Anyone, "schema-registry-anonymous", id)
            : found.Grant(new PrincipalRecord("sr:permitted", "People and services that can sign in to the schema registry", "group"), "schema-registry-sign-in", id);
        var repository = found.Repository(
            id, $"Schema registry: {server.Host}", server.AbsoluteUri, "schema-registry", [grant], encrypted: server.Scheme == Uri.UriSchemeHttps,
            publicReason: isOpen ? "The schema registry answers anyone who can reach it, without signing in" : null, tags: new() { ["host"] = server.Host });

        await foreach (var item in api.ListAsync(new Uri(server, "subjects"), PagedApi.Array, NextPage.None, ct, required: true))
        {
            if (found.IsFull()) break;
            if (item.ToString() is not { Length: > 0 } subject) continue;
            if (settings.IncludeSites is { Count: > 0 } wanted && !wanted.Any(w => subject.Contains(w.Trim(), StringComparison.OrdinalIgnoreCase))) continue;
            var address = new Uri(server, $"subjects/{Uri.EscapeDataString(subject)}/versions/latest");
            if (await api.GetAsync(address, ct) is not { } latest || latest.Text("schema") is not { } schema) continue;
            var isText = latest.Text("schemaType") == "PROTOBUF";
            var file = $"{subject.Replace('/', '_').Replace('\\', '_')}{(isText ? ".txt" : ".json")}";
            found.Text(repository, $"{id}:subject:{subject}", file, $"/subjects/{file}", address.AbsoluteUri, isText ? "text/plain" : "application/json", [], NormaliseAvroSchemaForInspection(schema));
        }

        return found.Build();
    }

    private static HttpRequestMessage CreateGetRequest(Uri uri, AuthenticationHeaderValue? auth)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.schemaregistry.v1+json"));
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        if (auth is not null) req.Headers.Authorization = auth;
        return req;
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);

    private static ConnectorInventory BuildFixtureInventory(string sourceId, string region)
    {
        var now = DateTimeOffset.UtcNow;
        var recent = now.AddHours(-2).ToString("O");

        var principals = new List<PrincipalRecord>
        {
            new("sr:principal:anonymous", "Schema Registry Unauthenticated Client", "anonymous", External: true, BroadScope: true),
            new("sr:group:kafka-consumers-all", "Kafka / Redpanda Cluster Clients", "group", MemberCount: 65, BroadScope: true),
            new("sr:group:telemetry-ops", "Platform Telemetry Maintainers", "group", MemberCount: 4, BroadScope: false),
        };

        const string payrollRepoId = "sr:cluster:sovereign-redpanda:payroll";
        const string claimsRepoId = "sr:cluster:sovereign-redpanda:claims";

        var repositories = new List<RepositoryRecord>
        {
            new(
                Id: payrollRepoId,
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.SchemaRegistry,
                Name: "Schema Registry: redpanda-sydney (Unauthenticated)",
                Location: "https://schema-registry.sydney.internal:8081/",
                Kind: "schema-registry",
                Encrypted: true,
                PublicAccessEnabled: true,
                Managed: true,
                Tags: new Dictionary<string, string> { ["cluster"] = "redpanda-sydney", ["region"] = region },
                Grants:
                [
                    new("sr-g1", "sr:principal:anonymous", "Schema Registry Unauthenticated Client", "anonymous", "read", "schema-registry-unauthenticated", payrollRepoId, "Unauthenticated Schema Registry exposes subject definitions", External: true, Anonymous: true, LinkScope: "anonymous"),
                ],
                Region: region,
                PublicAccessReason: "Schema Registry authentication is disabled",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: claimsRepoId,
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.SchemaRegistry,
                Name: "Schema Registry: redpanda-sydney (Internal)",
                Location: "https://schema-registry.sydney.internal:8081/contexts/claims",
                Kind: "schema-registry",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["cluster"] = "redpanda-sydney", ["region"] = region },
                Grants:
                [
                    new("sr-g2", "sr:group:kafka-consumers-all", "Kafka / Redpanda Cluster Clients", "group", "read", "schema-registry-acl", claimsRepoId, "All 65 cluster clients can inspect claims schemas"),
                ],
                Region: region,
                DeclaredClassification: PspfLevels.OfficialSensitive),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: "sr:asset:citizen-payroll-value",
                CanonicalUri: "https://schema-registry.sydney.internal:8081/subjects/citizen-payroll-value/versions/latest",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.SchemaRegistry,
                RepositoryId: payrollRepoId,
                RepositoryName: "Schema Registry: redpanda-sydney (Unauthenticated)",
                Name: "citizen-payroll-value.json",
                Path: "/subjects/citizen-payroll-value.json",
                MimeType: "application/json",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["sr:payroll"]).Length,
                LastModifiedAt: recent,
                Grants:
                [
                    new("sr-a1", "sr:principal:anonymous", "Schema Registry Unauthenticated Client", "anonymous", "read", "schema-registry-unauthenticated", "sr:asset:citizen-payroll-value", "Unauthenticated client can read Avro schema with TFN default and CDC DB URI", External: true, Anonymous: true, LinkScope: "anonymous"),
                ],
                DeclaredLabel: PspfLevels.Official,
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "sr:payroll" }),
            new(
                Id: "sr:asset:claims-intake-value",
                CanonicalUri: "https://schema-registry.sydney.internal:8081/subjects/claims-intake-value/versions/latest",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.SchemaRegistry,
                RepositoryId: claimsRepoId,
                RepositoryName: "Schema Registry: redpanda-sydney (Internal)",
                Name: "claims-intake-value.json",
                Path: "/subjects/claims-intake-value.json",
                MimeType: "application/json",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["sr:claims"]).Length,
                LastModifiedAt: recent,
                Grants:
                [
                    new("sr-a2", "sr:group:kafka-consumers-all", "Kafka / Redpanda Cluster Clients", "group", "read", "schema-registry-acl", "sr:asset:claims-intake-value", "Broad cluster consumer group reads Medicare and BSB schema examples"),
                ],
                DeclaredLabel: PspfLevels.OfficialSensitive,
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "sr:claims" }),
            new(
                Id: "sr:asset:platform-heartbeat-value",
                CanonicalUri: "https://schema-registry.sydney.internal:8081/subjects/platform-heartbeat-value/versions/latest",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.SchemaRegistry,
                RepositoryId: claimsRepoId,
                RepositoryName: "Schema Registry: redpanda-sydney (Internal)",
                Name: "platform-heartbeat-value.json",
                Path: "/subjects/platform-heartbeat-value.json",
                MimeType: "application/json",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["sr:heartbeat"]).Length,
                LastModifiedAt: recent,
                Grants:
                [
                    new("sr-a3", "sr:group:telemetry-ops", "Platform Telemetry Maintainers", "group", "read", "schema-registry-acl", "sr:asset:platform-heartbeat-value", "Scoped telemetry schema"),
                ],
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "sr:heartbeat" }),
        };

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.SchemaRegistry,
            SourceId: sourceId,
            Mode: "fixture",
            CollectedAt: now.ToString("O"),
            Principals: principals,
            Repositories: repositories,
            Assets: assets,
            Warnings: []);
    }
}
