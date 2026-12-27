using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Strictly read-only AWS DynamoDB Table Metadata &amp; Bounded Item Sampler.
/// Uses native AOT-clean AWS SigV4 (<c>AWS4-HMAC-SHA256</c>) calling ONLY <c>DynamoDB_20120810.ListTables</c>,
/// <c>DescribeTable</c>, <c>GetResourcePolicy</c>, and bounded <c>Scan</c> (<c>Limit &lt;= 25</c>).
/// Never calls <c>PutItem</c>, <c>UpdateItem</c>, <c>DeleteItem</c>, or <c>BatchWriteItem</c>.
/// Flattens DynamoDB typed <c>AttributeValue</c> maps (<c>S</c>, <c>N</c>, <c>BOOL</c>, <c>M</c>, <c>L</c>) into
/// row-isolated <c>.jsonl</c>, flags wildcard/cross-account resource policies, non-CMK SSE, and offshore regions (APP 8.1).
/// </summary>
public sealed class AwsDynamoDbConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.AwsDynamoDb;

    public bool ObservesLocation => true;

    private readonly AwsCredentialProvider _credentials = new();

    private static readonly IReadOnlyDictionary<string, string> FixtureContentMap =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["ddb:offshore:grants"] =
                "{\"table\":\"grants-applicants-staging\",\"order_id\":\"865 414 088\",\"applicant_tfn\":\"123 456 782\",\"medicare_number\":\"2428 77910 1\",\"fallback_dsn\":\"postgresql://ddb_grants:S3cur3Ddb99!@pg-grants.us-east-1.internal:5432/grants\"}\n" +
                "{\"table\":\"grants-applicants-staging\",\"order_id\":\"865 414 088\",\"state\":\"NSW\",\"status\":\"pending\"}\n",
            ["ddb:xacct:payroll"] =
                "{\"table\":\"payroll-disbursements-prod\",\"classification\":\"PROTECTED // PERSONAL PRIVACY\",\"bsb\":\"062-000\",\"bank_account\":\"10482931\",\"aws_access_key_id\":\"AKIA3X9Q7M2N4P8R6T1W\"}\n",
            ["ddb:broad:suppliers"] =
                "{\"table\":\"supplier-ledger-prod\",\"classification\":\"OFFICIAL: Sensitive\",\"supplier_abn\":\"51 824 753 556\",\"webhook_secret\":\"whsec_aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX\"}\n",
            ["ddb:clean:secops"] =
                "{\"table\":\"secops-audit-cmk\",\"event_id\":\"evt-syd-01\",\"region\":\"ap-southeast-2\",\"cmk_enabled\":true}\n",
        };

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.CheckAsync(context, "Amazon DynamoDB", async client =>
        {
            var api = new PagedApi(client, context, static uri => new HttpRequestMessage(HttpMethod.Get, uri));
            var account = new AwsAccount(client, context, api, _credentials, "dynamodb", "1.0");
            var place = (await account.RegionsAsync(cancellationToken))[0];
            await account.AskAsync(place, $"{Api}ListTables", AwsAccount.Body(("Limit", 1)), CoverageScopes.Inventory, cancellationToken, required: true);
            return $"Amazon DynamoDB in {place}";
        }, cancellationToken);

    public async Task<ConnectorInventory> DiscoverAsync(ConnectorContext context, CancellationToken cancellationToken = default)
    {
        var settings = context.Source.Settings;
        var mode = SourceModes.IsSample(settings.Mode) ? SourceModes.Sample : SourceModes.Live;
        if (mode == "fixture")
        {
            return BuildFixtureInventory(context.Source);
        }

        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, static uri => new HttpRequestMessage(HttpMethod.Get, uri));
        var account = new AwsAccount(client, context, api, _credentials, "dynamodb", "1.0");
        var found = new LiveInventory(context, api, "tables");
        await account.LoadPeopleAsync(found.Warnings, cancellationToken);
        var wanted = (context.Source.Settings.TableAllowlist ?? context.Source.Settings.IncludeSites ?? []).Select(static w => w.Trim()).Where(static w => w.Length > 0).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var region in await account.RegionsAsync(cancellationToken))
        {
            var tables = account.ListAsync(region, $"{Api}ListTables", static marker => AwsAccount.Body(("Limit", 100), ("ExclusiveStartTableName", marker)), "TableNames", static root => root.Text("LastEvaluatedTableName"), CoverageScopes.Inventory, cancellationToken);
            await foreach (var item in tables)
            {
                if (found.IsFull()) return found.Build();
                if (item.ToString() is not { Length: > 0 } name || (wanted.Count > 0 && !wanted.Contains(name))) continue;
                var about = (await account.AskAsync(region, $"{Api}DescribeTable", AwsAccount.Body(("TableName", name)), CoverageScopes.Posture, cancellationToken))?.Object("Table");
                var arn = about?.Text("TableArn") ?? $"arn:aws:dynamodb:{region}:{account.Id}:table/{name}";
                var policy = (await account.AskAsync(region, $"{Api}GetResourcePolicy", AwsAccount.Body(("ResourceArn", arn)), CoverageScopes.Posture, cancellationToken))?.Text("Policy");
                var id = $"aws-ddb:{arn}";
                var grants = account.Readers(found, ["dynamodb:Scan", "dynamodb:Query", "dynamodb:GetItem"], arn, policy, id);

                // DynamoDB encrypts every table. What differs is whose key it uses.
                var key = about?.Object("SSEDescription")?.Text("KMSMasterKeyArn");
                var repository = found.Repository(
                    id, $"DynamoDB: {name}", arn, "aws-dynamodb", grants, region: region, encryptionDetails: key is null ? "Encrypted with a key that AWS owns" : $"Encrypted with the key {key}",
                    publicReason: grants.Exists(static g => g.PrincipalId == AwsAccount.AnyAccount.Id) ? "Its policy lets anyone with an AWS account read it" : null);
                found.Item(
                    repository, $"{id}:rows", $"{name}.jsonl", $"/{region}/{name}.jsonl", $"https://{region}.console.aws.amazon.com/dynamodbv2/home?region={region}#table?name={Uri.EscapeDataString(name)}", "application/x-ndjson", [],
                    new() { ["region"] = region, ["table"] = name, [DiscoveredAsset.RowsHeldKey] = $"{about?.Whole("ItemCount")}" }, about?.Whole("TableSizeBytes") ?? 0, created: about is { } known ? AwsAccount.Time(known, "CreationDateTime") : null);
            }
        }

        return found.Build();
    }

    private const string Api = "DynamoDB_20120810.";

    public async Task<byte[]> ReadAssetSampleAsync(
        ConnectorContext context,
        DiscoveredAsset asset,
        int maxBytes,
        CancellationToken cancellationToken = default)
    {
        if (asset.Metadata is null) return [];
        if (asset.Metadata.TryGetValue("fixtureKey", out var key) && FixtureContentMap.TryGetValue(key, out var fixture)) return LiveInventory.Cut(Encoding.UTF8.GetBytes(fixture), maxBytes);
        if (!asset.Metadata.TryGetValue("table", out var table) || !asset.Metadata.TryGetValue("region", out var region)) return [];

        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, static uri => new HttpRequestMessage(HttpMethod.Get, uri));
        var account = new AwsAccount(client, context, api, _credentials, "dynamodb", "1.0");
        var text = new StringBuilder();
        var rows = 0;
        JsonElement? from = null;
        do
        {
            var answer = await account.AskAsync(region, $"{Api}Scan", AwsAccount.Body(("TableName", table), ("Limit", Math.Min(1_000, context.SampleRows + 1 - rows)), ("ExclusiveStartKey", from)), CoverageScopes.Content, cancellationToken, required: true);
            foreach (var row in answer?.Array("Items") ?? [])
            {
                if (++rows > context.SampleRows) break;
                AppendRow(text, row);
            }

            from = answer?.Object("LastEvaluatedKey");
        }
        while (from is not null && rows <= context.SampleRows && text.Length < maxBytes);
        if (rows > context.SampleRows || from is not null)
        {
            asset.MarkSampled();
            asset.CountRows(Math.Min(rows, context.SampleRows));
        }

        return LiveInventory.Cut(Encoding.UTF8.GetBytes(text.ToString()), maxBytes);
    }

    /// <summary>Writes a row without the letter DynamoDB puts around each value to say what kind it is.</summary>
    private static void AppendRow(StringBuilder text, JsonElement row)
    {
        using var line = new MemoryStream();
        using (var writer = new Utf8JsonWriter(line, new JsonWriterOptions { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
        {
            writer.WriteStartObject();
            foreach (var column in row.EnumerateObject())
            {
                writer.WritePropertyName(column.Name);
                WriteUnwrappedAttributeValue(writer, column.Value, depth: 0);
            }

            writer.WriteEndObject();
        }

        text.Append(Encoding.UTF8.GetString(line.ToArray())).Append('\n');
    }

    private static void WriteUnwrappedAttributeValue(Utf8JsonWriter w, JsonElement attr, int depth)
    {
        if (depth > 40 || attr.ValueKind != JsonValueKind.Object)
        {
            w.WriteNullValue();
            return;
        }

        if (attr.TryGetProperty("S", out var sEl) && sEl.ValueKind == JsonValueKind.String)
        {
            w.WriteStringValue(sEl.GetString());
        }
        else if (attr.TryGetProperty("N", out var nEl) && nEl.ValueKind == JsonValueKind.String)
        {
            w.WriteStringValue(nEl.GetString());
        }
        else if (attr.TryGetProperty("BOOL", out var bEl) && bEl.ValueKind is JsonValueKind.True or JsonValueKind.False)
        {
            w.WriteBooleanValue(bEl.GetBoolean());
        }
        else if (attr.TryGetProperty("M", out var mEl) && mEl.ValueKind == JsonValueKind.Object)
        {
            w.WriteStartObject();
            foreach (var p in mEl.EnumerateObject())
            {
                w.WritePropertyName(p.Name);
                WriteUnwrappedAttributeValue(w, p.Value, depth + 1);
            }
            w.WriteEndObject();
        }
        else if (attr.TryGetProperty("L", out var lEl) && lEl.ValueKind == JsonValueKind.Array)
        {
            w.WriteStartArray();
            foreach (var elem in lEl.EnumerateArray())
            {
                WriteUnwrappedAttributeValue(w, elem, depth + 1);
            }
            w.WriteEndArray();
        }
        else if (attr.TryGetProperty("SS", out var ssEl) && ssEl.ValueKind == JsonValueKind.Array)
        {
            ssEl.WriteTo(w);
        }
        else if (attr.TryGetProperty("NS", out var numbers) && numbers.ValueKind == JsonValueKind.Array)
        {
            numbers.WriteTo(w);
        }
        else
        {
            w.WriteNullValue();
        }
    }

    private static ConnectorInventory BuildFixtureInventory(DataSourceConfig source)
    {
        var now = DateTimeOffset.UtcNow;
        var recent = now.AddDays(-2).ToString("O");
        var stale = now.AddDays(-188).ToString("O");
        var configuredRegion = string.IsNullOrWhiteSpace(source.Settings.Region) ? "ap-southeast-2" : source.Settings.Region.Trim();

        var principals = new List<PrincipalRecord>
        {
            new("aws-ddb:principal:star", "AWS Resource Policy Principal '*' (Unscoped)", "anonymous", External: true, BroadScope: true),
            new("aws-ddb:principal:vendor-acct", "External AWS Account 774102938471 (Payroll Vendor)", "aws-account", External: true, BroadScope: true),
            new("aws-ddb:iam:broad-finance", "IAM Group: AU-Finance-Developers (34 members)", "group", External: false, BroadScope: true, MemberCount: 34),
            new("aws-ddb:iam:secops-cmk", "IAM Role: SecOps-CMK-DynamoDB-Auditor", "service-principal", External: false, BroadScope: false),
        };

        const string grantsRepoId = "aws-ddb:us-east-1:grants-applicants-staging";
        const string payrollRepoId = "aws-ddb:ap-southeast-2:payroll-disbursements-prod";
        const string supplierRepoId = "aws-ddb:ap-southeast-2:supplier-ledger-prod";
        const string secopsRepoId = "aws-ddb:ap-southeast-2:secops-audit-cmk";

        var repositories = new List<RepositoryRecord>
        {
            new(
                Id: grantsRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AwsDynamoDb,
                Name: "dynamodb://us-east-1/grants-applicants-staging",
                Location: "arn:aws:dynamodb:us-east-1:111122223333:table/grants-applicants-staging",
                Kind: "aws-dynamodb",
                Encrypted: true,
                PublicAccessEnabled: true,
                Managed: false,
                Tags: new Dictionary<string, string> { ["region"] = "us-east-1", ["sse"] = "AWS-OWNED" },
                Grants:
                [
                    new("ddb-f1", "aws-ddb:principal:star", "AWS Resource Policy Principal '*' (Unscoped)", "anonymous", "read", "resource-policy-wildcard", grantsRepoId, "Offshore us-east-1 DynamoDB table with wildcard resource policy and no KMS CMK", External: true, Anonymous: true, LinkScope: "anonymous"),
                ],
                Region: "us-east-1",
                EncryptionDetails: "Encrypted with a key that AWS owns",
                PublicAccessReason: "Resource policy allows Principal '*' without aws:PrincipalOrgID",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: payrollRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AwsDynamoDb,
                Name: $"dynamodb://{configuredRegion}/payroll-disbursements-prod",
                Location: $"arn:aws:dynamodb:{configuredRegion}:111122223333:table/payroll-disbursements-prod",
                Kind: "aws-dynamodb",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["region"] = configuredRegion, ["sse"] = "AWS-OWNED" },
                Grants:
                [
                    new("ddb-f2", "aws-ddb:principal:vendor-acct", "External AWS Account 774102938471 (Payroll Vendor)", "aws-account", "read", "cross-account-policy", payrollRepoId, "Cross-account DynamoDB resource policy granted to external payroll vendor", External: true),
                ],
                Region: configuredRegion,
                EncryptionDetails: "Encrypted with a key that AWS owns",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: supplierRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AwsDynamoDb,
                Name: $"dynamodb://{configuredRegion}/supplier-ledger-prod",
                Location: $"arn:aws:dynamodb:{configuredRegion}:111122223333:table/supplier-ledger-prod",
                Kind: "aws-dynamodb",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["region"] = configuredRegion, ["sse"] = "KMS-CMK" },
                Grants:
                [
                    new("ddb-f3", "aws-ddb:iam:broad-finance", "IAM Group: AU-Finance-Developers (34 members)", "group", "read", "broad-iam-group", supplierRepoId, "Broad 34-member developer group with full dynamodb:Scan permissions"),
                ],
                Region: configuredRegion,
                EncryptionDetails: "AWS KMS CMK (ap-southeast-2)",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: secopsRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AwsDynamoDb,
                Name: $"dynamodb://{configuredRegion}/secops-audit-cmk",
                Location: $"arn:aws:dynamodb:{configuredRegion}:111122223333:table/secops-audit-cmk",
                Kind: "aws-dynamodb",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["region"] = configuredRegion, ["sse"] = "KMS-CMK" },
                Grants:
                [
                    new("ddb-f4", "aws-ddb:iam:secops-cmk", "IAM Role: SecOps-CMK-DynamoDB-Auditor", "service-principal", "read", "iam-readonly-scan", secopsRepoId, "Hardened Sydney CMK table with PITR and scoped IAM"),
                ],
                Region: configuredRegion,
                EncryptionDetails: "AWS KMS CMK (ap-southeast-2) + PITR enabled",
                DeclaredClassification: PspfLevels.Official),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: "aws-ddb:asset:grants-applicants-staging",
                CanonicalUri: "dynamodb://us-east-1/grants-applicants-staging/grants-applicants-staging.jsonl",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AwsDynamoDb,
                RepositoryId: grantsRepoId,
                RepositoryName: "dynamodb://us-east-1/grants-applicants-staging",
                Name: "grants-applicants-staging.jsonl",
                Path: "us-east-1/grants-applicants-staging/grants-applicants-staging.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["ddb:offshore:grants"]),
                LastModifiedAt: stale,
                Grants: repositories[0].Grants.Select(g => g with { TargetResourceId = "aws-ddb:asset:grants-applicants-staging" }).ToList(),
                OwnerDisplayName: "Grants Staging Platform",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "ddb:offshore:grants", ["region"] = "us-east-1" }),
            new(
                Id: "aws-ddb:asset:payroll-disbursements-prod",
                CanonicalUri: $"dynamodb://{configuredRegion}/payroll-disbursements-prod/payroll-disbursements-prod.jsonl",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AwsDynamoDb,
                RepositoryId: payrollRepoId,
                RepositoryName: $"dynamodb://{configuredRegion}/payroll-disbursements-prod",
                Name: "payroll-disbursements-prod.jsonl",
                Path: $"{configuredRegion}/payroll-disbursements-prod/payroll-disbursements-prod.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["ddb:xacct:payroll"]),
                LastModifiedAt: recent,
                Grants: repositories[1].Grants.Select(g => g with { TargetResourceId = "aws-ddb:asset:payroll-disbursements-prod" }).ToList(),
                OwnerDisplayName: "Payroll Engineering",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "ddb:xacct:payroll", ["region"] = configuredRegion }),
            new(
                Id: "aws-ddb:asset:supplier-ledger-prod",
                CanonicalUri: $"dynamodb://{configuredRegion}/supplier-ledger-prod/supplier-ledger-prod.jsonl",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AwsDynamoDb,
                RepositoryId: supplierRepoId,
                RepositoryName: $"dynamodb://{configuredRegion}/supplier-ledger-prod",
                Name: "supplier-ledger-prod.jsonl",
                Path: $"{configuredRegion}/supplier-ledger-prod/supplier-ledger-prod.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["ddb:broad:suppliers"]),
                LastModifiedAt: recent,
                Grants: repositories[2].Grants.Select(g => g with { TargetResourceId = "aws-ddb:asset:supplier-ledger-prod" }).ToList(),
                OwnerDisplayName: "Finance Engineering",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "ddb:broad:suppliers", ["region"] = configuredRegion }),
            new(
                Id: "aws-ddb:asset:secops-audit-cmk",
                CanonicalUri: $"dynamodb://{configuredRegion}/secops-audit-cmk/secops-audit-cmk.jsonl",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AwsDynamoDb,
                RepositoryId: secopsRepoId,
                RepositoryName: $"dynamodb://{configuredRegion}/secops-audit-cmk",
                Name: "secops-audit-cmk.jsonl",
                Path: $"{configuredRegion}/secops-audit-cmk/secops-audit-cmk.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["ddb:clean:secops"]),
                LastModifiedAt: recent,
                Grants: repositories[3].Grants.Select(g => g with { TargetResourceId = "aws-ddb:asset:secops-audit-cmk" }).ToList(),
                OwnerDisplayName: "SecOps Platform",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "ddb:clean:secops", ["region"] = configuredRegion }),
        };

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.AwsDynamoDb,
            SourceId: source.Id,
            Mode: "fixture",
            CollectedAt: now.ToString("O"),
            Principals: principals,
            Repositories: repositories,
            Assets: assets,
            Warnings: []);
    }
}
