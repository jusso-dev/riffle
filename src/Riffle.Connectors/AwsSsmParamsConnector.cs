using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only AWS Systems Manager (SSM) Parameter Store Plaintext Inspector.
/// Uses native AOT-clean AWS SigV4 (AWS4-HMAC-SHA256) calling ONLY AmazonSSM.DescribeParameters and
/// AmazonSSM.GetParameters with WithDecryption=false, strictly inspecting ONLY unencrypted 'String' and
/// 'StringList' parameters while skipping KMS-encrypted 'SecureString' values. Flags plaintext credentials/PII
/// stored outside SecureString/Secrets Manager, broad IAM parameter path grants, and offshore AWS regions
/// under Privacy Act APP 8.1.
/// </summary>
public sealed class AwsSsmParamsConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.AwsSsmParams;

    public bool ObservesLocation => true;

    private readonly AwsCredentialProvider _credentials = new();

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["ssm:offshore:grants"] =
            "# AWS SSM Parameter Store Plaintext String Prefix: /grants/staging (Region: us-east-1, Type: String - unencrypted)\n" +
            "ORDER_ID=865 414 088\n" +
            "DEFAULT_TFN=123 456 782\n" +
            "MEDICARE_SAMPLE=2428 77910 1\n" +
            "GRANTS_DB_URL=postgresql://ssm_grants:S3cur3Ssm99!@rds-us.internal:5432/grants\n",
        ["ssm:broad:payroll"] =
            "# PROTECTED // PERSONAL PRIVACY\n" +
            "PAYROLL_BSB=062-000\n" +
            "PAYROLL_ACCOUNT=10482931\n" +
            "AWS_ACCESS_KEY_ID=AKIA6RFL9K2M4P7W8X3Q\n" +
            "AWS_SECRET_ACCESS_KEY=k9P3mX7qR2vT8wZ4bN6cF1hJ5dL0yS9uA3eG7iK2\n",
        ["ssm:ext:billing"] =
            "# OFFICIAL: Sensitive\n" +
            "SUPPLIER_ABN=51 824 753 556\n" +
            "STRIPE_WEBHOOK_SECRET=whsec_aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX\n",
        ["ssm:clean:secops"] =
            "# Scoped Sydney SSM Prefix /secops/prod (All secrets stored as KMS SecureString; non-secret toggles only)\n" +
            "LOG_LEVEL=Information\n" +
            "FEATURE_AUDIT_STREAMING=true\n",
    };

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.CheckAsync(context, "AWS Systems Manager", async client =>
        {
            var api = new PagedApi(client, context, static uri => new HttpRequestMessage(HttpMethod.Get, uri));
            var account = new AwsAccount(client, context, api, _credentials, "ssm");
            var place = (await account.RegionsAsync(cancellationToken))[0];
            await account.AskAsync(place, "AmazonSSM.DescribeParameters", AwsAccount.Body(("MaxResults", 1)), CoverageScopes.Inventory, cancellationToken, required: true);
            return $"AWS Systems Manager in {place}";
        }, cancellationToken);

    public async Task<ConnectorInventory> DiscoverAsync(
        ConnectorContext context,
        CancellationToken cancellationToken = default)
    {
        if (SourceModes.IsSample(context.Source.Settings.Mode))
        {
            return BuildFixtureInventory(context.Source);
        }

        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, static uri => new HttpRequestMessage(HttpMethod.Get, uri));
        var account = new AwsAccount(client, context, api, _credentials, "ssm");
        var found = new LiveInventory(context, api, "parameters");
        await account.LoadPeopleAsync(found.Warnings, cancellationToken);
        var prefixes = (context.Source.Settings.IncludeSites ?? []).Select(static p => p.Trim()).Where(static p => p.Length > 0).ToList();
        var unopened = 0;
        foreach (var region in await account.RegionsAsync(cancellationToken))
        {
            RepositoryRecord? repository = null;
            var parameters = account.ListAsync(region, "AmazonSSM.DescribeParameters", static marker => AwsAccount.Body(("MaxResults", 50), ("NextToken", marker)), "Parameters", static root => root.Text("NextToken"), CoverageScopes.Inventory, cancellationToken);
            await foreach (var parameter in parameters)
            {
                if (found.IsFull()) return found.Build();
                if (parameter.Text("Name") is not { Length: > 0 } name || (prefixes.Count > 0 && !prefixes.Exists(p => name.StartsWith(p, StringComparison.OrdinalIgnoreCase)))) continue;
                if (parameter.Text("Type") == "SecureString")
                {
                    unopened++;
                    continue;
                }

                repository ??= found.Repository(
                    $"aws-ssm:{account.Id}:{region}", $"Parameters: {region}", $"arn:aws:ssm:{region}:{account.Id}:parameter", "aws-ssm-parameters", [], region: region, encryptionDetails: "Encrypted with a key that AWS owns, and shown as plain text to anyone allowed to read them");
                var arn = parameter.Text("ARN") ?? $"arn:aws:ssm:{region}:{account.Id}:parameter/{name.TrimStart('/')}";
                var id = $"aws-ssm:{arn}";
                found.Item(
                    repository, id, $"{name.Trim('/').Replace('/', '-')}.env", $"/{region}/{name.TrimStart('/')}.env", $"https://{region}.console.aws.amazon.com/systems-manager/parameters/{Uri.EscapeDataString(name)}/description?region={region}", "text/plain",
                    account.Readers(found, ["ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath", "ssm:GetParameterHistory"], arn, null, id), new() { ["region"] = region, ["name"] = name }, modified: AwsAccount.Time(parameter, "LastModifiedDate"));
            }
        }

        if (unopened > 0) found.Warnings.Add($"{unopened:N0} {(unopened == 1 ? "parameter is" : "parameters are")} encrypted (SecureString) and {(unopened == 1 ? "was" : "were")} not opened, because Riffle never asks AWS to decrypt one.");
        return found.Build();
    }

    public async Task<byte[]> ReadAssetSampleAsync(
        ConnectorContext context,
        DiscoveredAsset asset,
        int maxBytes,
        CancellationToken cancellationToken = default)
    {
        if (asset.Metadata is null) return [];
        if (asset.Metadata.TryGetValue("fixtureKey", out var key) && FixtureContentMap.TryGetValue(key, out var fixture)) return LiveInventory.Cut(Encoding.UTF8.GetBytes(fixture), maxBytes);
        if (!asset.Metadata.TryGetValue("name", out var name) || !asset.Metadata.TryGetValue("region", out var region)) return [];

        using var client = context.CreateHttpClient();
        var account = new AwsAccount(client, context, new PagedApi(client, context, static uri => new HttpRequestMessage(HttpMethod.Get, uri)), _credentials, "ssm");
        var answer = await account.AskAsync(region, "AmazonSSM.GetParameter", AwsAccount.Body(("Name", name), ("WithDecryption", false)), CoverageScopes.Content, cancellationToken, required: true);
        return LiveInventory.Cut(Encoding.UTF8.GetBytes($"{AwsAccount.Key(name[(name.LastIndexOf('/') + 1)..])}={answer?.Object("Parameter")?.Text("Value")}\n"), maxBytes);
    }

    private static ConnectorInventory BuildFixtureInventory(DataSourceConfig source)
    {
        var now = DateTimeOffset.UtcNow;
        var recent = now.AddDays(-2).ToString("O");
        var stale = now.AddDays(-205).ToString("O");
        var configuredRegion = string.IsNullOrWhiteSpace(source.Settings.Region) ? "ap-southeast-2" : source.Settings.Region.Trim();

        var principals = new List<PrincipalRecord>
        {
            new("aws-ssm:iam:all-eks-nodes", "IAM Role: All-EKS-Worker-Nodes (ssm:GetParameters *)", "group", MemberCount: 48, BroadScope: true),
            new("aws-ssm:iam:partner-ci", "External AWS Account 774102938471 (Billing CI Role)", "aws-account", External: true),
            new("aws-ssm:iam:secops-ro", "IAM Role: SecOps-SSM-Auditor (KMS Scoped)", "service-principal", BroadScope: false),
        };

        const string grantsRepoId = "aws-ssm:us-east-1:grants-staging";
        const string payrollRepoId = "aws-ssm:ap-southeast-2:payroll-prod";
        const string billingRepoId = "aws-ssm:ap-southeast-2:billing-shared";
        const string secopsRepoId = "aws-ssm:ap-southeast-2:secops-prod";

        var repositories = new List<RepositoryRecord>
        {
            new(
                Id: grantsRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AwsSsmParams,
                Name: "ssm://us-east-1/grants/staging",
                Location: "arn:aws:ssm:us-east-1:111122223333:parameter/grants/staging/*",
                Kind: "aws-ssm-prefix",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: false,
                Tags: new Dictionary<string, string> { ["region"] = "us-east-1", ["parameterType"] = "String (Unencrypted)" },
                Grants:
                [
                    new("ssm-f1", "aws-ssm:iam:all-eks-nodes", "IAM Role: All-EKS-Worker-Nodes (ssm:GetParameters *)", "group", "read", "iam-ssm-plaintext-path", grantsRepoId, "Plaintext String SSM parameters in offshore us-east-1 readable by all 48 worker roles"),
                ],
                Region: "us-east-1",
                EncryptionDetails: "Encrypted with a key that AWS owns, and shown as plain text to anyone allowed to read them",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: payrollRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AwsSsmParams,
                Name: $"ssm://{configuredRegion}/payroll/prod",
                Location: $"arn:aws:ssm:{configuredRegion}:111122223333:parameter/payroll/prod/*",
                Kind: "aws-ssm-prefix",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["region"] = configuredRegion, ["parameterType"] = "String (Unencrypted)" },
                Grants:
                [
                    new("ssm-f2", "aws-ssm:iam:all-eks-nodes", "IAM Role: All-EKS-Worker-Nodes (ssm:GetParameters *)", "group", "read", "iam-ssm-plaintext-path", payrollRepoId, "Plaintext String parameters readable without KMS decrypt scope"),
                ],
                Region: configuredRegion,
                EncryptionDetails: "Encrypted with a key that AWS owns, and shown as plain text to anyone allowed to read them",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: billingRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AwsSsmParams,
                Name: $"ssm://{configuredRegion}/billing/shared",
                Location: $"arn:aws:ssm:{configuredRegion}:111122223333:parameter/billing/shared/*",
                Kind: "aws-ssm-prefix",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["region"] = configuredRegion, ["parameterType"] = "String (Unencrypted)" },
                Grants:
                [
                    new("ssm-f3", "aws-ssm:iam:partner-ci", "External AWS Account 774102938471 (Billing CI Role)", "aws-account", "read", "cross-account-policy", billingRepoId, "Cross-account SSM Read access granted to external billing vendor role", External: true),
                ],
                Region: configuredRegion,
                EncryptionDetails: "Encrypted with a key that AWS owns, and shown as plain text to anyone allowed to read them",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: secopsRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AwsSsmParams,
                Name: $"ssm://{configuredRegion}/secops/prod",
                Location: $"arn:aws:ssm:{configuredRegion}:111122223333:parameter/secops/prod/*",
                Kind: "aws-ssm-prefix",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["region"] = configuredRegion, ["parameterType"] = "SecureString KMS Enforced" },
                Grants:
                [
                    new("ssm-f4", "aws-ssm:iam:secops-ro", "IAM Role: SecOps-SSM-Auditor (KMS Scoped)", "service-principal", "read", "iam-readonly", secopsRepoId, "Least-privilege Sydney KMS SecureString namespace"),
                ],
                Region: configuredRegion,
                EncryptionDetails: "AWS KMS Customer Managed Key (ap-southeast-2 SecureString)",
                DeclaredClassification: PspfLevels.Official),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: "aws-ssm:asset:grants-staging",
                CanonicalUri: "ssm://us-east-1/grants/staging/ssm-prefix-grants-staging.env",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AwsSsmParams,
                RepositoryId: grantsRepoId,
                RepositoryName: "ssm://us-east-1/grants/staging",
                Name: "ssm-prefix-grants-staging.env",
                Path: "grants/staging/ssm-prefix-grants-staging.env",
                MimeType: "text/plain",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["ssm:offshore:grants"]),
                LastModifiedAt: stale,
                Grants: repositories[0].Grants.Select(g => g with { TargetResourceId = "aws-ssm:asset:grants-staging" }).ToList(),
                OwnerDisplayName: "Grants Staging Platform",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "ssm:offshore:grants", ["region"] = "us-east-1" }),
            new(
                Id: "aws-ssm:asset:payroll-prod",
                CanonicalUri: $"ssm://{configuredRegion}/payroll/prod/ssm-prefix-payroll-prod.env",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AwsSsmParams,
                RepositoryId: payrollRepoId,
                RepositoryName: $"ssm://{configuredRegion}/payroll/prod",
                Name: "ssm-prefix-payroll-prod.env",
                Path: "payroll/prod/ssm-prefix-payroll-prod.env",
                MimeType: "text/plain",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["ssm:broad:payroll"]),
                LastModifiedAt: recent,
                Grants: repositories[1].Grants.Select(g => g with { TargetResourceId = "aws-ssm:asset:payroll-prod" }).ToList(),
                OwnerDisplayName: "Payroll Engineering",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "ssm:broad:payroll", ["region"] = configuredRegion }),
            new(
                Id: "aws-ssm:asset:billing-shared",
                CanonicalUri: $"ssm://{configuredRegion}/billing/shared/ssm-prefix-billing-shared.env",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AwsSsmParams,
                RepositoryId: billingRepoId,
                RepositoryName: $"ssm://{configuredRegion}/billing/shared",
                Name: "ssm-prefix-billing-shared.env",
                Path: "billing/shared/ssm-prefix-billing-shared.env",
                MimeType: "text/plain",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["ssm:ext:billing"]),
                LastModifiedAt: recent,
                Grants: repositories[2].Grants.Select(g => g with { TargetResourceId = "aws-ssm:asset:billing-shared" }).ToList(),
                OwnerDisplayName: "Billing Integration",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "ssm:ext:billing", ["region"] = configuredRegion }),
            new(
                Id: "aws-ssm:asset:secops-prod",
                CanonicalUri: $"ssm://{configuredRegion}/secops/prod/ssm-prefix-secops-prod.env",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AwsSsmParams,
                RepositoryId: secopsRepoId,
                RepositoryName: $"ssm://{configuredRegion}/secops/prod",
                Name: "ssm-prefix-secops-prod.env",
                Path: "secops/prod/ssm-prefix-secops-prod.env",
                MimeType: "text/plain",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["ssm:clean:secops"]),
                LastModifiedAt: recent,
                Grants: repositories[3].Grants.Select(g => g with { TargetResourceId = "aws-ssm:asset:secops-prod" }).ToList(),
                OwnerDisplayName: "SecOps Platform",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "ssm:clean:secops", ["region"] = configuredRegion }),
        };

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.AwsSsmParams,
            SourceId: source.Id,
            Mode: "fixture",
            CollectedAt: now.ToString("O"),
            Principals: principals,
            Repositories: repositories,
            Assets: assets,
            Warnings: []);
    }
}
