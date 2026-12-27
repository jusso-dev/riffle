using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only AWS Secrets Manager Control-Plane Posture &amp; Resource Policy Inspector.
/// Uses native AOT-clean AWS SigV4 (AWS4-HMAC-SHA256) calling ONLY secretsmanager.ListSecrets and
/// secretsmanager.GetResourcePolicy, NEVER calling GetSecretValue or BatchGetSecretValue.
/// Detects wildcard or cross-account resource policies, disabled automatic rotation, default AWS-managed KMS keys
/// (missing Customer Managed Key CMK), offshore AWS regions under Privacy Act APP 8.1, and accidental PII or
/// credentials leaked in secret descriptions or tags.
/// </summary>
public sealed class AwsSecretsManagerConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.AwsSecretsMgr;

    public bool ObservesLocation => true;

    private readonly AwsCredentialProvider _credentials = new();

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["sm:offshore:grants"] =
            "# AWS Secrets Manager Posture: grants/staging/portal-creds (Region: us-east-1, RotationEnabled: false, KmsKeyId: aws/secretsmanager)\n" +
            "SECRET_DESCRIPTION=Legacy grants staging credential (contact TFN 123 456 782, Medicare 2428 77910 1)\n" +
            "TAG_ORDER_ID=865 414 088\n" +
            "TAG_FALLBACK_DSN=postgresql://sm_grants:S3cur3SmMeta99!@rds-us.internal:5432/grants\n",
        ["sm:crossacct:payroll"] =
            "# PROTECTED // PERSONAL PRIVACY\n" +
            "SECRET_DESCRIPTION=Payroll disbursement batch key for BSB 062-000 Account 10482931\n" +
            "TAG_LEGACY_ACCESS_KEY=AKIA7RFL9K2M4P7W8X3Q\n" +
            "ROTATION_ENABLED=false\n",
        ["sm:broad:billing"] =
            "# OFFICIAL: Sensitive\n" +
            "TAG_SUPPLIER_ABN=51 824 753 556\n" +
            "TAG_WEBHOOK_DEBUG=whsec_aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX\n" +
            "ROTATION_ENABLED=false\n",
        ["sm:clean:secops"] =
            "# Hardened Sydney Secrets Manager Secret (RotationEnabled: true, 30-day cycle, CMK alias/agency-cmk, scoped policy)\n" +
            "ROTATION_ENABLED=true\n" +
            "KMS_KEY_MODE=customer-managed-cmk\n",
    };

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.CheckAsync(context, "AWS Secrets Manager", async client =>
        {
            var api = new PagedApi(client, context, static uri => new HttpRequestMessage(HttpMethod.Get, uri));
            var account = new AwsAccount(client, context, api, _credentials, "secretsmanager");
            var place = (await account.RegionsAsync(cancellationToken))[0];
            await account.AskAsync(place, "secretsmanager.ListSecrets", AwsAccount.Body(("MaxResults", 1)), CoverageScopes.Inventory, cancellationToken, required: true);
            return $"AWS Secrets Manager in {place}";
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
        var account = new AwsAccount(client, context, api, _credentials, "secretsmanager");
        var found = new LiveInventory(context, api, "secrets");
        await account.LoadPeopleAsync(found.Warnings, cancellationToken);
        var prefixes = (context.Source.Settings.IncludeSites ?? []).Select(static p => p.Trim()).Where(static p => p.Length > 0).ToList();
        var unrotated = 0;
        foreach (var region in await account.RegionsAsync(cancellationToken))
        {
            var secrets = account.ListAsync(region, "secretsmanager.ListSecrets", static marker => AwsAccount.Body(("MaxResults", 100), ("NextToken", marker)), "SecretList", static root => root.Text("NextToken"), CoverageScopes.Inventory, cancellationToken);
            await foreach (var secret in secrets)
            {
                if (found.IsFull()) return found.Build();
                if (secret.Text("Name") is not { Length: > 0 } name || (prefixes.Count > 0 && !prefixes.Exists(p => name.StartsWith(p, StringComparison.OrdinalIgnoreCase)))) continue;
                var arn = secret.Text("ARN") ?? $"arn:aws:secretsmanager:{region}:{account.Id}:secret:{name}";
                var policy = (await account.AskAsync(region, "secretsmanager.GetResourcePolicy", AwsAccount.Body(("SecretId", arn)), CoverageScopes.Posture, cancellationToken))?.Text("ResourcePolicy");
                var id = $"aws-sm:{arn}";
                var grants = account.Readers(found, ["secretsmanager:GetSecretValue"], arn, policy, id);
                if (secret.Flag("RotationEnabled") != true) unrotated++;

                // The value is never asked for. People do put things that matter in the description and the tags.
                var text = new StringBuilder($"# AWS secret {name} ({region})\n");
                if (secret.Text("Description") is { Length: > 0 } about) text.Append("SECRET_DESCRIPTION=").Append(about.ReplaceLineEndings(" ")).Append('\n');
                var label = AwsAccount.AppendTags(text, secret.Array("Tags").Select(static t => (t.Text("Key"), t.Text("Value"))));
                var repository = found.Repository(
                    id, $"Secret: {name}", arn, "aws-secrets-manager", grants, region: region, label: label, tags: new() { ["rotated"] = secret.Flag("RotationEnabled") == true ? "Yes" : "No" },
                    encryptionDetails: secret.Text("KmsKeyId") is { } key ? $"Encrypted with the key {key}" : "Encrypted with a key that AWS manages",
                    publicReason: grants.Exists(static g => g.PrincipalId == AwsAccount.AnyAccount.Id) ? "Its policy lets anyone with an AWS account read it" : null);
                found.Text(repository, $"{id}:about", $"{name.Trim('/').Replace('/', '-')}.secret.env", $"/{region}/{name.TrimStart('/')}.env", $"https://{region}.console.aws.amazon.com/secretsmanager/secret?name={Uri.EscapeDataString(name)}&region={region}", "text/plain", [], text.ToString(), AwsAccount.Time(secret, "LastChangedDate"), AwsAccount.Time(secret, "CreatedDate"));
            }
        }

        if (unrotated > 0) found.Warnings.Add($"{unrotated:N0} {(unrotated == 1 ? "secret is" : "secrets are")} never changed automatically, because rotation is switched off.");
        return found.Build();
    }

    public Task<byte[]> ReadAssetSampleAsync(
        ConnectorContext context,
        DiscoveredAsset asset,
        int maxBytes,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(LiveInventory.ListedText(asset, maxBytes) ??
                        (asset.Metadata?.TryGetValue("fixtureKey", out var key) == true && FixtureContentMap.TryGetValue(key, out var fixture) ? LiveInventory.Cut(Encoding.UTF8.GetBytes(fixture), maxBytes) : []));

    private static ConnectorInventory BuildFixtureInventory(DataSourceConfig source)
    {
        var now = DateTimeOffset.UtcNow;
        var recent = now.AddDays(-2).ToString("O");
        var stale = now.AddDays(-220).ToString("O");
        var configuredRegion = string.IsNullOrWhiteSpace(source.Settings.Region) ? "ap-southeast-2" : source.Settings.Region.Trim();

        var principals = new List<PrincipalRecord>
        {
            new("aws-sm:principal:star", "AWS Resource Policy Principal '*' (Unscoped)", "anonymous", External: true, BroadScope: true),
            new("aws-sm:principal:vendor-acct", "External AWS Account 774102938471 (Payroll Vendor)", "aws-account", External: true),
            new("aws-sm:iam:broad-billing", "IAM Group: AU-Billing-Developers (Rotation Disabled)", "group", MemberCount: 38, BroadScope: true),
            new("aws-sm:iam:secops-cmk", "IAM Role: SecOps-CMK-Secrets-Auditor", "service-principal", BroadScope: false),
        };

        const string grantsRepoId = "aws-sm:us-east-1:grants-staging-portal-creds";
        const string payrollRepoId = "aws-sm:ap-southeast-2:payroll-prod-disbursement";
        const string billingRepoId = "aws-sm:ap-southeast-2:billing-prod-webhook";
        const string secopsRepoId = "aws-sm:ap-southeast-2:secops-prod-cmk-rotated";

        var repositories = new List<RepositoryRecord>
        {
            new(
                Id: grantsRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AwsSecretsMgr,
                Name: "secretsmanager://us-east-1/grants/staging/portal-creds",
                Location: "arn:aws:secretsmanager:us-east-1:111122223333:secret:grants/staging/portal-creds",
                Kind: "aws-secrets-manager",
                Encrypted: true,
                PublicAccessEnabled: true,
                Managed: false,
                Tags: new Dictionary<string, string> { ["region"] = "us-east-1", ["rotationEnabled"] = "false", ["cmkEnabled"] = "false" },
                Grants:
                [
                    new("sm-f1", "aws-sm:principal:star", "AWS Resource Policy Principal '*' (Unscoped)", "anonymous", "read", "resource-policy-wildcard", grantsRepoId, "Offshore us-east-1 secret with wildcard resource policy and RotationEnabled=false", External: true, Anonymous: true, LinkScope: "anonymous"),
                ],
                Region: "us-east-1",
                EncryptionDetails: "Encrypted with a key that AWS manages",
                PublicAccessReason: "Resource Policy allows Principal '*' without aws:PrincipalOrgID",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: payrollRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AwsSecretsMgr,
                Name: $"secretsmanager://{configuredRegion}/payroll/prod/disbursement",
                Location: $"arn:aws:secretsmanager:{configuredRegion}:111122223333:secret:payroll/prod/disbursement",
                Kind: "aws-secrets-manager",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["region"] = configuredRegion, ["rotationEnabled"] = "false" },
                Grants:
                [
                    new("sm-f2", "aws-sm:principal:vendor-acct", "External AWS Account 774102938471 (Payroll Vendor)", "aws-account", "read", "cross-account-policy", payrollRepoId, "Cross-account Resource Policy granted to external payroll vendor account", External: true),
                ],
                Region: configuredRegion,
                EncryptionDetails: "Encrypted with a key that AWS manages",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: billingRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AwsSecretsMgr,
                Name: $"secretsmanager://{configuredRegion}/billing/prod/webhook",
                Location: $"arn:aws:secretsmanager:{configuredRegion}:111122223333:secret:billing/prod/webhook",
                Kind: "aws-secrets-manager",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["region"] = configuredRegion, ["rotationEnabled"] = "false" },
                Grants:
                [
                    new("sm-f3", "aws-sm:iam:broad-billing", "IAM Group: AU-Billing-Developers (Rotation Disabled)", "group", "read", "rotation-disabled", billingRepoId, "Broad 38-member developer group with automatic rotation disabled"),
                ],
                Region: configuredRegion,
                EncryptionDetails: "AWS KMS CMK (rotation disabled)",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: secopsRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AwsSecretsMgr,
                Name: $"secretsmanager://{configuredRegion}/secops/prod/cmk-rotated",
                Location: $"arn:aws:secretsmanager:{configuredRegion}:111122223333:secret:secops/prod/cmk-rotated",
                Kind: "aws-secrets-manager",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["region"] = configuredRegion, ["rotationEnabled"] = "true", ["cmkEnabled"] = "true" },
                Grants:
                [
                    new("sm-f4", "aws-sm:iam:secops-cmk", "IAM Role: SecOps-CMK-Secrets-Auditor", "service-principal", "read", "iam-metadata-only", secopsRepoId, "Scoped CMK secret with 30-day automatic rotation"),
                ],
                Region: configuredRegion,
                EncryptionDetails: "AWS KMS Customer Managed Key (ap-southeast-2, 30-day rotation)",
                DeclaredClassification: PspfLevels.Official),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: "aws-sm:asset:grants-staging",
                CanonicalUri: "secretsmanager://us-east-1/grants/staging/portal-creds/secret-posture-grants-staging.env",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AwsSecretsMgr,
                RepositoryId: grantsRepoId,
                RepositoryName: "secretsmanager://us-east-1/grants/staging/portal-creds",
                Name: "secret-posture-grants-staging.env",
                Path: "grants/staging/secret-posture-grants-staging.env",
                MimeType: "text/plain",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["sm:offshore:grants"]),
                LastModifiedAt: stale,
                Grants: repositories[0].Grants.Select(g => g with { TargetResourceId = "aws-sm:asset:grants-staging" }).ToList(),
                OwnerDisplayName: "Grants Staging Platform",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "sm:offshore:grants", ["region"] = "us-east-1" }),
            new(
                Id: "aws-sm:asset:payroll-prod",
                CanonicalUri: $"secretsmanager://{configuredRegion}/payroll/prod/disbursement/secret-posture-payroll-prod.env",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AwsSecretsMgr,
                RepositoryId: payrollRepoId,
                RepositoryName: $"secretsmanager://{configuredRegion}/payroll/prod/disbursement",
                Name: "secret-posture-payroll-prod.env",
                Path: "payroll/prod/secret-posture-payroll-prod.env",
                MimeType: "text/plain",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["sm:crossacct:payroll"]),
                LastModifiedAt: recent,
                Grants: repositories[1].Grants.Select(g => g with { TargetResourceId = "aws-sm:asset:payroll-prod" }).ToList(),
                OwnerDisplayName: "Payroll Engineering",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "sm:crossacct:payroll", ["region"] = configuredRegion }),
            new(
                Id: "aws-sm:asset:billing-prod",
                CanonicalUri: $"secretsmanager://{configuredRegion}/billing/prod/webhook/secret-posture-billing-prod.env",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AwsSecretsMgr,
                RepositoryId: billingRepoId,
                RepositoryName: $"secretsmanager://{configuredRegion}/billing/prod/webhook",
                Name: "secret-posture-billing-prod.env",
                Path: "billing/prod/secret-posture-billing-prod.env",
                MimeType: "text/plain",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["sm:broad:billing"]),
                LastModifiedAt: recent,
                Grants: repositories[2].Grants.Select(g => g with { TargetResourceId = "aws-sm:asset:billing-prod" }).ToList(),
                OwnerDisplayName: "Billing Engineering",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "sm:broad:billing", ["region"] = configuredRegion }),
            new(
                Id: "aws-sm:asset:secops-prod",
                CanonicalUri: $"secretsmanager://{configuredRegion}/secops/prod/cmk-rotated/secret-posture-secops-prod.env",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AwsSecretsMgr,
                RepositoryId: secopsRepoId,
                RepositoryName: $"secretsmanager://{configuredRegion}/secops/prod/cmk-rotated",
                Name: "secret-posture-secops-prod.env",
                Path: "secops/prod/secret-posture-secops-prod.env",
                MimeType: "text/plain",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["sm:clean:secops"]),
                LastModifiedAt: recent,
                Grants: repositories[3].Grants.Select(g => g with { TargetResourceId = "aws-sm:asset:secops-prod" }).ToList(),
                OwnerDisplayName: "SecOps Platform",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "sm:clean:secops", ["region"] = configuredRegion }),
        };

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.AwsSecretsMgr,
            SourceId: source.Id,
            Mode: "fixture",
            CollectedAt: now.ToString("O"),
            Principals: principals,
            Repositories: repositories,
            Assets: assets,
            Warnings: []);
    }
}
