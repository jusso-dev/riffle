using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Strictly metadata-only AWS KMS Key Policy &amp; Rotation Posture Inspector (70-Connector Milestone!).
/// Uses native AOT-clean AWS SigV4 (<c>AWS4-HMAC-SHA256</c>) calling ONLY <c>TrentService.ListKeys</c>,
/// <c>DescribeKey</c>, <c>GetKeyPolicy</c>, <c>GetKeyRotationStatus</c>, and <c>ListResourceTags</c>.
/// It NEVER calls <c>Decrypt</c>, <c>Encrypt</c>, <c>GenerateDataKey</c>, or <c>Sign</c>.
/// Flags wildcard <c>Principal: "*"</c> or cross-account key policies, disabled annual key rotation,
/// offshore AWS regions under Privacy Act APP 8.1, and accidental PII/credentials in KMS descriptions/tags.
/// </summary>
public sealed class AwsKmsPostureConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.AwsKmsPosture;

    public bool ObservesLocation => true;

    private readonly AwsCredentialProvider _credentials = new();

    private static readonly IReadOnlyDictionary<string, string> FixtureContentMap =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["kms:offshore:grants"] = """
                # PSPF: PROTECTED
                # AWS KMS Control-Plane Posture Snapshot (ListKeys/DescribeKey/GetKeyPolicy Only; Decrypt Never Invoked)
                KEY_ID=cmk-grants-staging-use1
                REGION=us-east-1
                KEY_MANAGER=CUSTOMER
                KEY_ROTATION_ENABLED=false
                WILDCARD_POLICY=true
                TAG_ORDER_ID=865 414 088
                TAG_OWNER_TFN=123 456 782
                TAG_MEDICARE_SAMPLE=2428 77910 1
                TAG_FALLBACK_DSN=postgresql://kms_grants:S3cur3Kms99!@pg-grants.us-east-1.internal:5432/grants
                """,
            ["kms:xacct:payroll"] = """
                # PSPF: PROTECTED // PERSONAL PRIVACY
                # AWS KMS Control-Plane Posture Snapshot (Metadata Only)
                KEY_ID=cmk-payroll-prod-syd
                REGION=ap-southeast-2
                KEY_MANAGER=CUSTOMER
                KEY_ROTATION_ENABLED=false
                CROSS_ACCOUNT_POLICY=true
                TAG_PAYROLL_BSB=062-000
                TAG_PAYROLL_ACCOUNT=10495827
                """,
            ["kms:norot:billing"] = """
                # PSPF: OFFICIAL: Sensitive
                # AWS KMS Control-Plane Posture Snapshot (Metadata Only)
                KEY_ID=cmk-billing-dev-syd
                REGION=ap-southeast-2
                KEY_MANAGER=CUSTOMER
                KEY_ROTATION_ENABLED=false
                TAG_SUPPLIER_ABN=51 824 753 556
                TAG_WEBHOOK_SECRET=whsec_aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX
                """,
            ["kms:clean:secops"] = """
                # Hardened Sydney AWS KMS Customer Managed Key (Annual Automatic Rotation Enabled, Org-Scoped Key Policy)
                KEY_ID=cmk-secops-rotated-syd
                REGION=ap-southeast-2
                KEY_MANAGER=CUSTOMER
                KEY_ROTATION_ENABLED=true
                TAG_ENVIRONMENT=production
                TAG_OWNER=secops-platform
                """,
        };

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.CheckAsync(context, "AWS KMS", async client =>
        {
            var api = new PagedApi(client, context, static uri => new HttpRequestMessage(HttpMethod.Get, uri));
            var account = new AwsAccount(client, context, api, _credentials, "kms");
            var place = (await account.RegionsAsync(cancellationToken))[0];
            await account.AskAsync(place, "TrentService.ListKeys", AwsAccount.Body(("Limit", 1)), CoverageScopes.Inventory, cancellationToken, required: true);
            return $"AWS KMS in {place}";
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
        var account = new AwsAccount(client, context, api, _credentials, "kms");
        var found = new LiveInventory(context, api, "keys");
        await account.LoadPeopleAsync(found.Warnings, cancellationToken);
        var unrotated = 0;
        foreach (var region in await account.RegionsAsync(cancellationToken))
        {
            await foreach (var item in account.ListAsync(region, "TrentService.ListKeys", static marker => AwsAccount.Body(("Limit", 1_000), ("Marker", marker)), "Keys", static root => root.Text("NextMarker"), CoverageScopes.Inventory, cancellationToken))
            {
                if (found.IsFull()) return found.Build();
                if (item.Text("KeyId") is not { Length: > 0 } key) continue;
                var about = (await AskAsync("DescribeKey"))?.Object("KeyMetadata");

                // AWS looks after its own keys, and nobody can change who uses them.
                if (about?.Text("KeyManager") == "AWS") continue;
                var arn = about?.Text("Arn") ?? item.Text("KeyArn") ?? key;
                var id = $"aws-kms:{arn}";
                var policy = (await AskAsync("GetKeyPolicy", ("PolicyName", "default")))?.Text("Policy");
                var grants = account.Readers(found, ["kms:Decrypt"], arn, policy, id, policyDecides: true);
                var rotates = (await AskAsync("GetKeyRotationStatus"))?.Flag("KeyRotationEnabled");
                if (rotates == false) unrotated++;

                var text = new StringBuilder($"# AWS key {key} ({region})\n");
                if (about?.Text("Description") is { Length: > 0 } description) text.Append("KEY_DESCRIPTION=").Append(description.ReplaceLineEndings(" ")).Append('\n');
                var label = AwsAccount.AppendTags(text, ((await AskAsync("ListResourceTags"))?.Array("Tags") ?? []).Select(static t => (t.Text("TagKey"), t.Text("TagValue")))) ?? PspfLevels.TryParseLabel(about?.Text("Description"));
                var repository = found.Repository(
                    id, $"Key: {(about?.Text("Description") is { Length: > 0 } called ? called : key)}", arn, "aws-kms-key", grants, region: region, label: label, tags: new() { ["rotated"] = rotates switch { true => "Yes", false => "No", _ => "Unknown" } },
                    publicReason: grants.Exists(static g => g.PrincipalId == AwsAccount.AnyAccount.Id) ? "Its policy lets anyone with an AWS account decrypt with it" : null);
                found.Text(repository, $"{id}:about", $"{key}.key.env", $"/{region}/{key}.env", $"https://{region}.console.aws.amazon.com/kms/home?region={region}#/kms/keys/{key}", "text/plain", [], text.ToString(), created: about is { } known ? AwsAccount.Time(known, "CreationDate") : null);

                Task<JsonElement?> AskAsync(string question, params (string, object?)[] more) => account.AskAsync(region, $"TrentService.{question}", AwsAccount.Body([("KeyId", key), .. more]), CoverageScopes.Posture, cancellationToken);
            }
        }

        if (unrotated > 0) found.Warnings.Add($"{unrotated:N0} {(unrotated == 1 ? "key is" : "keys are")} never replaced automatically, because rotation is switched off.");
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
        var stale = now.AddDays(-199).ToString("O");
        var configuredRegion = string.IsNullOrWhiteSpace(source.Settings.Region) ? "ap-southeast-2" : source.Settings.Region.Trim();

        var principals = new List<PrincipalRecord>
        {
            new("aws-kms:principal:star", "AWS KMS Key Policy Principal '*' (Unscoped)", "anonymous", External: true, BroadScope: true),
            new("aws-kms:principal:xacct", "External AWS Account 774102938471 (Cross-Account Key User)", "aws-account", External: true, BroadScope: true),
            new("aws-kms:iam:broad-billing", "IAM Group: AU-Billing-Admins (Rotation Disabled, 33 members)", "group", External: false, BroadScope: true, MemberCount: 33),
            new("aws-kms:iam:secops", "IAM Role: SecOps-KMS-Posture-Auditor", "service-principal", External: false, BroadScope: false),
        };

        const string grantsRepoId = "aws-kms:us-east-1:cmk-grants-staging-use1";
        const string payrollRepoId = "aws-kms:ap-southeast-2:cmk-payroll-prod-syd";
        const string billingRepoId = "aws-kms:ap-southeast-2:cmk-billing-dev-syd";
        const string secopsRepoId = "aws-kms:ap-southeast-2:cmk-secops-rotated-syd";

        var repositories = new List<RepositoryRecord>
        {
            new(grantsRepoId, source.Id, ConnectorTypes.AwsKmsPosture, "kms://us-east-1/cmk-grants-staging-use1", "arn:aws:kms:us-east-1:111122223333:key/cmk-grants-staging-use1", "aws-kms-key", Encrypted: true, PublicAccessEnabled: true, Managed: false,
                Tags: new Dictionary<string, string> { ["region"] = "us-east-1", ["rotationEnabled"] = "false" },
                Grants: [new("kms-f1", "aws-kms:principal:star", "AWS KMS Key Policy Principal '*' (Unscoped)", "anonymous", "read", "key-policy-wildcard", grantsRepoId, "Offshore us-east-1 KMS CMK has Principal '*' policy and KeyRotationEnabled=false", External: true, Anonymous: true, LinkScope: "anonymous")],
                Region: "us-east-1", EncryptionDetails: "CMK Rotation Disabled | Wildcard Policy (offshore us-east-1)", PublicAccessReason: "Key Policy allows Principal '*'", DeclaredClassification: PspfLevels.Official),
            new(payrollRepoId, source.Id, ConnectorTypes.AwsKmsPosture, $"kms://{configuredRegion}/cmk-payroll-prod-syd", $"arn:aws:kms:{configuredRegion}:111122223333:key/cmk-payroll-prod-syd", "aws-kms-key", Encrypted: true, PublicAccessEnabled: false, Managed: false,
                Tags: new Dictionary<string, string> { ["region"] = configuredRegion, ["rotationEnabled"] = "false" },
                Grants: [new("kms-f2", "aws-kms:principal:xacct", "External AWS Account 774102938471 (Cross-Account Key User)", "aws-account", "read", "cross-account-key-policy", payrollRepoId, "Cross-account KMS Key Policy without automatic rotation", External: true)],
                Region: configuredRegion, EncryptionDetails: "CMK Rotation Disabled (cross-account key policy)", DeclaredClassification: PspfLevels.Official),
            new(billingRepoId, source.Id, ConnectorTypes.AwsKmsPosture, $"kms://{configuredRegion}/cmk-billing-dev-syd", $"arn:aws:kms:{configuredRegion}:111122223333:key/cmk-billing-dev-syd", "aws-kms-key", Encrypted: true, PublicAccessEnabled: false, Managed: true,
                Tags: new Dictionary<string, string> { ["region"] = configuredRegion, ["rotationEnabled"] = "false" },
                Grants: [new("kms-f3", "aws-kms:iam:broad-billing", "IAM Group: AU-Billing-Admins (Rotation Disabled, 33 members)", "group", "read", "rotation-disabled", billingRepoId, "Broad 33-member admin group with annual key rotation disabled")],
                Region: configuredRegion, EncryptionDetails: "CMK Rotation Disabled", DeclaredClassification: PspfLevels.Official),
            new(secopsRepoId, source.Id, ConnectorTypes.AwsKmsPosture, $"kms://{configuredRegion}/cmk-secops-rotated-syd", $"arn:aws:kms:{configuredRegion}:111122223333:key/cmk-secops-rotated-syd", "aws-kms-key", Encrypted: true, PublicAccessEnabled: false, Managed: true,
                Tags: new Dictionary<string, string> { ["region"] = configuredRegion, ["rotationEnabled"] = "true" },
                Grants: [new("kms-f4", "aws-kms:iam:secops", "IAM Role: SecOps-KMS-Posture-Auditor", "service-principal", "read", "kms-metadata-only", secopsRepoId, "Hardened Sydney CMK with automatic annual rotation and org-scoped policy")],
                Region: configuredRegion, EncryptionDetails: "CMK Automatic Annual Rotation Enabled (ap-southeast-2)", DeclaredClassification: PspfLevels.Official),
        };

        var assets = new List<DiscoveredAsset>
        {
            new("aws-kms:asset:grants-staging", "kms://us-east-1/cmk-grants-staging-use1/kms-posture-cmk-grants-staging-use1.env", source.Id, ConnectorTypes.AwsKmsPosture, grantsRepoId, "kms://us-east-1/cmk-grants-staging-use1", "kms-posture-cmk-grants-staging-use1.env", "us-east-1/cmk-grants-staging-use1/kms-posture-cmk-grants-staging-use1.env", "text/plain", Encoding.UTF8.GetByteCount(FixtureContentMap["kms:offshore:grants"]), stale, repositories[0].Grants.Select(g => g with { TargetResourceId = "aws-kms:asset:grants-staging" }).ToList(), OwnerDisplayName: "Grants Staging Platform", Encrypted: true, Metadata: new Dictionary<string, string> { ["fixtureKey"] = "kms:offshore:grants", ["region"] = "us-east-1" }),
            new("aws-kms:asset:payroll-prod", $"kms://{configuredRegion}/cmk-payroll-prod-syd/kms-posture-cmk-payroll-prod-syd.env", source.Id, ConnectorTypes.AwsKmsPosture, payrollRepoId, $"kms://{configuredRegion}/cmk-payroll-prod-syd", "kms-posture-cmk-payroll-prod-syd.env", $"{configuredRegion}/cmk-payroll-prod-syd/kms-posture-cmk-payroll-prod-syd.env", "text/plain", Encoding.UTF8.GetByteCount(FixtureContentMap["kms:xacct:payroll"]), recent, repositories[1].Grants.Select(g => g with { TargetResourceId = "aws-kms:asset:payroll-prod" }).ToList(), OwnerDisplayName: "Payroll Engineering", Encrypted: true, Metadata: new Dictionary<string, string> { ["fixtureKey"] = "kms:xacct:payroll", ["region"] = configuredRegion }),
            new("aws-kms:asset:billing-dev", $"kms://{configuredRegion}/cmk-billing-dev-syd/kms-posture-cmk-billing-dev-syd.env", source.Id, ConnectorTypes.AwsKmsPosture, billingRepoId, $"kms://{configuredRegion}/cmk-billing-dev-syd", "kms-posture-cmk-billing-dev-syd.env", $"{configuredRegion}/cmk-billing-dev-syd/kms-posture-cmk-billing-dev-syd.env", "text/plain", Encoding.UTF8.GetByteCount(FixtureContentMap["kms:norot:billing"]), recent, repositories[2].Grants.Select(g => g with { TargetResourceId = "aws-kms:asset:billing-dev" }).ToList(), OwnerDisplayName: "Billing Engineering", Encrypted: true, Metadata: new Dictionary<string, string> { ["fixtureKey"] = "kms:norot:billing", ["region"] = configuredRegion }),
            new("aws-kms:asset:secops-rotated", $"kms://{configuredRegion}/cmk-secops-rotated-syd/kms-posture-cmk-secops-rotated-syd.env", source.Id, ConnectorTypes.AwsKmsPosture, secopsRepoId, $"kms://{configuredRegion}/cmk-secops-rotated-syd", "kms-posture-cmk-secops-rotated-syd.env", $"{configuredRegion}/cmk-secops-rotated-syd/kms-posture-cmk-secops-rotated-syd.env", "text/plain", Encoding.UTF8.GetByteCount(FixtureContentMap["kms:clean:secops"]), recent, repositories[3].Grants.Select(g => g with { TargetResourceId = "aws-kms:asset:secops-rotated" }).ToList(), OwnerDisplayName: "SecOps Platform", Encrypted: true, Metadata: new Dictionary<string, string> { ["fixtureKey"] = "kms:clean:secops", ["region"] = configuredRegion }),
        };

        return new ConnectorInventory(ConnectorTypes.AwsKmsPosture, source.Id, "fixture", now.ToString("O"), principals, repositories, assets, []);
    }
}
