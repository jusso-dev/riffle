using System.Xml.Linq;
using System.Text;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Strictly metadata-only AWS RDS &amp; Aurora Control-Plane Posture Inspector.
/// Uses native AOT-clean AWS SigV4 (<c>AWS4-HMAC-SHA256</c>) calling ONLY RDS Query API
/// <c>Action=DescribeDBInstances</c>. Never opens SQL connections or reads database tables.
/// Flags <c>PubliclyAccessible=true</c>, <c>StorageEncrypted=false</c>, <c>DeletionProtection=false</c>,
/// <c>IAMDatabaseAuthenticationEnabled=false</c>, offshore AWS regions under Privacy Act APP 8.1,
/// and accidental PII/credentials leaked in RDS <c>TagList</c>.
/// </summary>
public sealed class AwsRdsPostureConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.AwsRdsPosture;

    public bool ObservesLocation => true;

    private readonly AwsCredentialProvider _credentials = new();

    private static readonly IReadOnlyDictionary<string, string> FixtureContentMap =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["rds:offshore:grants"] = """
                # PSPF: PROTECTED
                # AWS RDS Control-Plane Posture Snapshot (DescribeDBInstances Metadata Only; SQL Data Plane Never Connected)
                DB_INSTANCE_IDENTIFIER=rds-grants-staging-use1
                ENGINE=postgres
                REGION=us-east-1
                PUBLICLY_ACCESSIBLE=true
                STORAGE_ENCRYPTED=false
                DELETION_PROTECTION=false
                IAM_DB_AUTH_ENABLED=false
                BACKUP_RETENTION_DAYS=0
                TAG_ORDER_ID=865 414 088
                TAG_OWNER_TFN=123 456 782
                TAG_MEDICARE_SAMPLE=2428 77910 1
                TAG_ADMIN_DSN=postgresql://rds_grants:S3cur3Rds99!@rds-grants-staging.us-east-1.rds.amazonaws.com:5432/grants
                """,
            ["rds:unenc:payroll"] = """
                # PSPF: PROTECTED // PERSONAL PRIVACY
                # AWS RDS Control-Plane Posture Snapshot (DescribeDBInstances Metadata Only)
                DB_INSTANCE_IDENTIFIER=rds-payroll-prod-syd
                ENGINE=aurora-postgresql
                REGION=ap-southeast-2
                PUBLICLY_ACCESSIBLE=false
                STORAGE_ENCRYPTED=false
                DELETION_PROTECTION=false
                IAM_DB_AUTH_ENABLED=false
                TAG_PAYROLL_BSB=062-000
                TAG_PAYROLL_ACCOUNT=10495827
                """,
            ["rds:public:billing"] = """
                # PSPF: OFFICIAL: Sensitive
                # AWS RDS Control-Plane Posture Snapshot (DescribeDBInstances Metadata Only)
                DB_INSTANCE_IDENTIFIER=rds-billing-dev-syd
                ENGINE=mysql
                REGION=ap-southeast-2
                PUBLICLY_ACCESSIBLE=true
                STORAGE_ENCRYPTED=true
                DELETION_PROTECTION=true
                IAM_DB_AUTH_ENABLED=false
                TAG_SUPPLIER_ABN=51 824 753 556
                TAG_WEBHOOK_SECRET=whsec_aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX
                """,
            ["rds:clean:secops"] = """
                # Hardened Sydney AWS RDS Aurora Cluster (Private Subnets, KMS CMK, Deletion Protection, IAM Auth)
                DB_INSTANCE_IDENTIFIER=rds-secops-cmk-syd
                ENGINE=aurora-postgresql
                REGION=ap-southeast-2
                PUBLICLY_ACCESSIBLE=false
                STORAGE_ENCRYPTED=true
                DELETION_PROTECTION=true
                IAM_DB_AUTH_ENABLED=true
                TAG_ENVIRONMENT=production
                TAG_OWNER=secops-platform
                """,
        };

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.CheckAsync(context, "Amazon RDS", async client =>
        {
            var api = new PagedApi(client, context, static uri => new HttpRequestMessage(HttpMethod.Get, uri));
            var account = new AwsAccount(client, context, api, _credentials, "rds");
            var place = (await account.RegionsAsync(cancellationToken))[0];
            if (await account.AskXmlAsync($"{account.Endpoint(place)}?Action=DescribeDBInstances&MaxRecords=20&Version=2014-10-31", "rds", place, CoverageScopes.Inventory, cancellationToken) is null) throw new HttpRequestException("AWS refused to list the databases. Allow rds:DescribeDBInstances.");
            return $"Amazon RDS in {place}";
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
        var account = new AwsAccount(client, context, api, _credentials, "rds");
        var found = new LiveInventory(context, api, "databases and snapshots");
        await account.LoadPeopleAsync(found.Warnings, cancellationToken);
        foreach (var region in await account.RegionsAsync(cancellationToken))
        {
            await foreach (var database in ListAsync(region, "DescribeDBInstances", "DBInstance"))
            {
                if (found.IsFull()) return found.Build();
                if (Value(database, "DBInstanceIdentifier") is not { Length: > 0 } name) continue;
                var arn = Value(database, "DBInstanceArn") ?? $"arn:aws:rds:{region}:{account.Id}:db:{name}";
                var id = $"aws-rds:{arn}";
                var isOpen = Value(database, "PubliclyAccessible") == "true" ? await IsOpenToInternetAsync(region, database) : false;
                var text = new StringBuilder($"# Database {name} ({region})\n");
                foreach (var setting in new[] { "Engine", "EngineVersion", "MasterUsername", "PubliclyAccessible", "StorageEncrypted", "DeletionProtection", "IAMDatabaseAuthenticationEnabled" })
                {
                    if (Value(database, setting) is { Length: > 0 } value) text.Append(AwsAccount.Key(setting)).Append('=').Append(value).Append('\n');
                }

                Add(region, database, text, id, arn, "database", name, isOpen switch
                {
                    true => "Anyone on the internet can connect to it, and is then only asked for a password",
                    null => "It has an address on the internet. Riffle could not read the security group that decides who can connect",
                    _ => null,
                }, [found.Grant(new PrincipalRecord($"aws-rds:accounts:{arn}", "People and services with an account in this database", "group"), "database-account", id)]);
            }

            // A snapshot is a whole copy of a database, and can be shared with everyone by mistake.
            foreach (var (list, item, attributes, named) in new[]
            {
                ("DescribeDBSnapshots", "DBSnapshot", "DescribeDBSnapshotAttributes", "DBSnapshotIdentifier"), ("DescribeDBClusterSnapshots", "DBClusterSnapshot", "DescribeDBClusterSnapshotAttributes", "DBClusterSnapshotIdentifier"),
            })
            {
                await foreach (var snapshot in ListAsync(region, list, item, "&SnapshotType=manual"))
                {
                    if (found.IsFull()) return found.Build();
                    if (Value(snapshot, named) is not { Length: > 0 } name) continue;
                    var arn = Value(snapshot, $"{item}Arn") ?? $"arn:aws:rds:{region}:{account.Id}:snapshot:{name}";
                    var id = $"aws-rds:{arn}";
                    var sharing = await account.AskXmlAsync(Question(region, attributes, $"&{named}={Uri.EscapeDataString(name)}"), "rds", region, CoverageScopes.Posture, cancellationToken);
                    var sharedWith = sharing?.Descendants().Where(static e => e.Name.LocalName == "AttributeValue").Select(static e => e.Value).ToList() ?? [];
                    var grants = account.Readers(found, ["rds:RestoreDBInstanceFromDBSnapshot", "rds:RestoreDBClusterFromSnapshot"], arn, null, id).ToList();
                    grants.AddRange(sharedWith.Select(with => with == "all"
                        ? found.Grant(AwsAccount.AnyAccount, "aws-any-account", id)
                        : found.Grant(new PrincipalRecord($"arn:aws:iam::{with}:root", $"Another AWS account ({with})", "aws-account", External: true), "cross-account-policy", id)));
                    Add(region, snapshot, new StringBuilder($"# Snapshot {name} of {Value(snapshot, "DBInstanceIdentifier") ?? Value(snapshot, "DBClusterIdentifier")} ({region})\n"), id, arn, "snapshot", name, sharedWith.Contains("all") ? "Anyone with an AWS account can copy this whole database" : null, grants);
                }
            }
        }

        return found.Build();

        void Add(string region, XElement item, StringBuilder text, string id, string arn, string kind, string name, string? publicReason, List<AccessGrant> grants)
        {
            var isEncrypted = (Value(item, "StorageEncrypted") ?? Value(item, "Encrypted")) == "true";
            var label = AwsAccount.AppendTags(text, item.Elements().Where(static e => e.Name.LocalName == "TagList").Elements().Select(static t => (Value(t, "Key"), Value(t, "Value"))));
            var repository = found.Repository(
                id, $"{(kind == "database" ? "Database" : "Database snapshot")}: {name}", arn, "aws-rds", grants, isEncrypted, publicReason, region: region, label: label,
                encryptionDetails: !isEncrypted ? "Its storage is not encrypted" : Value(item, "KmsKeyId") is { } key ? $"Encrypted with the key {key}" : "Encrypted");
            found.Text(repository, $"{id}:about", $"{name}.{kind}.env", $"/{region}/{name}.env", $"https://{region}.console.aws.amazon.com/rds/home?region={region}", "text/plain", [], text.ToString(), created: Value(item, "InstanceCreateTime") ?? Value(item, "SnapshotCreateTime"));
        }

        string Question(string region, string action, string more) => $"{account.Endpoint(region)}?Action={action}{more}&Version=2014-10-31";

        async IAsyncEnumerable<XElement> ListAsync(string region, string action, string element, string more = "")
        {
            string? marker = null;
            do
            {
                var page = marker is null ? "&MaxRecords=100" : $"&MaxRecords=100&Marker={Uri.EscapeDataString(marker)}";
                if (await account.AskXmlAsync(Question(region, action, more + page), "rds", region, CoverageScopes.Inventory, cancellationToken) is not { } answer) yield break;
                foreach (var item in answer.Descendants().Where(e => e.Name.LocalName == element)) yield return item;
                var next = answer.Descendants().FirstOrDefault(static e => e.Name.LocalName == "Marker")?.Value;
                if (next == marker) yield break;
                marker = next;
            }
            while (!string.IsNullOrEmpty(marker));
        }

        // Null when the rules could not be read. An address on the internet is no use to anyone if they let nobody in.
        async Task<bool?> IsOpenToInternetAsync(string region, XElement database)
        {
            var groups = database.Descendants().Where(static e => e.Name.LocalName == "VpcSecurityGroupId").Select(static e => e.Value).ToList();
            if (groups.Count == 0 || account.IsStandIn) return null;
            var port = database.Descendants().FirstOrDefault(static e => e.Name.LocalName == "Port")?.Value is { } text && int.TryParse(text, out var number) ? number : 0;
            var names = string.Concat(groups.Select(static (group, index) => $"&GroupId.{index + 1}={Uri.EscapeDataString(group)}"));
            if (await account.AskXmlAsync($"https://ec2.{region}.amazonaws.com/?Action=DescribeSecurityGroups{names}&Version=2016-11-15", "ec2", region, CoverageScopes.Posture, cancellationToken) is not { } answer) return null;
            return answer.Descendants().Where(static e => e.Name.LocalName == "ipPermissions").Elements().Any(rule =>
                (Value(rule, "ipProtocol") == "-1" || (int.TryParse(Value(rule, "fromPort"), out var from) && int.TryParse(Value(rule, "toPort"), out var to) && port >= from && port <= to)) &&
                rule.Descendants().Any(static e => (e.Name.LocalName == "cidrIp" && e.Value == "0.0.0.0/0") || (e.Name.LocalName == "cidrIpv6" && e.Value == "::/0")));
        }
    }

    private static string? Value(XElement element, string name) => element.Elements().FirstOrDefault(e => e.Name.LocalName == name)?.Value;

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
        var stale = now.AddDays(-195).ToString("O");
        var configuredRegion = string.IsNullOrWhiteSpace(source.Settings.Region) ? "ap-southeast-2" : source.Settings.Region.Trim();

        var principals = new List<PrincipalRecord>
        {
            new("aws-rds:principal:public", "Public Internet (RDS PubliclyAccessible=true)", "anonymous", External: true, BroadScope: true),
            new("aws-rds:principal:static-pwd", "Static RDS Password Users (IAM Auth Disabled, 29 devs)", "group", External: false, BroadScope: true, MemberCount: 29),
            new("aws-rds:iam:secops", "IAM Role: SecOps-RDS-Posture-Auditor", "service-principal", External: false, BroadScope: false),
        };

        const string grantsRepoId = "aws-rds:us-east-1:rds-grants-staging-use1";
        const string payrollRepoId = "aws-rds:ap-southeast-2:rds-payroll-prod-syd";
        const string billingRepoId = "aws-rds:ap-southeast-2:rds-billing-dev-syd";
        const string secopsRepoId = "aws-rds:ap-southeast-2:rds-secops-cmk-syd";

        var repositories = new List<RepositoryRecord>
        {
            new(grantsRepoId, source.Id, ConnectorTypes.AwsRdsPosture, "rds://us-east-1/rds-grants-staging-use1", "arn:aws:rds:us-east-1:111122223333:db:rds-grants-staging-use1", "aws-rds", Encrypted: false, PublicAccessEnabled: true, Managed: false,
                Tags: new Dictionary<string, string> { ["region"] = "us-east-1", ["publiclyAccessible"] = "true", ["storageEncrypted"] = "false" },
                Grants: [new("rds-f1", "aws-rds:principal:public", "Public Internet (RDS PubliclyAccessible=true)", "anonymous", "read", "rds-publicly-accessible", grantsRepoId, "Offshore us-east-1 RDS Postgres has PubliclyAccessible=true and StorageEncrypted=false", External: true, Anonymous: true, LinkScope: "anonymous")],
                Region: "us-east-1", EncryptionDetails: "Unencrypted RDS Storage (offshore us-east-1)", PublicAccessReason: "PubliclyAccessible=true", DeclaredClassification: PspfLevels.Official),
            new(payrollRepoId, source.Id, ConnectorTypes.AwsRdsPosture, $"rds://{configuredRegion}/rds-payroll-prod-syd", $"arn:aws:rds:{configuredRegion}:111122223333:db:rds-payroll-prod-syd", "aws-rds", Encrypted: false, PublicAccessEnabled: false, Managed: false,
                Tags: new Dictionary<string, string> { ["region"] = configuredRegion, ["storageEncrypted"] = "false" },
                Grants: [new("rds-f2", "aws-rds:principal:static-pwd", "Static RDS Password Users (IAM Auth Disabled, 29 devs)", "group", "read", "static-db-password", payrollRepoId, "Unencrypted Aurora PostgreSQL using static passwords with DeletionProtection=false")],
                Region: configuredRegion, EncryptionDetails: "Unencrypted Aurora PostgreSQL (KMS CMK required)", DeclaredClassification: PspfLevels.Official),
            new(billingRepoId, source.Id, ConnectorTypes.AwsRdsPosture, $"rds://{configuredRegion}/rds-billing-dev-syd", $"arn:aws:rds:{configuredRegion}:111122223333:db:rds-billing-dev-syd", "aws-rds", Encrypted: true, PublicAccessEnabled: true, Managed: true,
                Tags: new Dictionary<string, string> { ["region"] = configuredRegion, ["publiclyAccessible"] = "true" },
                Grants: [new("rds-f3", "aws-rds:principal:public", "Public Internet (RDS PubliclyAccessible=true)", "anonymous", "read", "rds-publicly-accessible", billingRepoId, "PubliclyAccessible=true on Sydney MySQL RDS", External: true, Anonymous: true, LinkScope: "anonymous")],
                Region: configuredRegion, EncryptionDetails: "KMS encrypted | PubliclyAccessible=true", PublicAccessReason: "PubliclyAccessible=true", DeclaredClassification: PspfLevels.Official),
            new(secopsRepoId, source.Id, ConnectorTypes.AwsRdsPosture, $"rds://{configuredRegion}/rds-secops-cmk-syd", $"arn:aws:rds:{configuredRegion}:111122223333:db:rds-secops-cmk-syd", "aws-rds", Encrypted: true, PublicAccessEnabled: false, Managed: true,
                Tags: new Dictionary<string, string> { ["region"] = configuredRegion, ["storageEncrypted"] = "true", ["deletionProtection"] = "true" },
                Grants: [new("rds-f4", "aws-rds:iam:secops", "IAM Role: SecOps-RDS-Posture-Auditor", "service-principal", "read", "rds-metadata-only", secopsRepoId, "Hardened Sydney Aurora CMK cluster with private subnets and IAM auth")],
                Region: configuredRegion, EncryptionDetails: "AWS KMS CMK (ap-southeast-2) + DeletionProtection + IAM Auth", DeclaredClassification: PspfLevels.Official),
        };

        var assets = new List<DiscoveredAsset>
        {
            new("aws-rds:asset:grants-staging", "rds://us-east-1/rds-grants-staging-use1/rds-posture-rds-grants-staging-use1.env", source.Id, ConnectorTypes.AwsRdsPosture, grantsRepoId, "rds://us-east-1/rds-grants-staging-use1", "rds-posture-rds-grants-staging-use1.env", "us-east-1/rds-grants-staging-use1/rds-posture-rds-grants-staging-use1.env", "text/plain", Encoding.UTF8.GetByteCount(FixtureContentMap["rds:offshore:grants"]), stale, repositories[0].Grants.Select(g => g with { TargetResourceId = "aws-rds:asset:grants-staging" }).ToList(), OwnerDisplayName: "Grants Staging Platform", Encrypted: false, Metadata: new Dictionary<string, string> { ["fixtureKey"] = "rds:offshore:grants", ["region"] = "us-east-1" }),
            new("aws-rds:asset:payroll-prod", $"rds://{configuredRegion}/rds-payroll-prod-syd/rds-posture-rds-payroll-prod-syd.env", source.Id, ConnectorTypes.AwsRdsPosture, payrollRepoId, $"rds://{configuredRegion}/rds-payroll-prod-syd", "rds-posture-rds-payroll-prod-syd.env", $"{configuredRegion}/rds-payroll-prod-syd/rds-posture-rds-payroll-prod-syd.env", "text/plain", Encoding.UTF8.GetByteCount(FixtureContentMap["rds:unenc:payroll"]), recent, repositories[1].Grants.Select(g => g with { TargetResourceId = "aws-rds:asset:payroll-prod" }).ToList(), OwnerDisplayName: "Payroll Engineering", Encrypted: false, Metadata: new Dictionary<string, string> { ["fixtureKey"] = "rds:unenc:payroll", ["region"] = configuredRegion }),
            new("aws-rds:asset:billing-dev", $"rds://{configuredRegion}/rds-billing-dev-syd/rds-posture-rds-billing-dev-syd.env", source.Id, ConnectorTypes.AwsRdsPosture, billingRepoId, $"rds://{configuredRegion}/rds-billing-dev-syd", "rds-posture-rds-billing-dev-syd.env", $"{configuredRegion}/rds-billing-dev-syd/rds-posture-rds-billing-dev-syd.env", "text/plain", Encoding.UTF8.GetByteCount(FixtureContentMap["rds:public:billing"]), recent, repositories[2].Grants.Select(g => g with { TargetResourceId = "aws-rds:asset:billing-dev" }).ToList(), OwnerDisplayName: "Billing Engineering", Encrypted: true, Metadata: new Dictionary<string, string> { ["fixtureKey"] = "rds:public:billing", ["region"] = configuredRegion }),
            new("aws-rds:asset:secops-cmk", $"rds://{configuredRegion}/rds-secops-cmk-syd/rds-posture-rds-secops-cmk-syd.env", source.Id, ConnectorTypes.AwsRdsPosture, secopsRepoId, $"rds://{configuredRegion}/rds-secops-cmk-syd", "rds-posture-rds-secops-cmk-syd.env", $"{configuredRegion}/rds-secops-cmk-syd/rds-posture-rds-secops-cmk-syd.env", "text/plain", Encoding.UTF8.GetByteCount(FixtureContentMap["rds:clean:secops"]), recent, repositories[3].Grants.Select(g => g with { TargetResourceId = "aws-rds:asset:secops-cmk" }).ToList(), OwnerDisplayName: "SecOps Platform", Encrypted: true, Metadata: new Dictionary<string, string> { ["fixtureKey"] = "rds:clean:secops", ["region"] = configuredRegion }),
        };

        return new ConnectorInventory(ConnectorTypes.AwsRdsPosture, source.Id, "fixture", now.ToString("O"), principals, repositories, assets, []);
    }
}
