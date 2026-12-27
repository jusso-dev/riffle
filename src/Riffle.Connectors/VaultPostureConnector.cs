using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only HashiCorp Vault / OpenBao Posture &amp; ACL Policy Inspector.
/// Queries ONLY control-plane posture metadata (GET /v1/sys/health, GET /v1/sys/policies/acl?list=true,
/// GET /v1/sys/policies/acl/{name}, GET /v1/sys/mounts, GET /v1/sys/audit) and NEVER reads secret engine
/// values (/data/*). Detects wildcard sudo/root ACL policies, missing ISM-1815 audit devices, KV v1
/// unversioned mounts, and credentials accidentally pasted into policy HCL comments or mount metadata.
/// </summary>
public sealed class VaultPostureConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.VaultPosture;

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["vault:hcl:wildcard"] =
            "# Legacy break-glass developer policy (temporary migration note)\n" +
            "# Staging DB: postgresql://svc_migrate:S3cur3VaultPg99!@pg-syd.internal:5432/grants\n" +
            "# Fallback IAM Key: AKIA5RFL9K2M4P7W8X3Q\n" +
            "path \"*\" {\n" +
            "  capabilities = [\"create\", \"read\", \"update\", \"delete\", \"list\", \"sudo\"]\n" +
            "}\n",
        ["vault:hcl:grants"] =
            "# Vault ACL Policy: grants-etl-policy\n\n" +
            "PROTECTED // PERSONAL PRIVACY\n\n" +
            "| Reference ID | Applicant TFN | Legacy Token |\n" +
            "| --- | --- | --- |\n" +
            "| 865 414 088 | 123 456 782 | hvs." + "CAESIJ9kP2mX7vQ4nT8wZ1bC5dF0gH3jL6yN2aB4 |\n\n" +
            "```hcl\n" +
            "path \"secret/data/grants/*\" {\n" +
            "  capabilities = [\"read\", \"list\"]\n" +
            "}\n" +
            "```\n",
        ["vault:json:mounts"] =
            "{\n" +
            "  \"classification\": \"OFFICIAL: Sensitive\",\n" +
            "  \"audit_devices_enabled\": false,\n" +
            "  \"owner_abn\": \"51 824 753 556\",\n" +
            "  \"mounts\": [\n" +
            "    { \"path\": \"legacy-kv/\", \"type\": \"kv\", \"version\": \"1\", \"description\": \"Unversioned KV v1 store\" }\n" +
            "  ]\n" +
            "}\n",
        ["vault:hcl:secops"] =
            "# Least-privilege sovereign posture auditor policy\n" +
            "path \"sys/policies/acl/*\" {\n" +
            "  capabilities = [\"read\", \"list\"]\n" +
            "}\n" +
            "path \"sys/mounts\" {\n" +
            "  capabilities = [\"read\"]\n" +
            "}\n",
    };

    public static Uri ResolveApiBase(SourceSettings settings) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(settings.EndpointUrl);

    public static bool IsOverlyBroadAclPolicy(string hclPolicy)
    {
        if (string.IsNullOrWhiteSpace(hclPolicy)) return false;
        var hasWildcardRoot = hclPolicy.Contains("path \"*\"", StringComparison.Ordinal) ||
                              hclPolicy.Contains("path \"/*\"", StringComparison.Ordinal) ||
                              hclPolicy.Contains("path \"secret/*\"", StringComparison.OrdinalIgnoreCase);
        var hasPrivilegedCap = hclPolicy.Contains("\"sudo\"", StringComparison.OrdinalIgnoreCase) ||
                               hclPolicy.Contains("\"root\"", StringComparison.OrdinalIgnoreCase) ||
                               hclPolicy.Contains("\"read\"", StringComparison.OrdinalIgnoreCase);
        return hasWildcardRoot && hasPrivilegedCap;
    }

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Vault", _ =>
        {
            var server = ResolveApiBase(context.Source.Settings);
            var (token, identity) = ResolveVaultToken(context.Source.Settings);
            var space = context.Source.Settings.ProjectId?.Trim();
            return new Question(server, () => CreateVaultGetRequest(new Uri(server, "v1/sys/policies/acl?list=true"), token, space), identity);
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
        var (token, _) = ResolveVaultToken(settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateVaultGetRequest(uri, token, settings.ProjectId?.Trim()));
        var found = new LiveInventory(context, api, "policies");
        var repository = found.Repository(
            $"vault:{context.Source.Id}:control-plane", $"Vault: {server.Host}", server.AbsoluteUri, "vault-control-plane", [], encrypted: server.Scheme == Uri.UriSchemeHttps, tags: new() { ["host"] = server.Host });

        await foreach (var item in api.ListAsync(new Uri(server, "v1/sys/policies/acl?list=true"), static root => Data(root).Array("keys"), NextPage.None, cancellationToken, required: true))
        {
            if (found.IsFull()) break;
            if (item.ToString() is not { Length: > 0 } name || name == "root") continue;
            if (await api.GetAsync(new Uri(server, $"v1/sys/policies/acl/{Uri.EscapeDataString(name)}"), cancellationToken) is not { } answer || Data(answer).Text("policy") is not { } rules) continue;

            // Vault does not say through its API who was given a policy.
            var id = $"vault:{context.Source.Id}:policy:{name}";
            var isBroad = IsOverlyBroadAclPolicy(rules);
            if (isBroad) found.Warnings.Add($"Vault policy '{name}' covers every path, so whoever has it can read every secret.");
            var holders = new PrincipalRecord($"vault:policy:{name}", $"Anyone given the Vault policy {name}", "group");
            found.Text(
                repository, id, $"acl-{name}.md", $"/policies/acl-{name}.md", new Uri(server, $"ui/vault/policy/acl/{Uri.EscapeDataString(name)}").AbsoluteUri, "text/markdown",
                [found.Grant(holders, isBroad ? "vault-acl-wildcard" : "vault-policy", id, isBroad ? "admin" : "read")], rules);
        }

        if (await api.GetAsync(new Uri(server, "v1/sys/mounts"), cancellationToken, CoverageScopes.Posture) is { } mounts)
        {
            found.Text(repository, $"vault:{context.Source.Id}:sys-mounts", "sys-mounts-and-audit.json", "/mounts/sys-mounts-and-audit.json", new Uri(server, "ui/vault/secrets").AbsoluteUri, "application/json", [], Data(mounts).GetRawText());
        }

        // Being refused an answer is not the same as there being no audit device.
        if (await api.GetAsync(new Uri(server, "v1/sys/audit"), cancellationToken, CoverageScopes.Posture) is { } audit && !Data(audit).EnumerateObject().Any(static device => device.Name.EndsWith('/')))
        {
            found.Warnings.Add("Vault has no audit device switched on, so nothing records who reads which secret.");
        }

        return found.Build();

        static JsonElement Data(JsonElement root) => root.Object("data") ?? root;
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

    private static ConnectorInventory BuildFixtureInventory(DataSourceConfig source)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");
        var sourceId = source.Id;
        var region = string.IsNullOrWhiteSpace(source.Settings.Region) ? "sovereign-onprem" : source.Settings.Region.Trim();

        var wildcardRole = new PrincipalRecord("vault:role:wildcard-sudo", "Vault Wildcard Sudo Policy Bearers (All Engineers)", "group", BroadScope: true);
        var etlRole = new PrincipalRecord("vault:role:grants-etl-broad", "Vault Grants ETL Service Accounts", "group", BroadScope: true);
        var secOps = new PrincipalRecord("vault:role:secops-auditor", "Vault SecOps Read-Only Auditor", "service-principal", BroadScope: false);

        var repoId = $"vault:{sourceId}:canberra-cluster";

        var wildcardGrants = new List<AccessGrant>
        {
            new("vault-fix-wild", wildcardRole.Id, wildcardRole.DisplayName, wildcardRole.Type, "admin", "vault-acl-wildcard", repoId,
                "Vault ACL policy grants path '*' sudo capabilities to all engineers"),
        };
        var etlGrants = new List<AccessGrant>
        {
            new("vault-fix-etl", etlRole.Id, etlRole.DisplayName, etlRole.Type, "read", "vault-acl-broad", repoId,
                "Broad ETL policy with inline legacy credentials in policy comments"),
        };
        var secGrants = new List<AccessGrant>
        {
            new("vault-fix-sec", secOps.Id, secOps.DisplayName, secOps.Type, "read", "vault-acl-scoped", repoId,
                "Scoped SecOps control-plane posture policy"),
        };

        var repositories = new List<RepositoryRecord>
        {
            new(repoId, sourceId, ConnectorTypes.VaultPosture, "Vault / OpenBao Enclave Cluster (Canberra)",
                "https://vault.internal.gov.au:8200/", "vault-control-plane", true, false, true,
                new Dictionary<string, string> { ["cluster"] = "canberra-enclave", ["region"] = region },
                secGrants, Region: region, EncryptionDetails: "TLS 1.3 with HSM Auto-Unseal"),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: $"vault:{sourceId}:acl-legacy-dev-wildcard",
                CanonicalUri: "https://vault.internal.gov.au:8200/ui/vault/policy/acl/legacy-dev-wildcard",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.VaultPosture,
                RepositoryId: repoId,
                RepositoryName: "Vault / OpenBao Enclave Cluster (Canberra)",
                Name: "acl-legacy-dev-wildcard.md",
                Path: "/sys/policies/acl/acl-legacy-dev-wildcard.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["vault:hcl:wildcard"]).Length,
                LastModifiedAt: now,
                Grants: wildcardGrants,
                OwnerDisplayName: "Platform SRE",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "vault:hcl:wildcard", ["region"] = region }),
            new(
                Id: $"vault:{sourceId}:acl-grants-etl-policy",
                CanonicalUri: "https://vault.internal.gov.au:8200/ui/vault/policy/acl/grants-etl-policy",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.VaultPosture,
                RepositoryId: repoId,
                RepositoryName: "Vault / OpenBao Enclave Cluster (Canberra)",
                Name: "acl-grants-etl-policy.md",
                Path: "/sys/policies/acl/acl-grants-etl-policy.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["vault:hcl:grants"]).Length,
                LastModifiedAt: now,
                Grants: etlGrants,
                OwnerDisplayName: "Data Platform",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "vault:hcl:grants", ["region"] = region }),
            new(
                Id: $"vault:{sourceId}:sys-mounts-and-audit",
                CanonicalUri: "https://vault.internal.gov.au:8200/v1/sys/mounts",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.VaultPosture,
                RepositoryId: repoId,
                RepositoryName: "Vault / OpenBao Enclave Cluster (Canberra)",
                Name: "sys-mounts-and-audit.json",
                Path: "/sys/mounts/sys-mounts-and-audit.json",
                MimeType: "application/json",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["vault:json:mounts"]).Length,
                LastModifiedAt: now,
                Grants: etlGrants,
                OwnerDisplayName: "Platform SRE",
                DeclaredLabel: "OFFICIAL: Sensitive",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "vault:json:mounts", ["region"] = region }),
            new(
                Id: $"vault:{sourceId}:acl-secops-readonly",
                CanonicalUri: "https://vault.internal.gov.au:8200/ui/vault/policy/acl/secops-readonly",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.VaultPosture,
                RepositoryId: repoId,
                RepositoryName: "Vault / OpenBao Enclave Cluster (Canberra)",
                Name: "acl-secops-readonly.md",
                Path: "/sys/policies/acl/acl-secops-readonly.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["vault:hcl:secops"]).Length,
                LastModifiedAt: now,
                Grants: secGrants,
                OwnerDisplayName: "SecOps",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "vault:hcl:secops", ["region"] = region }),
        };

        return new ConnectorInventory(
            ConnectorTypes.VaultPosture,
            sourceId,
            "fixture",
            now,
            [wildcardRole, etlRole, secOps],
            repositories,
            assets,
            []);
    }

    private static (string Token, string Identity) ResolveVaultToken(SourceSettings settings)
    {
        var envVar = string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar)
            ? "RIFFLE_VAULT_TOKEN"
            : settings.DelegatedTokenEnvVar.Trim();
        var raw = Environment.GetEnvironmentVariable(envVar);
        if (string.IsNullOrWhiteSpace(raw))
        {
            throw new InvalidOperationException($"Vault token environment variable '{envVar}' is not set.");
        }

        return (raw.Trim(), $"vault-token-env:{envVar}");
    }

    private static HttpRequestMessage CreateVaultGetRequest(Uri uri, string token, string? vaultNamespace)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.UserAgent.ParseAdd("Riffle-Sovereign-DSPM/1.0");
        req.Headers.TryAddWithoutValidation("X-Vault-Token", token);
        if (!string.IsNullOrWhiteSpace(vaultNamespace))
        {
            req.Headers.TryAddWithoutValidation("X-Vault-Namespace", vaultNamespace);
        }
        return req;
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
