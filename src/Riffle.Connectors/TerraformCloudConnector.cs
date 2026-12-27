using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only HashiCorp Terraform Enterprise / Cloud Workspaces Inspector.
/// Uses ONLY HTTP GET JSON:API v2 endpoints (GET /api/v2/account/details,
/// GET /api/v2/organizations/{org}/workspaces and varsets, GET /api/v2/workspaces/{id}/vars, and
/// GET /api/v2/workspaces/{id}/current-state-version). Reads variables that are not marked sensitive,
/// and the state file, which holds every value Terraform knows in plain text. Access comes from the
/// teams of the organisation, project and workspace.
/// </summary>
public sealed class TerraformCloudConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.TerraformCloud;

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["tfc:global:grants"] =
            "# Terraform Workspace: global-grants-state (global-remote-state=true)\n" +
            "ORDER_ID=865 414 088\n" +
            "DEFAULT_TFN=123 456 782\n" +
            "MEDICARE_SAMPLE=2428 77910 1\n" +
            "OUTPUT_GRANTS_DB_URL=postgresql://tfe_grants:S3cur3Tfe99!@pg-syd.internal:5432/grants\n",
        ["tfc:broad:payroll"] =
            "# PROTECTED // PERSONAL PRIVACY\n" +
            "PAYROLL_BSB=062-000\n" +
            "PAYROLL_ACCOUNT=10482931\n" +
            "AWS_ACCESS_KEY_ID=AKIA5RFL9K2M4P7W8X3Q\n" +
            "AWS_SECRET_ACCESS_KEY=k9P3mX7qR2vT8wZ4bN6cF1hJ5dL0yS9uA3eG7iK2\n",
        ["tfc:broad:billing"] =
            "# OFFICIAL: Sensitive\n" +
            "SUPPLIER_ABN=51 824 753 556\n" +
            "CLOUDFLARE_API_TOKEN=aB3dE6gH9jK2mN5pQ8rS1tU4vW7xY0zA3cF6hJ9k\n",
        ["tfc:clean:secops"] =
            "# Scoped SecOps Workspace (global-remote-state=false, Dynamic OIDC enabled)\n" +
            "TFC_AWS_PROVIDER_AUTH=true\n" +
            "AWS_REGION=ap-southeast-2\n",
    };

    public static Uri ResolveApiBase(SourceSettings settings) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(settings.EndpointUrl);

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Terraform", _ =>
        {
            var server = ResolveApiBase(context.Source.Settings);
            var (signIn, identity) = ResolveRequiredToken(context.Source.Settings);
            return new Question(server, () => CreateGetRequest(new Uri(server, $"api/v2/organizations/{Uri.EscapeDataString(ResolveOrgName(context.Source.Settings))}/workspaces?page%5Bsize%5D=1"), signIn), identity);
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
        var organisation = ResolveOrgName(settings);
        var (token, _) = ResolveRequiredToken(settings);
        var wanted = settings.IncludeSites is { Count: > 0 } names ? names.Select(static n => n.Trim()).ToHashSet(StringComparer.OrdinalIgnoreCase) : null;
        var home = $"api/v2/organizations/{Uri.EscapeDataString(organisation)}";
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, token));
        var found = new LiveInventory(context, api, "workspaces, state files and variable sets");
        var repository = found.Repository(
            $"tfc:{context.Source.Id}:{server.Host}:{organisation}", $"Terraform: {organisation}", new Uri(server, $"app/{Uri.EscapeDataString(organisation)}").AbsoluteUri, "terraform-organisation", [],
            encrypted: server.Scheme == Uri.UriSchemeHttps, tags: new() { ["host"] = server.Host, ["organisation"] = organisation });

        // Teams that see every workspace, then the teams added to each project and workspace.
        var teams = new Dictionary<string, PrincipalRecord>(StringComparer.Ordinal);
        var everywhere = new List<PrincipalRecord>();
        await foreach (var team in ListAsync($"{home}/teams", CoverageScopes.Identity))
        {
            if (team.Text("id") is not { } id || team.Object("attributes") is not { } about) continue;
            var name = about.Text("name") ?? id;
            var size = (int?)about.Whole("users-count");
            teams[id] = new PrincipalRecord($"tfc:team:{id}", $"{name} (Terraform team)", "group", MemberCount: size, BroadScope: PrincipalNaming.LooksOrganisationWide(name));
            if (name == "owners" || about.Object("organization-access") is { } all && (all.Flag("read-workspaces") == true || all.Flag("manage-workspaces") == true)) everywhere.Add(teams[id]);
        }

        var projects = new Dictionary<string, List<JsonElement>>(StringComparer.Ordinal);
        var readersOf = new Dictionary<string, HashSet<PrincipalRecord>>(StringComparer.Ordinal);
        await foreach (var workspace in ListAsync($"{home}/workspaces", CoverageScopes.Inventory, required: true))
        {
            if (found.IsFull()) break;
            if (workspace.Text("id") is not { } id || workspace.Object("attributes") is not { } about) continue;
            var name = about.Text("name") ?? id;
            if (wanted is not null && !wanted.Contains(name)) continue;

            var access = new List<JsonElement>();
            await foreach (var link in ListAsync($"api/v2/team-workspaces?filter%5Bworkspace%5D%5Bid%5D={id}", CoverageScopes.Identity)) access.Add(link);
            var projectId = Related(workspace, "project");
            if (projectId is not null)
            {
                if (!projects.TryGetValue(projectId, out var links))
                {
                    projects[projectId] = links = [];
                    await foreach (var link in ListAsync($"api/v2/team-projects?filter%5Bproject%5D%5Bid%5D={projectId}", CoverageScopes.Identity)) links.Add(link);
                }

                access.AddRange(links);
            }

            var address = new Uri(server, $"app/{Uri.EscapeDataString(organisation)}/workspaces/{Uri.EscapeDataString(name)}").AbsoluteUri;
            var variables = $"tfc:{context.Source.Id}:ws:{id}";
            var variableReaders = Readers(access, "variables", variables);
            foreach (var key in new[] { id, projectId })
            {
                if (key is null) continue;
                if (!readersOf.TryGetValue(key, out var known)) readersOf[key] = known = [];
                known.UnionWith(variableReaders.Select(static r => r.Who));
            }

            found.Item(repository, variables, $"workspace-{name}.env", $"/{organisation}/{name}/variables.env", $"{address}/variables", "text/plain", [.. variableReaders.Select(static r => r.Grant)],
                new() { ["kind"] = "variables", ["id"] = id, ["name"] = name }, created: about.Text("created-at"));

            if (Related(workspace, "current-state-version") is null) continue;
            var state = $"tfc:{context.Source.Id}:state:{id}";
            var stateGrants = Readers(access, "state-versions", state).Select(static r => r.Grant).ToList();
            if (about.Flag("global-remote-state") == true)
            {
                found.Warnings.Add($"Terraform workspace '{name}' shares its state with every workspace in {organisation} (global-remote-state=true).");
                stateGrants.Add(found.Grant(
                    new PrincipalRecord($"tfc:org:{organisation}:workspaces", $"Every Terraform workspace in {organisation}", "group", BroadScope: true), "tfc-global-remote-state", state,
                    summary: $"Anyone who can run Terraform in any workspace of {organisation} can read this state file"));
            }

            found.Item(repository, state, $"{name}.tfstate", $"/{organisation}/{name}/{name}.tfstate", $"{address}/states", "application/json", stateGrants,
                new() { ["kind"] = "state", ["id"] = id, ["name"] = name }, modified: about.Text("latest-change-at"));
        }

        await foreach (var set in ListAsync($"{home}/varsets", CoverageScopes.Inventory))
        {
            if (found.IsFull()) break;
            if (set.Text("id") is not { } id || set.Object("attributes") is not { } about) continue;
            var isGlobal = about.Flag("global") == true;
            var usedBy = new[] { "workspaces", "projects" }.SelectMany(kind => set.Object("relationships")?.Object(kind)?.Array("data") ?? []).Select(static one => one.Text("id")).OfType<string>().ToList();
            var readers = (isGlobal ? readersOf.Values : usedBy.Where(readersOf.ContainsKey).Select(use => readersOf[use])).SelectMany(static r => r).Distinct().ToList();
            if (wanted is not null && !isGlobal && !usedBy.Any(readersOf.ContainsKey)) continue;

            var name = about.Text("name") ?? id;
            var asset = $"tfc:{context.Source.Id}:varset:{id}";
            found.Item(repository, asset, $"variable-set-{name}.env", $"/{organisation}/variable-sets/{name}.env", new Uri(server, $"app/{Uri.EscapeDataString(organisation)}/settings/varsets/{id}").AbsoluteUri, "text/plain",
                [.. everywhere.Concat(readers).Distinct().Select(who => found.Grant(who, "tfc-variable-set", asset))], new() { ["kind"] = "varset", ["id"] = id, ["name"] = name }, modified: about.Text("updated-at"));
        }

        return found.Build();

        IAsyncEnumerable<JsonElement> ListAsync(string path, string scope, bool required = false) => api.ListAsync(
            NextPage.With(new Uri(server, path), "page[size]", "100"), PagedApi.In("data"),
            NextPage.Token("page[number]", static root => root.Object("meta")?.Object("pagination")?.Whole("next-page")?.ToString()),
            cancellationToken, scope, required);

        // "read-outputs" shows only what a workspace chooses to publish, which is less than its state.
        List<(PrincipalRecord Who, AccessGrant Grant)> Readers(List<JsonElement> links, string what, string target)
        {
            var readers = everywhere.Select(who => (who, found.Grant(who, "tfc-organisation-access", target))).ToList();
            foreach (var link in links)
            {
                var allowed = link.Object("attributes") is { } about ? (about.Object("workspace-access") ?? about).Text(what) : null;
                if (allowed is not ("read" or "write") || Related(link, "team") is not { } team) continue;
                var who = teams.GetValueOrDefault(team) ?? new PrincipalRecord($"tfc:team:{team}", $"Terraform team {team}", "group", NameUnresolved: true);
                readers.Add((who, found.Grant(who, "tfc-team-access", target, allowed)));
            }

            return readers;
        }

        static string? Related(JsonElement item, string kind) => item.Object("relationships")?.Object(kind)?.Object("data")?.Text("id");
    }

    public async Task<byte[]> ReadAssetSampleAsync(
        ConnectorContext context,
        DiscoveredAsset asset,
        int maxBytes,
        CancellationToken cancellationToken = default)
    {
        var bounded = Math.Clamp(maxBytes, 1024, 16 * 1024 * 1024);
        if (asset.Metadata is null) return [];
        if (asset.Metadata.TryGetValue("fixtureKey", out var fKey) && FixtureContentMap.TryGetValue(fKey, out var fixtureBody))
        {
            return LiveInventory.Cut(FixturePayloads.Utf8(fixtureBody), bounded);
        }

        if (!asset.Metadata.TryGetValue("kind", out var kind) || !asset.Metadata.TryGetValue("id", out var id)) return [];
        var server = ResolveApiBase(context.Source.Settings);
        var (token, _) = ResolveRequiredToken(context.Source.Settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, token));
        if (kind == "state")
        {
            // Many tokens may read what a workspace publishes but not the state itself.
            if (await ReadStateAsync(client, api, server, token, id, bounded, cancellationToken) is { } state) return state;
            asset.MarkSampled();
        }

        var path = kind switch
        {
            "varset" => $"api/v2/varsets/{id}/relationships/vars",
            "state" => $"api/v2/workspaces/{id}/current-state-version-outputs",
            _ => $"api/v2/workspaces/{id}/vars",
        };
        var text = new StringBuilder();
        text.Append("# Terraform ").Append(kind).Append(": ").AppendLine(asset.Metadata.GetValueOrDefault("name") ?? id);
        await foreach (var item in api.ListAsync(new Uri(server, path), PagedApi.In("data"), NextPage.None, cancellationToken, CoverageScopes.Content))
        {
            // Terraform never sends back the value of a variable marked sensitive.
            if (item.Object("attributes") is not { } about || about.Flag("sensitive") == true || !about.Has("value")) continue;
            var name = about.Text("key") ?? about.Text("name");
            var value = about.Text("value") ?? about.GetProperty("value").GetRawText();
            if (!string.IsNullOrWhiteSpace(name) && !string.IsNullOrWhiteSpace(value)) text.Append(name.Replace('-', '_')).Append('=').AppendLine(value.Replace('\r', ' ').Replace('\n', ' '));
        }

        return LiveInventory.Cut(Encoding.UTF8.GetBytes(text.ToString()), bounded);
    }

    /// <summary>Downloads a workspace's state file, or returns null when the token may not read it.</summary>
    private static async Task<byte[]?> ReadStateAsync(HttpClient client, PagedApi api, Uri server, string token, string workspace, int maxBytes, CancellationToken cancellationToken)
    {
        var version = await api.GetAsync(new Uri(server, $"api/v2/workspaces/{workspace}/current-state-version"), cancellationToken, CoverageRecorder.NotCounted);
        if (version?.Object("data")?.Object("attributes")?.Text("hosted-state-download-url") is not { Length: > 0 } link) return null;
        var download = new Uri(server, link);
        _ = WebDavStoreConnector.ValidateAndNormaliseEndpoint(download.AbsoluteUri);

        // HCP Terraform keeps state files on a sister server. The token goes nowhere else.
        var isTrusted = download.Host == server.Host || (server.Host.EndsWith(".terraform.io", StringComparison.OrdinalIgnoreCase) && download.Host.EndsWith(".terraform.io", StringComparison.OrdinalIgnoreCase));
        using var response = await RetryHelper.SendWithRetryAsync(
            client,
            () =>
            {
                var request = CreateGetRequest(download, token).ForCoverage(CoverageScopes.Content);
                if (!isTrusted) request.Headers.Authorization = null;
                return request;
            },
            cancellationToken: cancellationToken);
        response.EnsureSuccessStatusCode();
        return await HttpContentReader.ReadUpToAsync(response.Content, maxBytes, cancellationToken);
    }

    private static string ResolveOrgName(SourceSettings settings)
    {
        if (string.IsNullOrWhiteSpace(settings.ProjectId))
        {
            throw new InvalidOperationException("Terraform Enterprise live mode requires settings.projectId (Organisation name).");
        }

        return settings.ProjectId.Trim();
    }

    private static (string Token, string Identity) ResolveRequiredToken(SourceSettings settings)
    {
        var envVar = string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar)
            ? "RIFFLE_TFE_TOKEN"
            : settings.DelegatedTokenEnvVar.Trim();
        var raw = Environment.GetEnvironmentVariable(envVar);
        if (string.IsNullOrWhiteSpace(raw))
        {
            throw new InvalidOperationException($"Terraform Enterprise API token environment variable '{envVar}' is not set.");
        }

        return (raw.Trim(), $"tfe-token-env:{envVar}");
    }

    private static HttpRequestMessage CreateGetRequest(Uri uri, string token)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.api+json"));
        req.Headers.UserAgent.ParseAdd("Riffle-Sovereign-DSPM/1.0");
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return req;
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);


    private static ConnectorInventory BuildFixtureInventory(DataSourceConfig source)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");
        var sourceId = source.Id;
        var region = string.IsNullOrWhiteSpace(source.Settings.Region) ? "sovereign-onprem" : source.Settings.Region.Trim();

        var platformEng = new PrincipalRecord("tfc:user:morgan.kelly", "Morgan Kelly (Cloud Platform Engineer)", "user", Email: "morgan.kelly@agency.gov.au");
        var orgAllWs = new PrincipalRecord("tfc:org:agency-au:all-workspaces", "TFE Organisation 'agency-au' All Workspaces (global-remote-state)", "group", MemberIds: [platformEng.Id], BroadScope: true);
        var infraTeam = new PrincipalRecord("tfc:team:agency-au:infra-readers", "TFE Team 'agency-au/infra-readers'", "group", MemberIds: [platformEng.Id], BroadScope: true);
        var secOps = new PrincipalRecord("tfc:team:agency-au:secops-ro", "TFE Scoped SecOps Auditors", "service-principal", BroadScope: false);

        var repoId = $"tfc:{sourceId}:sovereign-tfe";

        var globalGrants = new List<AccessGrant>
        {
            new("tfc-fix-global", orgAllWs.Id, orgAllWs.DisplayName, orgAllWs.Type, "read", "tfc-global-remote-state", repoId,
                "Workspace has global-remote-state=true exposing unmasked outputs across the entire TFE organisation", LinkScope: "organization"),
        };
        var broadGrants = new List<AccessGrant>
        {
            new("tfc-fix-broad", infraTeam.Id, infraTeam.DisplayName, infraTeam.Type, "read", "tfc-workspace-vars", repoId,
                "Non-sensitive workspace variables expose AWS and Cloudflare credentials to all infra-readers"),
        };
        var secGrants = new List<AccessGrant>
        {
            new("tfc-fix-sec", secOps.Id, secOps.DisplayName, secOps.Type, "read", "tfc-scoped-oidc", repoId,
                "Scoped SecOps workspace using Dynamic OIDC Provider Credentials with zero plaintext secrets"),
        };

        var repositories = new List<RepositoryRecord>
        {
            new(repoId, sourceId, ConnectorTypes.TerraformCloud, "Terraform Enterprise Sovereign Enclave (agency-au)",
                "https://tfe.internal.gov.au/app/agency-au", "terraform-enterprise", true, false, true,
                new Dictionary<string, string> { ["org"] = "agency-au", ["region"] = region },
                secGrants, Region: region, EncryptionDetails: "TLS 1.3 with sovereign Vault state encryption"),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: $"tfc:{sourceId}:ws-grants",
                CanonicalUri: "https://tfe.internal.gov.au/app/agency-au/workspaces/global-grants-state",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.TerraformCloud,
                RepositoryId: repoId,
                RepositoryName: repositories[0].Name,
                Name: "workspace-global-grants-state.env",
                Path: "/orgs/agency-au/workspaces/global-grants-state/workspace-global-grants-state.env",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["tfc:global:grants"]).Length,
                LastModifiedAt: now,
                Grants: globalGrants,
                OwnerDisplayName: "Terraform Org: agency-au",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "tfc:global:grants", ["region"] = region }),
            new(
                Id: $"tfc:{sourceId}:ws-payroll",
                CanonicalUri: "https://tfe.internal.gov.au/app/agency-au/workspaces/prod-payroll-infra",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.TerraformCloud,
                RepositoryId: repoId,
                RepositoryName: repositories[0].Name,
                Name: "workspace-prod-payroll-infra.env",
                Path: "/orgs/agency-au/workspaces/prod-payroll-infra/workspace-prod-payroll-infra.env",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["tfc:broad:payroll"]).Length,
                LastModifiedAt: now,
                Grants: broadGrants,
                OwnerDisplayName: "Terraform Org: agency-au",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "tfc:broad:payroll", ["region"] = region }),
            new(
                Id: $"tfc:{sourceId}:ws-billing",
                CanonicalUri: "https://tfe.internal.gov.au/app/agency-au/workspaces/billing-edge",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.TerraformCloud,
                RepositoryId: repoId,
                RepositoryName: repositories[0].Name,
                Name: "workspace-billing-edge.env",
                Path: "/orgs/agency-au/workspaces/billing-edge/workspace-billing-edge.env",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["tfc:broad:billing"]).Length,
                LastModifiedAt: now,
                Grants: broadGrants,
                OwnerDisplayName: "Terraform Org: agency-au",
                DeclaredLabel: PspfLevels.OfficialSensitive,
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "tfc:broad:billing", ["region"] = region }),
            new(
                Id: $"tfc:{sourceId}:ws-secops",
                CanonicalUri: "https://tfe.internal.gov.au/app/agency-au/workspaces/secops-oidc-vault",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.TerraformCloud,
                RepositoryId: repoId,
                RepositoryName: repositories[0].Name,
                Name: "workspace-secops-oidc-vault.env",
                Path: "/orgs/agency-au/workspaces/secops-oidc-vault/workspace-secops-oidc-vault.env",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["tfc:clean:secops"]).Length,
                LastModifiedAt: now,
                Grants: secGrants,
                OwnerDisplayName: "Terraform Org: agency-au",
                DeclaredLabel: PspfLevels.Official,
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "tfc:clean:secops", ["region"] = region }),
        };

        return new ConnectorInventory(
            ConnectorTypes.TerraformCloud,
            sourceId,
            "fixture",
            now,
            [platformEng, orgAllWs, infraTeam, secOps],
            repositories,
            assets,
            [
                "Terraform workspace 'global-grants-state' enables global-remote-state=true with unmasked DB credentials and citizen PII.",
            ]);
    }
}
