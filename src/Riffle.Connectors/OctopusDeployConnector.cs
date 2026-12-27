using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only Octopus Deploy Inspector.
/// Uses ONLY HTTP GET endpoints (GET /api, GET /api/spaces/all, GET /api/{spaceId}/teams/all,
/// GET /api/{spaceId}/libraryvariablesets/all, GET /api/{spaceId}/projects/all, and
/// GET /api/{spaceId}/variables/{variableSetId}). Inspects ONLY non-sensitive (IsSensitive=false)
/// plaintext variables where credentials or Australian PII were left unmasked, NEVER modifying
/// releases, deployments, or encrypted secret variables.
/// </summary>
public sealed class OctopusDeployConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.OctopusDeploy;


    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["octo:guest:grants"] =
            "# Octopus Library Variable Set: Shared-Grants-Config (Guest login enabled)\n" +
            "ORDER_ID=865 414 088\n" +
            "DEFAULT_TFN=123 456 782\n" +
            "MEDICARE_SAMPLE=2428 77910 1\n" +
            "GRANTS_DB_URL=postgresql://octo_grants:S3cur3Octo99!@pg-syd.internal:5432/grants\n",
        ["octo:broad:payroll"] =
            "# PROTECTED // PERSONAL PRIVACY\n" +
            "PAYROLL_BSB=062-000\n" +
            "PAYROLL_ACCOUNT=10482931\n" +
            "AWS_ACCESS_KEY_ID=AKIA5RFL9K2M4P7W8X3Q\n" +
            "AWS_SECRET_ACCESS_KEY=k9P3mX7qR2vT8wZ4bN6cF1hJ5dL0yS9uA3eG7iK2\n",
        ["octo:ext:billing"] =
            "# OFFICIAL: Sensitive\n" +
            "SUPPLIER_ABN=51 824 753 556\n" +
            "CLOUDFLARE_API_TOKEN=aB3dE6gH9jK2mN5pQ8rS1tU4vW7xY0zA3cF6hJ9k\n",
        ["octo:clean:secops"] =
            "# Scoped SecOps Space (All secrets IsSensitive=true, AWS OIDC Account enabled)\n" +
            "OCTOPUS_AUTH_MODE=OIDC\n" +
            "AWS_REGION=ap-southeast-2\n",
    };

    public static Uri ResolveApiBase(SourceSettings settings) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(settings.EndpointUrl);

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Octopus Deploy", _ =>
        {
            var server = ResolveApiBase(context.Source.Settings);
            var (signIn, identity) = ResolveOptionalApiKey(context.Source.Settings);
            return new Question(server, () => CreateGetRequest(new Uri(server, "api/spaces/all"), signIn), identity, NoSignIn: signIn is null);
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
        var (apiKey, _) = ResolveOptionalApiKey(settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, apiKey ?? GuestKey));
        var guest = new PagedApi(client, context, static uri => CreateGetRequest(uri, GuestKey));
        var found = new LiveInventory(context, api, "variable sets and deployment steps");
        var guestIsOn = await guest.GetAsync(new Uri(server, "api/users/me"), cancellationToken, CoverageRecorder.NotCounted) is not null;
        var roles = await ReadRolesAsync();

        await foreach (var space in api.ListAsync(new Uri(server, "api/spaces/all"), PagedApi.Array, NextPage.None, cancellationToken, required: true))
        {
            if (found.IsFull()) break;
            if (space.Text("Id") is not { Length: > 0 } spaceId) continue;
            var spaceName = space.Text("Name") ?? spaceId;
            if (settings.ProjectId?.Trim() is { Length: > 0 } wanted && !wanted.Equals(spaceId, StringComparison.OrdinalIgnoreCase) && !wanted.Equals(spaceName, StringComparison.OrdinalIgnoreCase)) continue;

            var home = $"api/{Uri.EscapeDataString(spaceId)}";
            var repository = found.Repository(
                $"octo:{context.Source.Id}:{spaceId}", $"Octopus: {spaceName}", $"{new Uri(server, "app").AbsoluteUri}#/{spaceId}", "octopus-space", [], encrypted: server.Scheme == Uri.UriSchemeHttps, tags: new() { ["host"] = server.Host });

            await foreach (var set in ListAsync($"{home}/libraryvariablesets/all"))
            {
                // Shared scripts are kept in the same way, with their text in a variable.
                if (set.Text("VariableSetId") is { } id && IsWanted(set)) await AddAsync(set.Text("Name") ?? id, "library", id, $"{home}/variables/{Uri.EscapeDataString(id)}", "LibraryVariableSetView", null, null);
            }

            await foreach (var project in ListAsync($"{home}/projects/all"))
            {
                if (!IsWanted(project) || project.Text("Id") is not { } projectId) continue;
                var name = project.Text("Name") ?? projectId;
                if (project.Text("VariableSetId") is { } id) await AddAsync(name, "project", id, $"{home}/variables/{Uri.EscapeDataString(id)}", "VariableView", projectId, project.Text("ProjectGroupId"));
                if (project.Text("DeploymentProcessId") is { } steps) await AddAsync(name, "steps", steps, $"{home}/deploymentprocesses/{Uri.EscapeDataString(steps)}", "ProcessView", projectId, project.Text("ProjectGroupId"));
                else if (project.Object("PersistenceSettings")?.Text("Type") == "VersionControlled") found.Warnings.Add($"Octopus project '{name}' keeps its deployment steps in Git. Add that Git repository as a source to scan them.");
            }

            async Task AddAsync(string name, string kind, string id, string path, string permission, string? project, string? projectGroup)
            {
                if (found.IsFull()) return;
                var assetId = $"octo:{context.Source.Id}:{spaceId}:{id}";
                var isOpen = guestIsOn && await guest.GetAsync(new Uri(server, path), cancellationToken, CoverageRecorder.NotCounted) is not null;
                List<AccessGrant> grants = isOpen ? [found.Grant(LiveInventory.Anyone, "octopus-guest-login", assetId)] : [];
                grants.AddRange(roles is null
                    ? [found.Grant(new PrincipalRecord("octo:permitted", "People who Octopus lets read this", "group"), "octopus-permission", assetId)]
                    : roles.Where(r => r.Covers(spaceId, permission, project, projectGroup)).Select(static r => r.Team).Distinct().Select(team => found.Grant(team, "octopus-team", assetId)));
                var file = kind == "steps" ? $"{name}-steps.txt" : $"{kind}-{name}-vars.env";
                found.Item(repository, assetId, file, $"/{spaceName}/{kind}/{file}", new Uri(server, path).AbsoluteUri, "text/plain", grants, new() { ["path"] = path, ["kind"] = kind, ["name"] = name });
            }
        }

        return found.Build();

        IAsyncEnumerable<JsonElement> ListAsync(string path, string scope = CoverageScopes.Inventory) => api.ListAsync(
            new Uri(server, path), static root => root.ValueKind == JsonValueKind.Array ? root.EnumerateArray() : root.Array("Items"), NextPage.Address(static root => root.Object("Links")?.Text("Page.Next")), cancellationToken, scope);

        bool IsWanted(JsonElement item) => settings.IncludeSites is not { Count: > 0 } wanted || wanted.Any(w => w.Trim().Equals(item.Text("Name"), StringComparison.OrdinalIgnoreCase));

        // A team is given a role in a space, sometimes for only some projects. Null when Octopus will not say.
        async Task<List<TeamRole>?> ReadRolesAsync()
        {
            if (await api.GetAsync(new Uri(server, "api/userroles/all"), cancellationToken, CoverageScopes.Identity) is not { } answer) return null;
            var permissions = PagedApi.Array(answer).ToDictionary(static r => r.Text("Id") ?? string.Empty, static r => (IReadOnlyList<string>)[.. r.Strings("GrantedSpacePermissions"), .. r.Strings("GrantedSystemPermissions")], StringComparer.Ordinal);
            await foreach (var user in ListAsync("api/users?take=1000", CoverageScopes.Identity))
            {
                if (user.Text("Id") is { } id && user.Flag("IsActive") != false) found.Know(new PrincipalRecord($"octo:user:{id}", user.Text("DisplayName") ?? user.Text("Username") ?? id, user.Flag("IsService") == true ? "service-principal" : "user", user.Text("EmailAddress")));
            }

            var teams = new Dictionary<string, PrincipalRecord>(StringComparer.Ordinal);
            await foreach (var team in ListAsync("api/teams?spaces=all&includeSystem=true&take=1000", CoverageScopes.Identity))
            {
                if (team.Text("Id") is not { } id) continue;
                var name = team.Text("Name") ?? id;

                // Members who come through a group elsewhere, such as Active Directory, are not counted by Octopus.
                var members = team.Strings("MemberUserIds").Select(static m => $"octo:user:{m}").ToList();
                var isEveryone = id == "teams-everyone" || PrincipalNaming.LooksOrganisationWide(name);
                teams[id] = new PrincipalRecord($"octo:team:{id}", $"{name} (Octopus team)", "group", MemberIds: members, MemberCount: isEveryone || team.Array("ExternalSecurityGroups").Any() ? null : members.Count, BroadScope: isEveryone);
            }

            var all = new List<TeamRole>();
            await foreach (var given in ListAsync("api/scopeduserroles?spaces=all&includeSystem=true&take=1000", CoverageScopes.Identity))
            {
                if (given.Text("TeamId") is { } team && teams.TryGetValue(team, out var who) && permissions.TryGetValue(given.Text("UserRoleId") ?? string.Empty, out var allowed))
                {
                    all.Add(new TeamRole(who, given.Text("SpaceId"), allowed, given.Strings("ProjectIds"), given.Strings("ProjectGroupIds")));
                }
            }

            return all;
        }
    }

    /// <summary>The key every Octopus server accepts when guest access is on, so it proves that anyone can look.</summary>
    private const string GuestKey = "API-GUEST";

    private sealed record TeamRole(PrincipalRecord Team, string? Space, IReadOnlyList<string> Permissions, List<string> Projects, List<string> ProjectGroups)
    {
        public bool Covers(string space, string permission, string? project, string? projectGroup)
        {
            if (Permissions.Contains("AdministerSystem")) return true;
            if (Space != space || !Permissions.Any(p => p == permission || p == $"{permission}Unscoped")) return false;
            var isLimited = Projects.Count > 0 || ProjectGroups.Count > 0;
            return !isLimited || project is null || Projects.Contains(project) || (projectGroup is not null && ProjectGroups.Contains(projectGroup));
        }
    }

    public async Task<byte[]> ReadAssetSampleAsync(
        ConnectorContext context,
        DiscoveredAsset asset,
        int maxBytes,
        CancellationToken cancellationToken = default)
    {
        var bounded = Math.Clamp(maxBytes, 1024, 16 * 1024 * 1024);
        if (asset.Metadata is null) return [];
        if (asset.Metadata.TryGetValue("fixtureKey", out var fKey) && FixtureContentMap.TryGetValue(fKey, out var fixtureBody)) return LiveInventory.Cut(FixturePayloads.Utf8(fixtureBody), bounded);
        if (!asset.Metadata.TryGetValue("path", out var path)) return [];

        var server = ResolveApiBase(context.Source.Settings);
        var (apiKey, _) = ResolveOptionalApiKey(context.Source.Settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, apiKey ?? GuestKey));
        if (await api.GetAsync(new Uri(server, path), cancellationToken, CoverageScopes.Content) is not { } answer) return [];
        var kind = asset.Metadata["kind"];
        var text = kind == "steps" ? DescribeSteps(answer) : FlattenNonSensitiveVariablesToEnv(kind, asset.Metadata["name"], answer.GetRawText());
        return LiveInventory.Cut(Encoding.UTF8.GetBytes(text), bounded);
    }

    /// <summary>Writes out every setting of every step. Scripts are settings too.</summary>
    private static string DescribeSteps(JsonElement process)
    {
        var text = new StringBuilder();
        foreach (var step in process.Array("Steps"))
        {
            foreach (var action in step.Array("Actions"))
            {
                text.Append("# ").AppendLine(action.Text("Name") ?? step.Text("Name"));

                // A sensitive setting is an object that only says it has a value.
                foreach (var setting in action.Object("Properties")?.EnumerateObject() ?? default)
                {
                    if (setting.Value.ValueKind == JsonValueKind.String) text.Append(setting.Name).Append(": ").AppendLine(setting.Value.GetString());
                }
            }
        }

        return text.ToString();
    }

    public static string FlattenNonSensitiveVariablesToEnv(string kind, string setName, string variableSetJson)
    {
        try
        {
            using var doc = JsonDocument.Parse(variableSetJson);
            if (!doc.RootElement.TryGetProperty("Variables", out var varsEl) || varsEl.ValueKind != JsonValueKind.Array)
            {
                return string.Empty;
            }

            var sb = new StringBuilder(1024);
            sb.Append("# Octopus ").Append(kind).Append(": ").AppendLine(setName);
            var added = 0;

            foreach (var v in varsEl.EnumerateArray())
            {
                // Skip properly encrypted Octopus Sensitive variables cleanly.
                if (v.TryGetProperty("IsSensitive", out var sensEl) && sensEl.ValueKind == JsonValueKind.True)
                {
                    continue;
                }

                var vName = v.TryGetProperty("Name", out var nEl) && nEl.ValueKind == JsonValueKind.String ? nEl.GetString()?.Trim() : null;
                var vVal = v.TryGetProperty("Value", out var valEl) && valEl.ValueKind == JsonValueKind.String ? valEl.GetString() : null;
                if (string.IsNullOrWhiteSpace(vName) || string.IsNullOrWhiteSpace(vVal)) continue;

                // Skip Octostache variable references such as #{Octopus.Action...} or #{Vault.Secret}.
                if (vVal.Trim().StartsWith("#{", StringComparison.Ordinal) && vVal.Trim().EndsWith('}'))
                {
                    continue;
                }

                var cleanKey = vName.Replace('.', '_').Replace(':', '_').Replace(' ', '_');
                var cleanVal = vVal.Replace("\r\n", " ", StringComparison.Ordinal).Replace('\n', ' ').Replace('\r', ' ');
                sb.Append(cleanKey).Append('=').AppendLine(cleanVal);
                added++;
            }

            return added > 0 ? sb.ToString() : string.Empty;
        }
        catch (JsonException)
        {
            return string.Empty;
        }
    }

    private static ConnectorInventory BuildFixtureInventory(DataSourceConfig source)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");
        var staleAt = DateTimeOffset.UtcNow.AddDays(-240).ToString("O");

        var guestPrincipal = new PrincipalRecord("octo:guest", "Octopus Deploy Guest Account (Anonymous)", "anonymous", External: true, BroadScope: true);
        var everyoneTeam = new PrincipalRecord("octo:team:everyone", "Octopus Deploy 'Everyone' Team (All Users)", "group", BroadScope: true);
        var vendorTeam = new PrincipalRecord("octo:team:ext-release", "External Managed Release Vendor (vendor@partner.example.com)", "external-guest", Email: "vendor@partner.example.com", External: true);
        var secOpsTeam = new PrincipalRecord("octo:team:secops-ro", "Octopus Scoped SecOps Space Team", "service-principal", BroadScope: false);

        var repoGuestId = $"octo:{source.Id}:Spaces-1-guest";
        var repoPayrollId = $"octo:{source.Id}:Spaces-1-default";
        var repoBillingId = $"octo:{source.Id}:Spaces-2-billing";
        var repoSecOpsId = $"octo:{source.Id}:Spaces-3-secops";

        var repos = new List<RepositoryRecord>
        {
            new(
                Id: repoGuestId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.OctopusDeploy,
                Name: "Octopus Space: Default (Guest Login & Plaintext HTTP)",
                Location: "http://octopus-legacy.agency.internal/app#/Spaces-1",
                Kind: "octopus-space",
                Encrypted: false,
                PublicAccessEnabled: true,
                Managed: false,
                Tags: new Dictionary<string, string> { ["spaceId"] = "Spaces-1", ["guestLogin"] = "true" },
                Grants:
                [
                    new AccessGrant("octo-fix-guest", guestPrincipal.Id, guestPrincipal.DisplayName, guestPrincipal.Type, "VariableViewUnscoped", "octopus-guest-login", repoGuestId,
                        "Octopus Deploy Guest login enabled on plaintext HTTP listener", External: true, Anonymous: true, LinkScope: "anonymous"),
                ],
                Region: "sovereign-onprem",
                EncryptionDetails: "Plaintext HTTP port 80 without TLS termination",
                PublicAccessReason: "Octopus Deploy guestLoginEnabled=true permits unauthenticated variable reads"),

            new(
                Id: repoPayrollId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.OctopusDeploy,
                Name: "Octopus Space: Payroll Releases (Everyone Team Broad Scope)",
                Location: "https://octopus.agency.internal/app#/Spaces-1",
                Kind: "octopus-space",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["spaceId"] = "Spaces-1" },
                Grants:
                [
                    new AccessGrant("octo-fix-everyone", everyoneTeam.Id, everyoneTeam.DisplayName, everyoneTeam.Type, "VariableView", "octopus-everyone-team", repoPayrollId,
                        "Broad 'Everyone' team granted VariableView across Payroll deployment project", LinkScope: "organization"),
                ],
                Region: "sovereign-onprem",
                EncryptionDetails: "HTTPS TLS 1.3 + SQL Server TDE"),

            new(
                Id: repoBillingId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.OctopusDeploy,
                Name: "Octopus Space: Billing Integrations (External Release Team)",
                Location: "https://octopus.agency.internal/app#/Spaces-2",
                Kind: "octopus-space",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["spaceId"] = "Spaces-2" },
                Grants:
                [
                    new AccessGrant("octo-fix-ext", vendorTeam.Id, vendorTeam.DisplayName, vendorTeam.Type, "VariableView", "octopus-external-team", repoBillingId,
                        "External contractor team granted read access to unmasked billing project variables", External: true, LinkScope: "external"),
                ],
                Region: "sovereign-onprem",
                EncryptionDetails: "HTTPS TLS 1.3"),

            new(
                Id: repoSecOpsId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.OctopusDeploy,
                Name: "Octopus Space: Sovereign SecOps (OIDC & Sensitive Masked)",
                Location: "https://octopus.agency.internal/app#/Spaces-3",
                Kind: "octopus-space",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["spaceId"] = "Spaces-3", ["oidc"] = "enabled" },
                Grants:
                [
                    new AccessGrant("octo-fix-ro", secOpsTeam.Id, secOpsTeam.DisplayName, secOpsTeam.Type, "VariableView", "octopus-scoped-ro", repoSecOpsId,
                        "Scoped SecOps Space with OIDC workload accounts and IsSensitive=true secrets"),
                ],
                Region: "sovereign-onprem",
                EncryptionDetails: "HTTPS TLS 1.3 + AES-256 Octopus Master Key"),
        };

        var assets = new List<DiscoveredAsset>
        {
            BuildFixtureAsset(source.Id, repoGuestId, repos[0].Name, "library-shared-grants-vars.env", "/Spaces-1/library/library-shared-grants-vars.env", "http://octopus-legacy.agency.internal/api/Spaces-1/variables/variableset-LibraryVariableSets-1", "octo:guest:grants", now, encrypted: false,
            [
                new AccessGrant("octo-a1", guestPrincipal.Id, guestPrincipal.DisplayName, guestPrincipal.Type, "VariableViewUnscoped", "octopus-guest-login", $"octo:{source.Id}:grants",
                    "Guest account readable plaintext Library Variable Set", External: true, Anonymous: true, LinkScope: "anonymous"),
            ]),
            BuildFixtureAsset(source.Id, repoPayrollId, repos[1].Name, "project-payroll-deploy-vars.env", "/Spaces-1/project/project-payroll-deploy-vars.env", "https://octopus.agency.internal/api/Spaces-1/variables/variableset-Projects-12", "octo:broad:payroll", staleAt, encrypted: true,
            [
                new AccessGrant("octo-a2", everyoneTeam.Id, everyoneTeam.DisplayName, everyoneTeam.Type, "VariableView", "octopus-everyone-team", $"octo:{source.Id}:payroll",
                    "Broad 'Everyone' team granted VariableView", LinkScope: "organization"),
            ]),
            BuildFixtureAsset(source.Id, repoBillingId, repos[2].Name, "project-billing-release-vars.env", "/Spaces-2/project/project-billing-release-vars.env", "https://octopus.agency.internal/api/Spaces-2/variables/variableset-Projects-29", "octo:ext:billing", now, encrypted: true,
            [
                new AccessGrant("octo-a3", vendorTeam.Id, vendorTeam.DisplayName, vendorTeam.Type, "VariableView", "octopus-external-team", $"octo:{source.Id}:billing",
                    "External vendor team granted VariableView", External: true, LinkScope: "external"),
            ]),
            BuildFixtureAsset(source.Id, repoSecOpsId, repos[3].Name, "library-secops-oidc-vars.env", "/Spaces-3/library/library-secops-oidc-vars.env", "https://octopus.agency.internal/api/Spaces-3/variables/variableset-LibraryVariableSets-8", "octo:clean:secops", now, encrypted: true,
            [
                new AccessGrant("octo-a4", secOpsTeam.Id, secOpsTeam.DisplayName, secOpsTeam.Type, "VariableView", "octopus-scoped-ro", $"octo:{source.Id}:secops",
                    "Scoped SecOps OIDC variable set"),
            ]),
        };

        return new ConnectorInventory(
            ConnectorTypes.OctopusDeploy,
            source.Id,
            "fixture",
            now,
            [guestPrincipal, everyoneTeam, vendorTeam, secOpsTeam],
            repos,
            assets,
            []);
    }

    private static DiscoveredAsset BuildFixtureAsset(
        string sourceId,
        string repoId,
        string repoName,
        string name,
        string path,
        string uri,
        string fixtureKey,
        string modifiedAt,
        bool encrypted,
        IReadOnlyList<AccessGrant> grants)
    {
        return new DiscoveredAsset(
            Id: $"octo:{sourceId}:{fixtureKey}",
            CanonicalUri: uri,
            SourceId: sourceId,
            ConnectorType: ConnectorTypes.OctopusDeploy,
            RepositoryId: repoId,
            RepositoryName: repoName,
            Name: name,
            Path: path,
            MimeType: "text/plain",
            SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap[fixtureKey]),
            LastModifiedAt: modifiedAt,
            Grants: grants,
            OwnerDisplayName: "Octopus Deploy Space",
            Encrypted: encrypted,
            Metadata: new Dictionary<string, string>
            {
                ["fixtureKey"] = fixtureKey,
                ["region"] = "sovereign-onprem",
            });
    }

    private static HttpRequestMessage CreateGetRequest(Uri uri, string? apiKey)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        if (!string.IsNullOrWhiteSpace(apiKey))
        {
            req.Headers.TryAddWithoutValidation("X-Octopus-ApiKey", apiKey);
        }

        return req;
    }

    private static (string? ApiKey, string Identity) ResolveOptionalApiKey(SourceSettings settings)
    {
        var envVar = !string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar)
            ? settings.DelegatedTokenEnvVar.Trim()
            : !string.IsNullOrWhiteSpace(settings.ClientSecretEnvVar)
                ? settings.ClientSecretEnvVar.Trim()
                : "RIFFLE_OCTOPUS_API_KEY";

        var token = Environment.GetEnvironmentVariable(envVar)?.Trim();
        if (string.IsNullOrWhiteSpace(token) && !string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar)) throw new InvalidOperationException($"Octopus API key environment variable '{envVar}' is not set.");
        return string.IsNullOrWhiteSpace(token)
            ? (null, "octopus-guest-probe")
            : (token, $"octopus-apikey ({envVar})");
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
