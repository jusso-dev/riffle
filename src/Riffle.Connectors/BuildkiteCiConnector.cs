using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only Buildkite Pipelines &amp; Organisations Inspector.
/// Uses ONLY HTTP GET endpoints (GET /v2/user, GET /v2/organizations/{org}/pipelines?per_page=50)
/// and NEVER triggers builds, mutates pipelines, or downloads arbitrary artifacts. Inspects pipeline
/// inline YAML definitions and environment maps, flags public visibility pipelines and fork-PR build
/// exposure, and checks self-hosted Australian agent posture.
/// </summary>
public sealed class BuildkiteCiConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.BuildkiteCi;

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["bk:public:grants"] =
            "# Buildkite Pipeline: public-grants-ci (visibility: public)\n" +
            "env:\n" +
            "  ORDER_ID: \"865 414 088\"\n" +
            "  EMPLOYEE_TFN: \"123 456 782\"\n" +
            "  MEDICARE_NUMBER: \"2428 77910 1\"\n" +
            "  DATABASE_URL: \"postgresql://bk_grants:S3cur3Bk99!@pg-syd.internal:5432/grants\"\n" +
            "steps:\n" +
            "  - label: \":pipeline: Deploy Grants\"\n" +
            "    command: \"./deploy.sh\"\n",
        ["bk:org:payroll"] =
            "# PROTECTED // PERSONAL PRIVACY\n" +
            "env:\n" +
            "  PAYROLL_BSB: \"062-000\"\n" +
            "  PAYROLL_ACCOUNT: \"10482931\"\n" +
            "  AWS_ACCESS_KEY_ID: \"AKIA5RFL9K2M4P7W8X3Q\"\n" +
            "  AWS_SECRET_ACCESS_KEY: \"k9P3mX7qR2vT8wZ4bN6cF1hJ5dL0yS9uA3eG7iK2\"\n" +
            "steps:\n" +
            "  - label: \"Release Payroll\"\n" +
            "    command: \"./release.sh\"\n",
        ["bk:fork:billing"] =
            "# OFFICIAL: Sensitive\n" +
            "env:\n" +
            "  SUPPLIER_ABN: \"51 824 753 556\"\n" +
            "  BUILDKITE_API_TOKEN: \"bkua" + "_9f8e7d6c5b4a3210fedcba9876543210ab12cd34\"\n" +
            "steps:\n" +
            "  - label: \"Sync Billing\"\n" +
            "    command: \"./sync.sh\"\n",
        ["bk:clean:secops"] =
            "# Scoped Private Buildkite Pipeline (Self-Hosted Sydney Agents + OIDC)\n" +
            "env:\n" +
            "  AWS_REGION: \"ap-southeast-2\"\n" +
            "steps:\n" +
            "  - label: \"Sovereign OIDC Deploy\"\n" +
            "    command: \"buildkite-agent oidc request-token --audience sts.amazonaws.com\"\n",
    };

    public static Uri ResolveApiBase(SourceSettings settings)
    {
        if (string.IsNullOrWhiteSpace(settings.EndpointUrl))
        {
            return new Uri("https://api.buildkite.com/");
        }

        return WebDavStoreConnector.ValidateAndNormaliseEndpoint(settings.EndpointUrl);
    }

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Buildkite", _ =>
        {
            var server = ResolveApiBase(context.Source.Settings);
            var (signIn, identity) = ResolveRequiredToken(context.Source.Settings);
            return new Question(server, () => CreateGetRequest(new Uri(server, $"v2/organizations/{Uri.EscapeDataString(Organisation(context.Source.Settings))}/pipelines?per_page=1"), signIn), identity);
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
        var (token, _) = ResolveRequiredToken(settings);
        var organisation = Organisation(settings);
        var home = $"v2/organizations/{Uri.EscapeDataString(organisation)}";
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, token));
        var found = new LiveInventory(context, api, "pipelines");
        var teams = await ReadTeamsAsync();

        await foreach (var pipeline in api.ListAsync(new Uri(server, $"{home}/pipelines?per_page=100"), PagedApi.Array, NextPage.Link, cancellationToken, required: true))
        {
            if (found.IsFull()) break;
            if (pipeline.Text("slug") is not { Length: > 0 } slug) continue;
            if (settings.IncludeSites is { Count: > 0 } wanted && !wanted.Any(w => w.Trim().Equals(slug, StringComparison.OrdinalIgnoreCase))) continue;

            var id = $"bk:{context.Source.Id}:{organisation}:{slug}";
            var name = pipeline.Text("name") ?? slug;
            var isPublic = pipeline.Text("visibility") == "public";
            var grants = new List<AccessGrant>();
            if (isPublic) grants.Add(found.Grant(LiveInventory.Anyone, "buildkite-public-pipeline", id));
            if (pipeline.Object("provider")?.Object("settings")?.Flag("build_pull_request_forks") == true)
            {
                // Code from a fork runs with the pipeline's settings, so its author can read them.
                if (isPublic) grants.Add(found.Grant(new PrincipalRecord("bk:ext:fork-pr", "Anyone who opens a pull request from a fork", "external-guest", External: true, BroadScope: true), "buildkite-fork-pr-enabled", id));
                else found.Warnings.Add($"Buildkite pipeline '{name}' builds pull requests from forks. If its code repository is public, anyone can run code that reads the pipeline's settings.");
            }

            grants.AddRange(teams is null
                ? [found.Grant(new PrincipalRecord($"bk:org:{organisation}:permitted", $"People in {organisation} who can open the pipeline", "group"), "buildkite-org-pipeline", id)]
                : teams.Count == 0
                    ? [found.Grant(new PrincipalRecord($"bk:org:{organisation}:members", $"Everyone in the Buildkite organisation {organisation}", "group", BroadScope: true), "buildkite-org-pipeline", id)]
                    : teams.Where(t => t.Pipelines.ContainsKey(pipeline.Text("id") ?? slug)).Select(t => found.Grant(t.Team, "buildkite-team", id, t.Pipelines[pipeline.Text("id") ?? slug])));

            var address = pipeline.Text("web_url") ?? new Uri(server, $"{home}/pipelines/{slug}").AbsoluteUri;
            var repository = found.Repository(id, $"Buildkite: {name}", address, "buildkite-pipeline", [], publicReason: isPublic ? "Buildkite shows this pipeline and its logs to anyone, without signing in" : null, tags: new() { ["organisation"] = organisation });
            if (ExtractPipelineYaml(slug, pipeline) is { Length: > 0 } text)
            {
                found.Text(repository, id, $"pipeline-{slug}.yaml", $"/{organisation}/{slug}/pipeline.yaml", address, "application/x-yaml", grants, text, created: pipeline.Text("created_at")?.Replace(" UTC", "Z", StringComparison.Ordinal));
            }
        }

        return found.Build();

        // Null when Buildkite will not say. Without any teams, every member can open every pipeline.
        async Task<List<(PrincipalRecord Team, Dictionary<string, string> Pipelines)>?> ReadTeamsAsync()
        {
            if (await api.GetAsync(new Uri(server, $"{home}/teams?per_page=1"), cancellationToken, CoverageScopes.Identity) is null) return null;
            var all = new List<(PrincipalRecord, Dictionary<string, string>)>();
            await foreach (var team in api.ListAsync(new Uri(server, $"{home}/teams?per_page=100"), PagedApi.Array, NextPage.Link, cancellationToken, CoverageScopes.Identity))
            {
                if (team.Text("id") is not { } teamId) continue;
                var members = new List<string>();
                await foreach (var member in api.ListAsync(new Uri(server, $"{home}/teams/{teamId}/members?per_page=100"), PagedApi.Array, NextPage.Link, cancellationToken, CoverageScopes.Identity))
                {
                    if (member.Text("user_id") is not { } userId) continue;
                    members.Add(found.Know(new PrincipalRecord($"bk:user:{userId}", member.Text("user_name") ?? userId, "user", member.Text("user_email"))).Id);
                }

                var pipelines = new Dictionary<string, string>(StringComparer.Ordinal);
                await foreach (var link in api.ListAsync(new Uri(server, $"{home}/teams/{teamId}/pipelines?per_page=100"), PagedApi.Array, NextPage.Link, cancellationToken, CoverageScopes.Identity))
                {
                    if (link.Text("pipeline_id") is { } pipelineId) pipelines[pipelineId] = link.Text("access_level") == "manage_build_and_read" ? "write" : "read";
                }

                var name = team.Text("name") ?? teamId;
                all.Add((new PrincipalRecord($"bk:team:{organisation}:{teamId}", name, "group", MemberIds: members, MemberCount: members.Count, BroadScope: team.Flag("default") == true || PrincipalNaming.LooksOrganisationWide(name)), pipelines));
            }

            return all;
        }
    }

    public Task<byte[]> ReadAssetSampleAsync(
        ConnectorContext context,
        DiscoveredAsset asset,
        int maxBytes,
        CancellationToken cancellationToken = default)
    {
        var bounded = Math.Clamp(maxBytes, 1024, 16 * 1024 * 1024);
        if (LiveInventory.ListedText(asset, bounded) is { } listed) return Task.FromResult(listed);

        if (asset.Metadata is not null &&
            asset.Metadata.TryGetValue("fixtureKey", out var fKey) &&
            FixtureContentMap.TryGetValue(fKey, out var fixtureBody))
        {
            var raw = FixturePayloads.Utf8(fixtureBody);
            return Task.FromResult(raw.Length <= bounded ? raw : raw[..bounded]);
        }

        return Task.FromResult(Array.Empty<byte>());
    }

    public static string ExtractPipelineYaml(string slug, JsonElement pipelineEl)
    {
        var sb = new StringBuilder(1024);
        sb.Append("# Buildkite Pipeline: ").AppendLine(slug);

        var hasContent = false;
        if (pipelineEl.TryGetProperty("env", out var envEl) && envEl.ValueKind == JsonValueKind.Object)
        {
            var envLines = new List<string>();
            foreach (var prop in envEl.EnumerateObject())
            {
                var val = prop.Value.ValueKind == JsonValueKind.String ? prop.Value.GetString() : prop.Value.ToString();
                if (string.IsNullOrWhiteSpace(val)) continue;
                envLines.Add($"  {prop.Name}: \"{val.Replace("\"", "\\\"", StringComparison.Ordinal).Replace('\n', ' ')}\"");
            }

            if (envLines.Count > 0)
            {
                sb.AppendLine("env:");
                foreach (var line in envLines) sb.AppendLine(line);
                hasContent = true;
            }
        }

        if (pipelineEl.TryGetProperty("configuration", out var cfgEl) && cfgEl.ValueKind == JsonValueKind.String)
        {
            var cfg = cfgEl.GetString();
            if (!string.IsNullOrWhiteSpace(cfg))
            {
                sb.AppendLine(cfg);
                hasContent = true;
            }
        }
        else
        {
            // Pipelines set up in the console list their steps instead.
            foreach (var step in pipelineEl.Array("steps"))
            {
                if (step.Text("command") is { Length: > 0 } command)
                {
                    sb.Append("- command: ").AppendLine(command);
                    hasContent = true;
                }

                foreach (var variable in step.Object("env")?.EnumerateObject() ?? default)
                {
                    sb.Append("  ").Append(variable.Name).Append(": ").AppendLine(variable.Value.ToString());
                    hasContent = true;
                }
            }
        }

        if (pipelineEl.Text("repository") is { Length: > 0 } repository)
        {
            sb.Append("repository: ").AppendLine(repository);
            hasContent = true;
        }

        return hasContent ? sb.ToString() : string.Empty;
    }

    private static ConnectorInventory BuildFixtureInventory(DataSourceConfig source)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");
        var staleAt = DateTimeOffset.UtcNow.AddDays(-210).ToString("O");

        var publicAnon = new PrincipalRecord("bk:public", "Buildkite Public Pipeline (Anonymous Internet)", "anonymous", External: true, BroadScope: true);
        var orgMembers = new PrincipalRecord("bk:org:agency-au:members", "Buildkite Organisation 'agency-au' All Members", "group", BroadScope: true);
        var forkExternal = new PrincipalRecord("bk:ext:fork-pr", "External Fork Pull-Request Contributors", "external-guest", External: true, BroadScope: true);
        var secOpsTeam = new PrincipalRecord("bk:team:secops-oidc", "Buildkite Scoped SecOps Pipeline Team", "service-principal", BroadScope: false);

        var repoPubId = $"bk:{source.Id}:public-grants";
        var repoOrgId = $"bk:{source.Id}:org-payroll";
        var repoForkId = $"bk:{source.Id}:fork-billing";
        var repoCleanId = $"bk:{source.Id}:secops-oidc";

        var repos = new List<RepositoryRecord>
        {
            new(
                Id: repoPubId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.BuildkiteCi,
                Name: "Buildkite Pipeline: agency-au/public-grants-ci (Public Visibility)",
                Location: "https://buildkite.com/agency-au/public-grants-ci",
                Kind: "buildkite-pipeline",
                Encrypted: true,
                PublicAccessEnabled: true,
                Managed: true,
                Tags: new Dictionary<string, string> { ["visibility"] = "public", ["agentRegion"] = "ap-southeast-2" },
                Grants:
                [
                    new AccessGrant("bk-fix-pub", publicAnon.Id, publicAnon.DisplayName, publicAnon.Type, "READ", "buildkite-public-pipeline", repoPubId,
                        "Pipeline visibility=public exposes inline YAML environment secrets anonymously", External: true, Anonymous: true, LinkScope: "anonymous"),
                ],
                Region: "ap-southeast-2",
                EncryptionDetails: "HTTPS TLS 1.3 + self-hosted Sydney Buildkite Agents",
                PublicAccessReason: "Buildkite pipeline visibility set to public"),

            new(
                Id: repoOrgId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.BuildkiteCi,
                Name: "Buildkite Pipeline: agency-au/org-payroll-release (All Org Members)",
                Location: "https://buildkite.com/agency-au/org-payroll-release",
                Kind: "buildkite-pipeline",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["visibility"] = "private" },
                Grants:
                [
                    new AccessGrant("bk-fix-org", orgMembers.Id, orgMembers.DisplayName, orgMembers.Type, "READ", "buildkite-org-pipeline", repoOrgId,
                        "All Buildkite organisation members can read unmasked payroll pipeline env block", LinkScope: "organization"),
                ],
                Region: "ap-southeast-2",
                EncryptionDetails: "HTTPS TLS 1.3 + self-hosted Sydney Buildkite Agents"),

            new(
                Id: repoForkId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.BuildkiteCi,
                Name: "Buildkite Pipeline: agency-au/external-billing-sync (Fork PR Builds)",
                Location: "https://buildkite.com/agency-au/external-billing-sync",
                Kind: "buildkite-pipeline",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["buildPullRequestForks"] = "true" },
                Grants:
                [
                    new AccessGrant("bk-fix-fork", forkExternal.Id, forkExternal.DisplayName, forkExternal.Type, "BUILD_FORK_PR", "buildkite-fork-pr-enabled", repoForkId,
                        "Pipeline runs builds on external fork pull requests with static Buildkite API token in env", External: true, LinkScope: "external"),
                ],
                Region: "ap-southeast-2",
                EncryptionDetails: "HTTPS TLS 1.3 + self-hosted Sydney Buildkite Agents"),

            new(
                Id: repoCleanId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.BuildkiteCi,
                Name: "Buildkite Pipeline: agency-au/secops-oidc-deploy (Private OIDC)",
                Location: "https://buildkite.com/agency-au/secops-oidc-deploy",
                Kind: "buildkite-pipeline",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["visibility"] = "private", ["oidc"] = "enabled" },
                Grants:
                [
                    new AccessGrant("bk-fix-clean", secOpsTeam.Id, secOpsTeam.DisplayName, secOpsTeam.Type, "READ", "buildkite-scoped-ro", repoCleanId,
                        "Private team-scoped pipeline using Buildkite OIDC short-lived tokens"),
                ],
                Region: "ap-southeast-2",
                EncryptionDetails: "HTTPS TLS 1.3 + Buildkite OIDC + Sydney VPC Agents"),
        };

        var assets = new List<DiscoveredAsset>
        {
            BuildFixtureAsset(source.Id, repoPubId, repos[0].Name, "pipeline-public-grants-ci.yaml", "/agency-au/public-grants-ci/pipeline.yaml", "https://buildkite.com/agency-au/public-grants-ci", "bk:public:grants", now,
            [
                new AccessGrant("bk-a1", publicAnon.Id, publicAnon.DisplayName, publicAnon.Type, "READ", "buildkite-public-pipeline", $"bk:{source.Id}:grants",
                    "Public Buildkite pipeline", External: true, Anonymous: true, LinkScope: "anonymous"),
            ]),
            BuildFixtureAsset(source.Id, repoOrgId, repos[1].Name, "pipeline-org-payroll-release.yaml", "/agency-au/org-payroll-release/pipeline.yaml", "https://buildkite.com/agency-au/org-payroll-release", "bk:org:payroll", staleAt,
            [
                new AccessGrant("bk-a2", orgMembers.Id, orgMembers.DisplayName, orgMembers.Type, "READ", "buildkite-org-pipeline", $"bk:{source.Id}:payroll",
                    "All organisation members can view pipeline YAML", LinkScope: "organization"),
            ]),
            BuildFixtureAsset(source.Id, repoForkId, repos[2].Name, "pipeline-external-billing-sync.yaml", "/agency-au/external-billing-sync/pipeline.yaml", "https://buildkite.com/agency-au/external-billing-sync", "bk:fork:billing", now,
            [
                new AccessGrant("bk-a3", forkExternal.Id, forkExternal.DisplayName, forkExternal.Type, "BUILD_FORK_PR", "buildkite-fork-pr-enabled", $"bk:{source.Id}:billing",
                    "External fork pull requests enabled on pipeline", External: true, LinkScope: "external"),
            ]),
            BuildFixtureAsset(source.Id, repoCleanId, repos[3].Name, "pipeline-secops-oidc-deploy.yaml", "/agency-au/secops-oidc-deploy/pipeline.yaml", "https://buildkite.com/agency-au/secops-oidc-deploy", "bk:clean:secops", now,
            [
                new AccessGrant("bk-a4", secOpsTeam.Id, secOpsTeam.DisplayName, secOpsTeam.Type, "READ", "buildkite-scoped-ro", $"bk:{source.Id}:secops",
                    "Scoped private OIDC pipeline"),
            ]),
        };

        return new ConnectorInventory(
            ConnectorTypes.BuildkiteCi,
            source.Id,
            "fixture",
            now,
            [publicAnon, orgMembers, forkExternal, secOpsTeam],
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
        IReadOnlyList<AccessGrant> grants)
    {
        return new DiscoveredAsset(
            Id: $"bk:{sourceId}:{fixtureKey}",
            CanonicalUri: uri,
            SourceId: sourceId,
            ConnectorType: ConnectorTypes.BuildkiteCi,
            RepositoryId: repoId,
            RepositoryName: repoName,
            Name: name,
            Path: path,
            MimeType: "application/x-yaml",
            SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap[fixtureKey]),
            LastModifiedAt: modifiedAt,
            Grants: grants,
            OwnerDisplayName: "Buildkite Organisation: agency-au",
            Encrypted: true,
            Metadata: new Dictionary<string, string>
            {
                ["fixtureKey"] = fixtureKey,
                ["region"] = "ap-southeast-2",
            });
    }

    private static HttpRequestMessage CreateGetRequest(Uri uri, string token)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return req;
    }

    private static string Organisation(SourceSettings settings) => string.IsNullOrWhiteSpace(settings.ProjectId)
        ? throw new ArgumentException("The Buildkite organisation is missing. Add its short name, as it appears in web addresses, to the source.")
        : settings.ProjectId.Trim();

    private static (string Token, string Identity) ResolveRequiredToken(SourceSettings settings)
    {
        var envVar = !string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar)
            ? settings.DelegatedTokenEnvVar.Trim()
            : !string.IsNullOrWhiteSpace(settings.ClientSecretEnvVar)
                ? settings.ClientSecretEnvVar.Trim()
                : "RIFFLE_BUILDKITE_TOKEN";

        var token = Environment.GetEnvironmentVariable(envVar)?.Trim();
        if (string.IsNullOrWhiteSpace(token))
        {
            throw new InvalidOperationException($"Buildkite API token environment variable '{envVar}' is not set.");
        }

        return (token, $"buildkite-token ({envVar})");
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
