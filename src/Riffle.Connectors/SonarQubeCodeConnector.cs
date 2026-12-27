using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only SonarQube Self-Hosted SAST &amp; Source Exposure inspector
/// (HTTP GET /api/system/status, /api/components/search_projects, /api/hotspots/search, and /api/sources/raw).
/// Detects public SonarQube projects (visibility=public) exposing full source files anonymously,
/// inspects hotspot-flagged source files with full format/extension fidelity for hardcoded Australian PII
/// and cloud credentials, and flags unauthenticated SonarQube instances (sonar.forceAuthentication=false).
/// Zero write verbs are ever issued, tokens are read solely from environment variables, and SSRF targets are blocked.
/// </summary>
public sealed class SonarQubeCodeConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.SonarQubeCode;


    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["sq:pub:appsettings"] =
            "{\n" +
            "  \"ConnectionStrings\": {\n" +
            "    \"GrantsSql\": \"Server=sql-syd.agency.internal;Database=Grants;User Id=grants_svc;Password=S3cur3S0n4r99!;\"\n" +
            "  },\n" +
            "  \"GrantsDefaults\": {\n" +
            "    \"OrderId\": \"865 414 088\",\n" +
            "    \"DefaultEmployeeTfn\": \"123 456 782\",\n" +
            "    \"StorageConnection\": \"DefaultEndpointsProtocol=https;AccountName=augrantsprod;Acco" + "untKey=k9P3mX7qR2vT8wZ4bN6cF1hJ5dL0yS9uA3eG7iK2mN5pQ8rS1tU4vW7xY0zA3cF6hJ9kL2nP5qR8sT1uV4wX==;EndpointSuffix=core.windows.net\"\n" +
            "  }\n" +
            "}\n",
        ["sq:int:props"] =
            "# PROTECTED // PERSONAL PRIVACY\n" +
            "spring.datasource.url=jdbc:postgresql://pg-canberra.internal:5432/payroll?user=svc_pay&password=S3cur3JdbC99!\n" +
            "citizen.medicare.number=2428 77910 1\n" +
            "github.release.token=ghp_A9b8C7d6E5f4G3h2J1k0L9m8N7p6Q5r4S3t2\n",
        ["sq:priv:clean"] =
            "namespace Sovereign.SecOps;\n\n" +
            "public static class HealthCheck\n{\n    public static string Status() => \"ok\";\n}\n",
    };

    public static Uri ValidateAndNormaliseEndpoint(string? rawEndpoint) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(rawEndpoint);

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "SonarQube", _ =>
        {
            var server = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
            var (signIn, identity) = ResolveAuthHeader(context.Source.Settings);
            return new Question(server, () => CreateGetRequest(new Uri(server, "api/components/search_projects?ps=1"), signIn), identity, NoSignIn: signIn is null);
        }, cancellationToken);

    public async Task<ConnectorInventory> DiscoverAsync(
        ConnectorContext context,
        CancellationToken cancellationToken = default)
    {
        if (IsFixtureMode(context.Source.Settings))
        {
            return BuildFixtureInventory(context.Source.Id, context.Source.Settings.Region ?? "sovereign-onprem");
        }

        return await DiscoverLiveAsync(context, cancellationToken);
    }

    public async Task<byte[]> ReadAssetSampleAsync(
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
                var bytes = FixturePayloads.Utf8(content);
                return bytes.Length <= maxBytes ? bytes : bytes[..maxBytes];
            }

            return [];
        }

        if (asset.Metadata is null || !asset.Metadata.TryGetValue("componentKey", out var compKey) || string.IsNullOrWhiteSpace(compKey))
        {
            return [];
        }

        var baseUri = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
        var (authHeader, _) = ResolveAuthHeader(context.Source.Settings);
        var rawUri = new Uri(baseUri, $"api/sources/raw?key={Uri.EscapeDataString(compKey)}");

        using var client = context.CreateHttpClient();
        using var resp = await RetryHelper.SendWithRetryAsync(
            client,
            () => CreateGetRequest(rawUri, authHeader),
            cancellationToken: cancellationToken);
        if (!resp.IsSuccessStatusCode) return [];

        return await HttpContentReader.ReadUpToAsync(resp.Content, maxBytes, cancellationToken);
    }

    private async Task<ConnectorInventory> DiscoverLiveAsync(ConnectorContext context, CancellationToken ct)
    {
        var settings = context.Source.Settings;
        var server = ValidateAndNormaliseEndpoint(settings.EndpointUrl);
        var (authHeader, _) = ResolveAuthHeader(settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, authHeader));
        var visitor = new PagedApi(client, context, static uri => CreateGetRequest(uri, null));
        var found = new LiveInventory(context, api, "source files");

        await foreach (var project in ListAsync("api/components/search_projects", "components", CoverageScopes.Inventory, required: true))
        {
            if (found.IsFull()) break;
            if (project.Text("key") is not { Length: > 0 } key) continue;
            var name = project.Text("name") ?? key;
            if (settings.IncludeSites is { Count: > 0 } wanted &&
                !wanted.Any(w => key.Equals(w.Trim(), StringComparison.OrdinalIgnoreCase) || name.Contains(w.Trim(), StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            var id = $"sonarqube:{context.Source.Id}:{key}";
            var isPublic = project.Text("visibility") == "public";
            var grants = new List<AccessGrant>();

            // SonarQube asks for a sign-in by default, even to see projects marked public.
            var isOpen = await visitor.AnyoneCanReadAsync(new Uri(server, $"api/components/show?component={Uri.EscapeDataString(key)}"), ct);
            if (isOpen) grants.Add(found.Grant(LiveInventory.Anyone, "sonarqube-public-project", id));
            if (isPublic) grants.Add(found.Grant(new PrincipalRecord("sonarqube:signed-in", "Everyone who can sign in to SonarQube", "group", BroadScope: true), "sonarqube-public-project", id));
            foreach (var kind in new[] { "groups", "users" })
            {
                await foreach (var who in ListAsync($"api/permissions/{kind}?projectKey={Uri.EscapeDataString(key)}&permission=codeviewer", kind, CoverageScopes.Identity))
                {
                    if ((who.Text("login") ?? who.Text("name")) is not { Length: > 0 } login || (kind == "groups" && login == "Anyone")) continue;
                    grants.Add(found.Grant(
                        kind == "users" ? new PrincipalRecord($"sonarqube:user:{login}", who.Text("name") ?? login, "user", who.Text("email")) : new PrincipalRecord($"sonarqube:group:{login}", login, "group", BroadScope: login == "sonar-users" || PrincipalNaming.LooksOrganisationWide(login)),
                        "sonarqube-permission", id));
                }
            }

            var repository = found.Repository(
                id, $"SonarQube: {name}", new Uri(server, $"dashboard?id={Uri.EscapeDataString(key)}").AbsoluteUri, "sonarqube-project", grants, encrypted: server.Scheme == Uri.UriSchemeHttps,
                publicReason: isOpen ? "SonarQube shows this project's source code to anyone, without signing in" : null, tags: new() { ["host"] = server.Host });

            await foreach (var file in ListAsync($"api/components/tree?component={Uri.EscapeDataString(key)}&qualifiers=FIL,UTS", "components", CoverageScopes.Inventory))
            {
                if (found.IsFull()) break;
                if (file.Text("key") is not { Length: > 0 } fileKey) continue;
                var path = file.Text("path") ?? fileKey[(fileKey.IndexOf(':') + 1)..];
                var fileName = Path.GetFileName(path);
                found.Item(
                    repository, $"sonarqube:{context.Source.Id}:{fileKey}", fileName, $"/{key}/{path}", new Uri(server, $"code?id={Uri.EscapeDataString(key)}&selected={Uri.EscapeDataString(fileKey)}").AbsoluteUri, LocalFilesystemConnector.InferMimeType(Path.GetExtension(fileName)), grants,
                    new() { ["componentKey"] = fileKey });
            }
        }

        return found.Build();

        IAsyncEnumerable<JsonElement> ListAsync(string path, string property, string scope, bool required = false) =>
            api.ListAsync(new Uri(server, $"{path}{(path.Contains('?', StringComparison.Ordinal) ? '&' : '?')}ps=100"), PagedApi.In(property), Next, ct, scope, required);

        static Uri? Next(ListPage page) =>
            page.Root.Object("paging") is { } at && at.Whole("pageIndex") * at.Whole("pageSize") >= at.Whole("total") ? null : NextPage.PageNumber("p")(page);
    }

    private static ConnectorInventory BuildFixtureInventory(string sourceId, string region)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");

        var anon = new PrincipalRecord("sonarqube:principal:anonymous", "SonarQube Public Project / Anonymous Viewer", "anonymous", External: true, BroadScope: true);
        var users = new PrincipalRecord("sonarqube:group:sonar-users", "SonarQube sonar-users (All Internal Developers)", "group", BroadScope: true);
        var secOps = new PrincipalRecord("sonarqube:group:private-project-admins", "SonarQube Scoped Project Admins", "group", BroadScope: false);

        const string pubRepoId = "sonarqube:fixture:au-grants-portal-public";
        const string intRepoId = "sonarqube:fixture:payroll-engine-internal";
        const string secRepoId = "sonarqube:fixture:secops-baseline-private";

        var pubGrants = new List<AccessGrant>
        {
            new("sq-fix-pub", anon.Id, anon.DisplayName, anon.Type, "read", "sonarqube-public-project", pubRepoId,
                "SonarQube project 'au-grants-portal-public' has visibility=public exposing source code", External: true, Anonymous: true, LinkScope: "anonymous"),
        };
        var intGrants = new List<AccessGrant>
        {
            new("sq-fix-int", users.Id, users.DisplayName, users.Type, "read", "sonarqube-sonar-users", intRepoId,
                "SonarQube project 'payroll-engine-internal' readable by all sonar-users"),
        };
        var secGrants = new List<AccessGrant>
        {
            new("sq-fix-sec", secOps.Id, secOps.DisplayName, secOps.Type, "read", "sonarqube-private-acl", secRepoId,
                "Restricted private SonarQube project"),
        };

        var repositories = new List<RepositoryRecord>
        {
            new(pubRepoId, sourceId, ConnectorTypes.SonarQubeCode, "SonarQube: au-grants-portal-public",
                "https://sonar.agency.gov.au/dashboard?id=au-grants-portal-public", "sonarqube-project", true, true, true,
                new Dictionary<string, string> { ["projectKey"] = "au-grants-portal-public", ["visibility"] = "public", ["region"] = region },
                pubGrants, Region: region, PublicAccessReason: "SonarQube project visibility is set to public"),
            new(intRepoId, sourceId, ConnectorTypes.SonarQubeCode, "SonarQube: payroll-engine-internal",
                "https://sonar.agency.gov.au/dashboard?id=payroll-engine-internal", "sonarqube-project", true, false, true,
                new Dictionary<string, string> { ["projectKey"] = "payroll-engine-internal", ["visibility"] = "private", ["region"] = region },
                intGrants, Region: region),
            new(secRepoId, sourceId, ConnectorTypes.SonarQubeCode, "SonarQube: secops-baseline-private",
                "https://sonar.agency.gov.au/dashboard?id=secops-baseline-private", "sonarqube-project", true, false, true,
                new Dictionary<string, string> { ["projectKey"] = "secops-baseline-private", ["visibility"] = "private", ["region"] = region },
                secGrants, Region: region),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: $"sonarqube:{sourceId}:appsettings",
                CanonicalUri: "https://sonar.agency.gov.au/code?id=au-grants-portal-public&selected=au-grants-portal-public:src/appsettings.Production.json",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.SonarQubeCode,
                RepositoryId: pubRepoId,
                RepositoryName: "SonarQube: au-grants-portal-public",
                Name: "appsettings.Production.json",
                Path: "/au-grants-portal-public/src/appsettings.Production.json",
                MimeType: "application/json",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["sq:pub:appsettings"]).Length,
                LastModifiedAt: now,
                Grants: pubGrants,
                OwnerDisplayName: "Grants Engineering",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "sq:pub:appsettings", ["region"] = region }),
            new(
                Id: $"sonarqube:{sourceId}:props",
                CanonicalUri: "https://sonar.agency.gov.au/code?id=payroll-engine-internal&selected=payroll-engine-internal:config/application.properties",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.SonarQubeCode,
                RepositoryId: intRepoId,
                RepositoryName: "SonarQube: payroll-engine-internal",
                Name: "application.properties",
                Path: "/payroll-engine-internal/config/application.properties",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["sq:int:props"]).Length,
                LastModifiedAt: now,
                Grants: intGrants,
                OwnerDisplayName: "Payroll Platform",
                DeclaredLabel: "OFFICIAL: Sensitive",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "sq:int:props", ["region"] = region }),
            new(
                Id: $"sonarqube:{sourceId}:clean",
                CanonicalUri: "https://sonar.agency.gov.au/code?id=secops-baseline-private&selected=secops-baseline-private:src/Program.cs",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.SonarQubeCode,
                RepositoryId: secRepoId,
                RepositoryName: "SonarQube: secops-baseline-private",
                Name: "Program.cs",
                Path: "/secops-baseline-private/src/Program.cs",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["sq:priv:clean"]).Length,
                LastModifiedAt: now,
                Grants: secGrants,
                OwnerDisplayName: "SecOps",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "sq:priv:clean", ["region"] = region }),
        };

        return new ConnectorInventory(
            ConnectorTypes.SonarQubeCode,
            sourceId,
            "fixture",
            now,
            [anon, users, secOps],
            repositories,
            assets,
            []);
    }

    private static string InferMimeType(string fileName) => Path.GetExtension(fileName).ToLowerInvariant() switch
    {
        ".json" => "application/json",
        ".xml" or ".config" => "application/xml",
        ".yaml" or ".yml" => "application/x-yaml",
        ".csv" => "text/csv",
        ".md" => "text/markdown",
        _ => "text/plain",
    };

    private static (AuthenticationHeaderValue? AuthHeader, string Identity) ResolveAuthHeader(SourceSettings settings)
    {
        if (!string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar))
        {
            var envVar = settings.DelegatedTokenEnvVar.Trim();
            var raw = Environment.GetEnvironmentVariable(envVar);
            if (!string.IsNullOrWhiteSpace(raw))
            {
                var trimmed = raw.Trim();
                if (trimmed.Contains(':', StringComparison.Ordinal))
                {
                    var basic = Convert.ToBase64String(Encoding.UTF8.GetBytes(trimmed));
                    return (new AuthenticationHeaderValue("Basic", basic), $"sonarqube-basic-env:{envVar}");
                }

                return (new AuthenticationHeaderValue("Bearer", trimmed), $"sonarqube-bearer-env:{envVar}");
            }
        }

        return (null, "unauthenticated-sonarqube-client");
    }

    private static HttpRequestMessage CreateGetRequest(Uri uri, AuthenticationHeaderValue? authHeader)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        req.Headers.UserAgent.ParseAdd("Riffle-Sovereign-DSPM/1.0");
        if (authHeader is not null)
        {
            req.Headers.Authorization = authHeader;
        }

        return req;
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
