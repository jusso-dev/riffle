using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only JFrog Artifactory and Sonatype Nexus 3 package/artifact
/// repository connector (Artifactory: /api/system/ping, /api/repositories, /api/storage/{repo}?list&amp;deep=1;
/// Nexus 3: /service/rest/v1/status, /service/rest/v1/repositories, /service/rest/v1/assets).
/// Issues zero write verbs, skips compiled programs, only ever downloads from the server in the
/// settings, reads credentials solely from env vars, and takes access from the server's own
/// permissions and from what a visitor who has not signed in can list.
/// </summary>
public sealed class ArtifactRepoConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.ArtifactRepo;

    /// <summary>Compiled programs, packages of them, and signatures. Everything else is listed.</summary>
    private static readonly HashSet<string> ProgramExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".jar", ".war", ".ear", ".aar", ".class", ".dll", ".exe", ".msi", ".so", ".dylib", ".a", ".o", ".lib", ".pdb", ".wasm",
        ".nupkg", ".snupkg", ".whl", ".egg", ".gem", ".crate", ".deb", ".rpm", ".apk", ".dmg", ".iso", ".img", ".vmdk", ".qcow2",
        ".asc", ".sig", ".md5", ".sha1", ".sha256", ".sha512",
    };

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["art:public:appsettings"] = $$"""
            {
              "Logging": { "LogLevel": { "Default": "Information" } },
              "ConnectionStrings": {
                "ClaimsSql": "Server=sql-sydney.internal;Database=Claims;User Id=svc_claims;Password=S3cur3ArtDb99!;",
                "ServiceBus": "Endpoint=sb://agency-claims-au.servicebus.windows.net/;SharedAccessKeyName=RootManageSharedAccessKey;Shar{{""}}edAccessKey=k9P3mX7qR2vT8wZ4bN6cF1hJ5dL0yS9uA3eG7iK2mN5="
              }
            }
            """,
        ["art:staging:payroll"] =
            "OFFICIAL: Sensitive\n" +
            "Order ID,Employee TFN,Medicare Number\n" +
            "865 414 088,123 456 782,2428 77910 1\n",
        ["art:secops:sbom"] = """
            {
              "bomFormat": "CycloneDX",
              "specVersion": "1.5",
              "metadata": { "component": { "name": "sovereign-gateway", "version": "2.4.0" } }
            }
            """,
    };

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "the artifact repository", _ =>
        {
            var server = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
            var (signIn, identity) = ResolveAuthHeader(context.Source.Settings);
            var first = IsNexusDialect(context.Source.Settings) ? "service/rest/v1/repositories" : "api/repositories";
            return new Question(server, () => CreateGetRequest(new Uri(server, first), signIn), identity, NoSignIn: signIn is null);
        }, cancellationToken);

    public async Task<ConnectorInventory> DiscoverAsync(
        ConnectorContext context,
        CancellationToken cancellationToken = default)
    {
        if (IsFixtureMode(context.Source.Settings))
        {
            return BuildFixtureInventory(context.Source.Id, context.Source.Settings.Region ?? "ap-southeast-2");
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

        if (asset.Metadata is null || !asset.Metadata.TryGetValue("file", out var file)) return [];

        var downloadUri = new Uri(ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl), file);
        var (authHeader, _) = ResolveAuthHeader(context.Source.Settings);
        using var client = context.CreateHttpClient();
        using var resp = await RetryHelper.SendWithRetryAsync(
            client,
            () =>
            {
                var req = CreateGetRequest(downloadUri, authHeader, "*/*");
                req.Headers.Range = new RangeHeaderValue(0, Math.Max(0, maxBytes - 1));
                return req;
            },
            cancellationToken: cancellationToken);

        if (!resp.IsSuccessStatusCode) return [];

        return await HttpContentReader.ReadUpToAsync(resp.Content, maxBytes, cancellationToken);
    }

    public static Uri ValidateAndNormaliseEndpoint(string? rawEndpoint) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(rawEndpoint);

    private async Task<ConnectorInventory> DiscoverLiveAsync(ConnectorContext context, CancellationToken ct)
    {
        var settings = context.Source.Settings;
        var server = ValidateAndNormaliseEndpoint(settings.EndpointUrl);
        var (authHeader, _) = ResolveAuthHeader(settings);
        var isNexus = IsNexusDialect(settings);
        var product = isNexus ? "Nexus" : "Artifactory";
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, authHeader));
        var visitor = new PagedApi(client, context, static uri => CreateGetRequest(uri, null));
        var found = new LiveInventory(context, api, "files");
        var roles = isNexus ? await ReadNexusRolesAsync(api, server, found, ct) : null;
        var groups = new Dictionary<string, PrincipalRecord>(StringComparer.Ordinal);

        await foreach (var repo in api.ListAsync(new Uri(server, isNexus ? "service/rest/v1/repositories" : "api/repositories"), PagedApi.Array, NextPage.None, ct, required: true))
        {
            if (found.IsFull()) break;
            if ((repo.Text("key") ?? repo.Text("name")) is not { Length: > 0 } name) continue;
            if (settings.IncludeSites is { Count: > 0 } wanted && !wanted.Any(w => w.Trim().Equals(name, StringComparison.OrdinalIgnoreCase))) continue;

            // The other kinds only pass on what these ones, or servers elsewhere, hold.
            if ((repo.Text("type") ?? "hosted").ToLowerInvariant() is not ("local" or "federated" or "hosted")) continue;
            var format = repo.Text("packageType") ?? repo.Text("format") ?? string.Empty;
            if (format.Equals("docker", StringComparison.OrdinalIgnoreCase))
            {
                found.Warnings.Add($"{product} repository '{name}' holds container images. Add it as a container registry to scan them.");
                continue;
            }

            var id = $"artifact:{context.Source.Id}:{name}";
            var folder = $"{(isNexus ? "repository/" : string.Empty)}{Uri.EscapeDataString(name)}/";
            var assets = new Uri(server, $"service/rest/v1/assets?repository={Uri.EscapeDataString(name)}");
            var isOpen = isNexus
                ? await AnyAsync(visitor.ListAsync(assets, PagedApi.In("items"), NextPage.None, ct, CoverageRecorder.NotCounted))
                : await visitor.AnyoneCanReadAsync(new Uri(server, $"api/storage/{Uri.EscapeDataString(name)}"), ct);
            List<AccessGrant> grants = isOpen ? [found.Grant(LiveInventory.Anyone, "artifact-anonymous-read", id)] : [];
            if (isNexus) grants.AddRange(NexusReaders(roles, format, name).Select(who => found.Grant(who, "nexus-role", id)));
            else grants.AddRange(await ReadArtifactoryAccessAsync(name, id));

            var repository = found.Repository(
                id, $"{product}: {name}", new Uri(server, folder).AbsoluteUri, isNexus ? "nexus-hosted" : "artifactory-local", grants, encrypted: server.Scheme == Uri.UriSchemeHttps,
                publicReason: isOpen ? $"{product} lists this repository to anyone, without signing in" : null, tags: new() { ["host"] = server.Host, ["format"] = format });

            var files = isNexus
                ? api.ListAsync(assets, PagedApi.In("items"), NextPage.Token("continuationToken", static root => root.Text("continuationToken")), ct)
                : api.ListAsync(new Uri(server, $"api/storage/{Uri.EscapeDataString(name)}?list&deep=1"), PagedApi.In("files"), NextPage.None, ct);
            await foreach (var file in files)
            {
                if (found.IsFull()) break;
                if (file.Flag("folder") == true || (file.Text("path") ?? file.Text("uri"))?.TrimStart('/') is not { Length: > 0 } path) continue;
                var fileName = Path.GetFileName(path);
                if (ProgramExtensions.Contains(Path.GetExtension(fileName))) continue;
                var address = $"{folder}{EscapeRelativePath(path)}";
                found.Item(
                    repository, $"{id}:{path}", fileName, $"{name}/{path}", new Uri(server, address).AbsoluteUri, LocalFilesystemConnector.InferMimeType(Path.GetExtension(fileName)), grants,
                    new() { ["file"] = address }, file.Whole("size") ?? file.Whole("fileSize") ?? 0, file.Text("lastModified"), file.Text("blobCreated"), file.Text("uploader"));
            }
        }

        return found.Build();

        // Artifactory works out who may read a repository from all of its permission targets.
        async Task<List<AccessGrant>> ReadArtifactoryAccessAsync(string repo, string id)
        {
            var grants = new List<AccessGrant>();
            if (await api.GetAsync(new Uri(server, $"api/storage/{Uri.EscapeDataString(repo)}?permissions"), ct, CoverageScopes.Identity) is not { } answer)
            {
                return [found.Grant(new PrincipalRecord("artifactory:permitted", "People who Artifactory lets read this repository", "group"), "artifactory-permission", id)];
            }

            foreach (var kind in new[] { "users", "groups" })
            {
                foreach (var who in answer.Object("principals")?.Object(kind)?.EnumerateObject() ?? default)
                {
                    var allowed = who.Value.EnumerateArray().Select(static p => p.ToString()).ToList();
                    if (who.Name == "anonymous" || !allowed.Contains("r")) continue;
                    var principal = kind == "users" ? new PrincipalRecord($"artifactory:user:{who.Name}", who.Name, "user") : await ReadGroupAsync(who.Name);
                    grants.Add(found.Grant(principal, "artifactory-permission", id, allowed.Contains("m") ? "admin" : allowed.Contains("w") ? "write" : "read"));
                }
            }

            return grants;
        }

        async Task<PrincipalRecord> ReadGroupAsync(string name)
        {
            if (groups.TryGetValue(name, out var known)) return known;
            var group = await api.GetAsync(new Uri(server, $"api/security/groups/{Uri.EscapeDataString(name)}?includeUsers=true"), ct, CoverageScopes.Identity);
            var members = group?.Strings("userNames").Select(user => found.Know(new PrincipalRecord($"artifactory:user:{user}", user, "user")).Id).ToList();

            // Every new account is put into a group that joins people automatically.
            return groups[name] = new PrincipalRecord($"artifactory:group:{name}", name, "group", MemberIds: members, MemberCount: members?.Count, BroadScope: group?.Flag("autoJoin") == true || PrincipalNaming.LooksOrganisationWide(name));
        }
    }

    private static async Task<bool> AnyAsync(IAsyncEnumerable<JsonElement> items)
    {
        await foreach (var _ in items) return true;
        return false;
    }

    /// <summary>Every Nexus role with all its privileges, or null when Nexus will not say.</summary>
    private static async Task<List<(PrincipalRecord Who, List<JsonElement> Privileges)>?> ReadNexusRolesAsync(PagedApi api, Uri server, LiveInventory found, CancellationToken ct)
    {
        if (await api.GetAsync(new Uri(server, "service/rest/v1/security/roles"), ct, CoverageScopes.Identity) is not { } answer) return null;
        var roles = PagedApi.Array(answer).Where(static r => r.Text("id") is not null).ToDictionary(static r => r.Text("id")!, StringComparer.Ordinal);
        var privileges = await ListAsync("privileges");
        var users = await ListAsync("users");
        return roles.Select(role =>
        {
            var members = users.Where(u => u.Strings("roles").Contains(role.Key) && u.Text("userId") is not (null or "anonymous"))
                .Select(u => found.Know(new PrincipalRecord($"nexus:user:{u.Text("userId")}", $"{u.Text("firstName")} {u.Text("lastName")}".Trim() is { Length: > 0 } name ? name : u.Text("userId")!, "user", u.Text("emailAddress"))).Id).ToList();
            var held = Included(role.Key, []).SelectMany(r => roles[r].Strings("privileges")).ToHashSet(StringComparer.Ordinal);
            var title = role.Value.Text("name") ?? role.Key;
            return (new PrincipalRecord($"nexus:role:{role.Key}", $"People with the role {title}", "group", MemberIds: members, MemberCount: members.Count, BroadScope: PrincipalNaming.LooksOrganisationWide(title)),
                privileges.Where(p => held.Contains(p.Text("name") ?? string.Empty)).ToList());
        }).ToList();

        async Task<List<JsonElement>> ListAsync(string what) =>
            await api.GetAsync(new Uri(server, $"service/rest/v1/security/{what}"), ct, CoverageScopes.Identity) is { } list ? [.. PagedApi.Array(list)] : [];

        // A role can include others, which can include it in turn.
        HashSet<string> Included(string role, HashSet<string> seen)
        {
            if (roles.TryGetValue(role, out var details) && seen.Add(role))
            {
                foreach (var inner in details.Strings("roles")) Included(inner, seen);
            }

            return seen;
        }
    }

    private static IEnumerable<PrincipalRecord> NexusReaders(List<(PrincipalRecord Who, List<JsonElement> Privileges)>? roles, string format, string repository)
    {
        if (roles is null) return [new PrincipalRecord("nexus:permitted", "People who Nexus lets read this repository", "group")];
        return roles.Where(role => role.Privileges.Any(Reads)).Select(static role => role.Who);

        bool Reads(JsonElement privilege)
        {
            if (privilege.Text("type") == "wildcard")
            {
                // A pattern covers everything below it, so "nexus:*" covers reading any repository.
                string[] needed = ["nexus", "repository-view", format, repository, "read"];
                return (privilege.Text("pattern") ?? string.Empty).Split(':').Zip(needed, static (allowed, need) => allowed.Split(',').Any(a => a == "*" || a == need)).All(static covered => covered);
            }

            return privilege.Text("type") is "repository-view" or "repository-content-selector" &&
                   privilege.Text("format") is { } forFormat && (forFormat == "*" || forFormat == format) &&
                   privilege.Text("repository") is { } forRepository && (forRepository is "*" || forRepository == $"*-{format}" || forRepository == repository) &&
                   privilege.Strings("actions").Any(static a => a.ToUpperInvariant() is "READ" or "BROWSE" or "ALL" or "*");
        }
    }

    private ConnectorInventory BuildFixtureInventory(string sourceId, string region)
    {
        var now = DateTimeOffset.UtcNow;
        var nowIso = now.ToString("O");

        var pubRepoId = $"artifact:{sourceId}:generic-public-releases";
        var devRepoId = $"artifact:{sourceId}:dev-staging-raw";
        var secRepoId = $"artifact:{sourceId}:secops-signed-artifacts";

        var anonPrincipal = new PrincipalRecord("principal:artifact:anonymous", "Anonymous Package Repository Read", "anonymous-link", External: true, BroadScope: true);
        var devGroup = new PrincipalRecord("principal:artifact:all-developers", "All Developers & CI Runners (Artifact Read)", "group", MemberCount: 240, BroadScope: true);
        var secGroup = new PrincipalRecord("principal:artifact:secops-release", "SecOps Signed Release Approvers", "group", MemberCount: 6, BroadScope: false);

        var pubGrant = new AccessGrant($"grant:{pubRepoId}:anon", anonPrincipal.Id, anonPrincipal.DisplayName, "anonymous-link", "read", "anonymous-link", pubRepoId, "Anonymous read enabled on generic-public-releases", External: true, Anonymous: true, LinkScope: "anonymous");
        var devGrant = new AccessGrant($"grant:{devRepoId}:dev", devGroup.Id, devGroup.DisplayName, "group", "read", "group-acl", devRepoId, "All developers and CI agents can download staging raw artifacts");
        var secGrant = new AccessGrant($"grant:{secRepoId}:sec", secGroup.Id, secGroup.DisplayName, "group", "read", "group-acl", secRepoId, "Restricted signed release repository");

        var repositories = new List<RepositoryRecord>
        {
            new(pubRepoId, sourceId, ConnectorType, "Artifactory Repo: generic-public-releases", "https://artifacts.sovereign-agency.gov.au/artifactory/generic-public-releases", "artifactory-local", Encrypted: true, PublicAccessEnabled: true, Managed: true, Tags: new Dictionary<string, string>(StringComparer.Ordinal) { ["dialect"] = "artifactory" }, Grants: [pubGrant], Region: region, EncryptionDetails: "HTTPS TLS 1.3", PublicAccessReason: "Anonymous read access enabled on generic-public-releases"),
            new(devRepoId, sourceId, ConnectorType, "Artifactory Repo: dev-staging-raw", "https://artifacts.sovereign-agency.gov.au/artifactory/dev-staging-raw", "artifactory-local", Encrypted: true, PublicAccessEnabled: false, Managed: true, Tags: new Dictionary<string, string>(StringComparer.Ordinal) { ["dialect"] = "artifactory" }, Grants: [devGrant], Region: region, EncryptionDetails: "HTTPS TLS 1.3"),
            new(secRepoId, sourceId, ConnectorType, "Artifactory Repo: secops-signed-artifacts", "https://artifacts.sovereign-agency.gov.au/artifactory/secops-signed-artifacts", "artifactory-local", Encrypted: true, PublicAccessEnabled: false, Managed: true, Tags: new Dictionary<string, string>(StringComparer.Ordinal) { ["dialect"] = "artifactory" }, Grants: [secGrant], Region: region, EncryptionDetails: "HTTPS TLS 1.3 + GPG signed"),
        };

        var appSettingsId = $"artifact:{sourceId}:generic-public-releases:appsettings.Production.json";
        var payrollId = $"artifact:{sourceId}:dev-staging-raw:payroll-reconciliation.csv";
        var sbomId = $"artifact:{sourceId}:secops-signed-artifacts:sbom-manifest.json";

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: appSettingsId,
                CanonicalUri: "https://artifacts.sovereign-agency.gov.au/artifactory/generic-public-releases/claims/appsettings.Production.json",
                SourceId: sourceId,
                ConnectorType: ConnectorType,
                RepositoryId: pubRepoId,
                RepositoryName: "Artifactory Repo: generic-public-releases",
                Name: "appsettings.Production.json",
                Path: "generic-public-releases/claims/appsettings.Production.json",
                MimeType: "application/json",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["art:public:appsettings"]).Length,
                LastModifiedAt: now.AddHours(-5).ToString("O"),
                Grants: [pubGrant with { Id = $"grant:{appSettingsId}:anon", TargetResourceId = appSettingsId }],
                Encrypted: true,
                Metadata: new Dictionary<string, string>(StringComparer.Ordinal) { ["fixtureKey"] = "art:public:appsettings" }),
            new(
                Id: payrollId,
                CanonicalUri: "https://artifacts.sovereign-agency.gov.au/artifactory/dev-staging-raw/exports/payroll-reconciliation.csv",
                SourceId: sourceId,
                ConnectorType: ConnectorType,
                RepositoryId: devRepoId,
                RepositoryName: "Artifactory Repo: dev-staging-raw",
                Name: "payroll-reconciliation.csv",
                Path: "dev-staging-raw/exports/payroll-reconciliation.csv",
                MimeType: "text/csv",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["art:staging:payroll"]).Length,
                LastModifiedAt: now.AddHours(-2).ToString("O"),
                Grants: [devGrant with { Id = $"grant:{payrollId}:dev", TargetResourceId = payrollId }],
                Encrypted: true,
                Metadata: new Dictionary<string, string>(StringComparer.Ordinal) { ["fixtureKey"] = "art:staging:payroll" }),
            new(
                Id: sbomId,
                CanonicalUri: "https://artifacts.sovereign-agency.gov.au/artifactory/secops-signed-artifacts/gateway/sbom-manifest.json",
                SourceId: sourceId,
                ConnectorType: ConnectorType,
                RepositoryId: secRepoId,
                RepositoryName: "Artifactory Repo: secops-signed-artifacts",
                Name: "sbom-manifest.json",
                Path: "secops-signed-artifacts/gateway/sbom-manifest.json",
                MimeType: "application/json",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["art:secops:sbom"]).Length,
                LastModifiedAt: now.AddMinutes(-45).ToString("O"),
                Grants: [secGrant with { Id = $"grant:{sbomId}:sec", TargetResourceId = sbomId }],
                DeclaredLabel: PspfLevels.Official,
                Encrypted: true,
                Metadata: new Dictionary<string, string>(StringComparer.Ordinal) { ["fixtureKey"] = "art:secops:sbom" }),
        };

        return new ConnectorInventory(ConnectorType, sourceId, "fixture", nowIso, [anonPrincipal, devGroup, secGroup], repositories, assets, []);
    }

    private static string EscapeRelativePath(string path) =>
        string.Join('/', path.Split('/', StringSplitOptions.RemoveEmptyEntries).Select(Uri.EscapeDataString));

    private static (AuthenticationHeaderValue? Auth, string Identity) ResolveAuthHeader(SourceSettings settings)
    {
        if (!string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar))
        {
            var token = Environment.GetEnvironmentVariable(settings.DelegatedTokenEnvVar.Trim());
            if (string.IsNullOrWhiteSpace(token)) throw new InvalidOperationException($"Artifact repository sign-in environment variable '{settings.DelegatedTokenEnvVar.Trim()}' is not set.");
            if (!string.IsNullOrWhiteSpace(token))
            {
                return (new AuthenticationHeaderValue("Bearer", token.Trim()), $"env:{settings.DelegatedTokenEnvVar.Trim()}");
            }
        }

        if (!string.IsNullOrWhiteSpace(settings.UsernameEnvVar) && !string.IsNullOrWhiteSpace(settings.ClientSecretEnvVar))
        {
            var user = Environment.GetEnvironmentVariable(settings.UsernameEnvVar.Trim());
            var pass = Environment.GetEnvironmentVariable(settings.ClientSecretEnvVar.Trim());
            if (!string.IsNullOrWhiteSpace(user) && !string.IsNullOrWhiteSpace(pass))
            {
                var b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{user.Trim()}:{pass.Trim()}"));
                return (new AuthenticationHeaderValue("Basic", b64), $"basic:{settings.UsernameEnvVar.Trim()}");
            }
        }

        return (null, "anonymous (unauthenticated)");
    }

    private static HttpRequestMessage CreateGetRequest(Uri url, AuthenticationHeaderValue? auth, string accept = "application/json")
    {
        var req = new HttpRequestMessage(HttpMethod.Get, url);
        if (auth is not null) req.Headers.Authorization = auth;
        req.Headers.TryAddWithoutValidation("Accept", accept);
        req.Headers.UserAgent.ParseAdd("Riffle-DSPM-Scanner/1.0");
        return req;
    }

    private static bool IsNexusDialect(SourceSettings settings) =>
        string.Equals(settings.Branch?.Trim(), "nexus", StringComparison.OrdinalIgnoreCase);

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
