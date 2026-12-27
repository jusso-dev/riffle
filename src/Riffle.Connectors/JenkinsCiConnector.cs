using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only Jenkins CI/CD Controller inspector
/// (GET /api/json, /job/{name}/config.xml, /job/{name}/{build}/consoleText and archived files).
/// Reads the settings of every job, in folders too, and the log and archived files of every build
/// that Jenkins still keeps. Jenkins does not say through its API who can read a job, so only what
/// a visitor who has not signed in can see is certain.
/// Zero write verbs are ever issued, credentials are read solely from environment variables,
/// and SSRF cloud metadata endpoints are blocked.
/// </summary>
public sealed class JenkinsCiConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.JenkinsCi;

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["jenkins:public:config"] =
            "<?xml version='1.1' encoding='UTF-8'?>\n" +
            "<project>\n" +
            "  <description>OFFICIAL: Sensitive - Citizen Grants Nightly Deploy</description>\n" +
            "  <builders>\n" +
            "    <hudson.tasks.Shell>\n" +
            "      <command><![CDATA[\n" +
            "export ORDER_ID=865 414 088\n" +
            "export SAMPLE_TFN=123 456 782\n" +
            "export AWS_ACCESS_KEY_ID=AKIA5RFL9K2M4P7W8X3Q\n" +
            "export NUGET_API_KEY=oy2a" + "3b4c5d6e7f8g9h0j1k2m3n4p5q6r7s8t9u0v1w2x3y\n" +
            "]]></command>\n" +
            "    </hudson.tasks.Shell>\n" +
            "  </builders>\n" +
            "</project>\n",
        ["jenkins:public:console"] =
            "Started by timer\n" +
            "[Pipeline] sh\n" +
            "+ curl -s https://grants.internal/api/verify?order_id=865%20414%20088&medicare_number=2428+77910+1\n" +
            "DATABASE_URL=postgresql://jenkins_ci:S3cur3Jnk99!@db-canberra.internal:5432/grants\n" +
            "Finished: SUCCESS\n",
        ["jenkins:internal:config"] =
            "<?xml version='1.1' encoding='UTF-8'?>\n" +
            "<flow-definition>\n" +
            "  <description>PROTECTED - Payroll Reconciliation Pipeline</description>\n" +
            "  <definition><script><![CDATA[\n" +
            "sh 'ansible-playbook site.yml -e ansible_ssh_pass=R9!tY#5vB2@kP8wN'\n" +
            "]]></script></definition>\n" +
            "</flow-definition>\n",
        ["jenkins:secops:clean"] =
            "<?xml version='1.1' encoding='UTF-8'?>\n" +
            "<flow-definition>\n" +
            "  <description>Non-sensitive ASD Essential Eight SBOM verification pipeline.</description>\n" +
            "</flow-definition>\n",
    };

    public static Uri ValidateAndNormaliseEndpoint(string? rawEndpoint) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(rawEndpoint);

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Jenkins", _ =>
        {
            var server = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
            var (signIn, identity) = ResolveAuthHeader(context.Source.Settings);
            return new Question(server, () => CreateGetRequest(new Uri(server, "api/json?tree=jobs[name]"), signIn), identity, NoSignIn: signIn is null);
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

        if (asset.Metadata is null || !asset.Metadata.TryGetValue("relativePath", out var relPath))
        {
            return [];
        }

        var baseUri = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
        var (authHeader, _) = ResolveAuthHeader(context.Source.Settings);
        var fetchUri = new Uri(baseUri, relPath.TrimStart('/'));

        using var client = context.CreateHttpClient();
        using var resp = await RetryHelper.SendWithRetryAsync(
            client,
            () =>
            {
                var req = CreateGetRequest(fetchUri, authHeader);
                req.Headers.Range = new RangeHeaderValue(0, Math.Max(0, maxBytes - 1));
                return req;
            },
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
        var found = new LiveInventory(context, api, "jobs, build logs and archived files");
        var builds = new List<(DateTimeOffset Finished, string Job, string JobPath, JsonElement Build, RepositoryRecord Repository, List<AccessGrant> Grants)>();

        await WalkAsync(string.Empty, string.Empty, visitorSeesFolder: true, required: true);

        // Newest first, so that an item limit leaves out the oldest builds.
        foreach (var (finished, job, jobPath, build, repository, grants) in builds.OrderByDescending(static b => b.Finished))
        {
            if (found.IsFull()) break;
            var number = build.Whole("number");
            var modified = finished.ToString("O");
            found.Item(
                repository, $"jenkins:{context.Source.Id}:log:{job}:{number}", $"{job.Split('/')[^1]}-build-{number}.log", $"/{job}/builds/{number}/console.log",
                new Uri(server, $"{jobPath}{number}/console").AbsoluteUri, "text/plain", grants, new() { ["relativePath"] = $"{jobPath}{number}/consoleText" }, modified: modified);
            foreach (var file in build.Array("artifacts"))
            {
                if (found.IsFull()) break;
                if (file.Text("relativePath") is not { Length: > 0 } filePath) continue;
                var address = $"{jobPath}{number}/artifact/{string.Join('/', filePath.Split('/').Select(Uri.EscapeDataString))}";
                found.Item(
                    repository, $"jenkins:{context.Source.Id}:file:{job}:{number}:{filePath}", Path.GetFileName(filePath), $"/{job}/builds/{number}/{filePath}",
                    new Uri(server, address).AbsoluteUri, LocalFilesystemConnector.InferMimeType(Path.GetExtension(filePath)), grants, new() { ["relativePath"] = address }, modified: modified);
            }
        }

        return found.Build();

        async Task WalkAsync(string folder, string folderPath, bool visitorSeesFolder, bool required)
        {
            // A folder, or a pipeline with many branches, is the only thing that has jobs of its own.
            var list = new Uri(server, $"{folderPath}api/json?tree=jobs[name,description,jobs[name]]");
            var open = new HashSet<string>(StringComparer.Ordinal);
            if (visitorSeesFolder)
            {
                await foreach (var job in visitor.ListAsync(list, PagedApi.In("jobs"), NextPage.None, ct, CoverageRecorder.NotCounted)) open.Add(job.Text("name") ?? string.Empty);
            }

            await foreach (var job in api.ListAsync(list, PagedApi.In("jobs"), NextPage.None, ct, required: required))
            {
                if (found.IsFull()) return;
                if (job.Text("name") is not { Length: > 0 } name) continue;
                var fullName = folder.Length == 0 ? name : $"{folder}/{name}";
                var path = $"{folderPath}job/{Uri.EscapeDataString(name)}/";
                if (job.Has("jobs")) await WalkAsync(fullName, path, open.Contains(name), required: false);
                else if (settings.IncludeSites is not { Count: > 0 } wanted || wanted.Any(w => fullName.Contains(w.Trim(), StringComparison.OrdinalIgnoreCase))) await AddJobAsync(fullName, path, open.Contains(name));
            }
        }

        async Task AddJobAsync(string job, string jobPath, bool isOpen)
        {
            var id = $"jenkins:{context.Source.Id}:job:{job}";
            var permitted = found.Grant(new PrincipalRecord("jenkins:group:permitted", "People who Jenkins lets read this job", "group"), "jenkins-job-permission", id);
            List<AccessGrant> readers = isOpen ? [found.Grant(LiveInventory.Anyone, "jenkins-anonymous-read", id), permitted] : [permitted];
            var address = new Uri(server, jobPath).AbsoluteUri;
            var repository = found.Repository(
                id, $"Jenkins job: {job}", address, "jenkins-job", [], encrypted: server.Scheme == Uri.UriSchemeHttps,
                publicReason: isOpen ? "Jenkins shows this job and its build logs to anyone, without signing in" : null, tags: new() { ["host"] = server.Host });

            // Reading a job's settings needs a further permission, so an open job can still keep them private.
            var settingsPath = $"{jobPath}config.xml";
            var settingsAreOpen = isOpen && await visitor.AnyoneCanReadAsync(new Uri(server, settingsPath), ct, "xml");
            found.Item(
                repository, $"jenkins:{context.Source.Id}:config:{job}", $"{job.Split('/')[^1]}-config.xml", $"/{job}/config.xml", $"{address}config.xml", "application/xml",
                settingsAreOpen ? readers : [permitted], new() { ["relativePath"] = settingsPath });

            // "builds" stops at the newest hundred. One more than the limit is enough to know it was passed.
            var list = new Uri(server, $"{jobPath}api/json?tree=allBuilds[number,timestamp,duration,artifacts[relativePath]]{{0,{context.MaxItemsPerRepository + 1}}}");
            await foreach (var build in api.ListAsync(list, PagedApi.In("allBuilds"), NextPage.None, ct))
            {
                if (build.Whole("number") is null) continue;
                var started = build.Whole("timestamp") ?? 0;
                var took = build.Whole("duration") ?? 0;
                builds.Add((DateTimeOffset.FromUnixTimeMilliseconds(started + took), job, jobPath, build, repository, readers));
            }
        }
    }

    private static ConnectorInventory BuildFixtureInventory(string sourceId, string region)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");

        var anon = new PrincipalRecord("jenkins:principal:anonymous", "Jenkins Anonymous Read Access", "anonymous", External: true, BroadScope: true);
        var authUsers = new PrincipalRecord("jenkins:group:authenticated-users", "Jenkins Authenticated Users (All Developers)", "group", BroadScope: true);
        var secOps = new PrincipalRecord("jenkins:group:secops-pipeline-admins", "SecOps Pipeline Administrators", "group", BroadScope: false);

        var pubJobId = "jenkins:job:fixture:grants-nightly-deploy";
        var intJobId = "jenkins:job:fixture:payroll-reconciliation";
        var secJobId = "jenkins:job:fixture:secops-sbom-check";

        var pubGrants = new List<AccessGrant>
        {
            new("jk-fix-pub-1", anon.Id, anon.DisplayName, anon.Type, "read", "jenkins-anonymous-read", pubJobId,
                "Jenkins controller grants Overall/Read and Job/Read to anonymous users", External: true, Anonymous: true, LinkScope: "anonymous"),
        };

        var intGrants = new List<AccessGrant>
        {
            new("jk-fix-int-1", authUsers.Id, authUsers.DisplayName, authUsers.Type, "read", "jenkins-authenticated-read", intJobId,
                "Payroll pipeline config.xml readable by all authenticated Jenkins users"),
        };

        var secGrants = new List<AccessGrant>
        {
            new("jk-fix-sec-1", secOps.Id, secOps.DisplayName, secOps.Type, "read", "jenkins-folder-rbac", secJobId,
                "Restricted SecOps SBOM pipeline"),
        };

        var repositories = new List<RepositoryRecord>
        {
            new(pubJobId, sourceId, ConnectorTypes.JenkinsCi, "Jenkins Job: grants-nightly-deploy", "https://ci.agency.gov.au/job/grants-nightly-deploy/", "jenkins-job", true, true, true,
                new Dictionary<string, string> { ["job"] = "grants-nightly-deploy", ["region"] = region }, pubGrants, Region: region, PublicAccessReason: "Anonymous Overall/Read enabled on Jenkins controller"),
            new(intJobId, sourceId, ConnectorTypes.JenkinsCi, "Jenkins Job: payroll-reconciliation", "https://ci.agency.gov.au/job/payroll-reconciliation/", "jenkins-job", true, false, true,
                new Dictionary<string, string> { ["job"] = "payroll-reconciliation", ["region"] = region }, intGrants, Region: region),
            new(secJobId, sourceId, ConnectorTypes.JenkinsCi, "Jenkins Job: secops-sbom-check", "https://ci.agency.gov.au/job/secops-sbom-check/", "jenkins-job", true, false, true,
                new Dictionary<string, string> { ["job"] = "secops-sbom-check", ["region"] = region }, secGrants, Region: region),
        };

        var assets = new List<DiscoveredAsset>
        {
            new("jenkins:fix:pub:cfg", "https://ci.agency.gov.au/job/grants-nightly-deploy/config.xml", sourceId, ConnectorTypes.JenkinsCi, pubJobId, "Jenkins Job: grants-nightly-deploy", "grants-nightly-deploy-config.xml", "/jobs/grants-nightly-deploy/config.xml", "application/xml", FixtureContentMap["jenkins:public:config"].Length, now, pubGrants, Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "jenkins:public:config" }),
            new("jenkins:fix:pub:log", "https://ci.agency.gov.au/job/grants-nightly-deploy/412/consoleText", sourceId, ConnectorTypes.JenkinsCi, pubJobId, "Jenkins Job: grants-nightly-deploy", "grants-nightly-deploy-build-412.log", "/jobs/grants-nightly-deploy/builds/412/console.log", "text/plain", FixtureContentMap["jenkins:public:console"].Length, now, pubGrants, Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "jenkins:public:console" }),
            new("jenkins:fix:int:cfg", "https://ci.agency.gov.au/job/payroll-reconciliation/config.xml", sourceId, ConnectorTypes.JenkinsCi, intJobId, "Jenkins Job: payroll-reconciliation", "payroll-reconciliation-config.xml", "/jobs/payroll-reconciliation/config.xml", "application/xml", FixtureContentMap["jenkins:internal:config"].Length, now, intGrants, Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "jenkins:internal:config" }),
            new("jenkins:fix:sec:cfg", "https://ci.agency.gov.au/job/secops-sbom-check/config.xml", sourceId, ConnectorTypes.JenkinsCi, secJobId, "Jenkins Job: secops-sbom-check", "secops-sbom-check-config.xml", "/jobs/secops-sbom-check/config.xml", "application/xml", FixtureContentMap["jenkins:secops:clean"].Length, now, secGrants, Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "jenkins:secops:clean" }),
        };

        return new ConnectorInventory(ConnectorTypes.JenkinsCi, sourceId, "fixture", now, [anon, authUsers, secOps], repositories, assets, []);
    }

    private static (AuthenticationHeaderValue? Auth, string Identity) ResolveAuthHeader(SourceSettings settings)
    {
        if (string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar))
        {
            return (null, "anonymous-readonly");
        }

        var token = Environment.GetEnvironmentVariable(settings.DelegatedTokenEnvVar.Trim());
        if (string.IsNullOrWhiteSpace(token))
        {
            throw new InvalidOperationException($"Jenkins credential environment variable '{settings.DelegatedTokenEnvVar}' is not set.");
        }

        var trimmed = token.Trim();
        if (trimmed.Contains(':', StringComparison.Ordinal) && !trimmed.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            return (new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes(trimmed))), $"env:{settings.DelegatedTokenEnvVar} (Basic)");
        }

        var bearer = trimmed.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)
            ? trimmed["Bearer ".Length..].Trim()
            : trimmed;
        return (new AuthenticationHeaderValue("Bearer", bearer), $"env:{settings.DelegatedTokenEnvVar} (Bearer)");
    }

    private static HttpRequestMessage CreateGetRequest(Uri uri, AuthenticationHeaderValue? auth)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.UserAgent.ParseAdd("Riffle-DSPM-Scanner/1.0");
        if (auth is not null) req.Headers.Authorization = auth;
        return req;
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
