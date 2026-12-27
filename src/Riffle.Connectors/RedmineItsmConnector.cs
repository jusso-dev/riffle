using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only Redmine Self-Hosted ITSM &amp; Project Wiki inspector
/// (HTTP GET /my/account.json, /projects.json, /issues.json, /issues/{id}.json?include=journals,
/// and /projects/{id}/wiki/index.json + /projects/{id}/wiki/{title}.json).
/// Detects public Redmine projects (is_public=true) exposing citizen support tickets or internal wikis
/// anonymously, distinguishes private issues (is_private=true), and renders issues/journals/wikis
/// cleanly into Markdown for table-isolated Australian PII and secret classification.
/// Zero write verbs are ever issued, credentials are read solely from environment variables
/// (X-Redmine-API-Key or Basic Auth), and SSRF targets are blocked.
/// </summary>
public sealed class RedmineItsmConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.RedmineItsm;


    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["rm:pub:issue"] =
            "# Issue #4102: Citizen Disbursement Reconciliation\n\n" +
            "| Order ID | Employee TFN | Medicare Number |\n" +
            "| --- | --- | --- |\n" +
            "| 865 414 088 | 123 456 782 | 2428 77910 1 |\n\n" +
            "## Journal Note #1\n" +
            "Debug replica string: postgresql://redmine_ro:S3cur3R3dm99!@db-canberra.internal:5432/disbursements\n",
        ["rm:pub:wiki"] =
            "# Wiki: Database Failover Runbook\n\n" +
            "OFFICIAL: Sensitive\n" +
            "Backup IAM Key: AKIA5RFL9K2M4P7W8X3Q\n" +
            "Settlement BSB 062-000 Account 10482931\n",
        ["rm:int:issue"] =
            "# Issue #5890: Grants Escalation Queue\n\n" +
            "PROTECTED // PERSONAL PRIVACY\n" +
            "Centrelink CRN: 123 456 789A\n" +
            "Webhook Signing Secret: whsec_9xK2mN5pQ8rS1tV4wX7yZ0aB3cD5eF7g\n",
        ["rm:priv:clean"] =
            "# Issue #6012: Enclave Baseline Hardening Checklist\n\n" +
            "Verify Redmine login_required=1 and TLS 1.3 cipher suite compliance.\n",
    };

    public static Uri ValidateAndNormaliseEndpoint(string? rawEndpoint) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(rawEndpoint);

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Redmine", _ =>
        {
            var server = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
            var (key, signIn, identity) = ResolveAuth(context.Source.Settings);
            var isVisitor = key is null && signIn is null;
            // Redmine shows public projects to anyone, whatever the key, so a key is tried on its own account.
            return new Question(server, () => CreateGetRequest(new Uri(server, isVisitor ? "projects.json?limit=1" : "my/account.json"), key, signIn), identity, NoSignIn: isVisitor);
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

        if (asset.Metadata is null || !asset.Metadata.TryGetValue("kind", out var kind))
        {
            return [];
        }

        var baseUri = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
        var (apiKey, authHeader, _) = ResolveAuth(context.Source.Settings);
        using var client = context.CreateHttpClient();

        if (kind == "file" && asset.Metadata.TryGetValue("downloadUrl", out var downloadUrl))
        {
            using var file = await RetryHelper.SendWithRetryAsync(
                client, () => CreateGetRequest(PagedApi.OnThisServer(baseUri, new Uri(downloadUrl)), apiKey, authHeader), cancellationToken: cancellationToken);
            file.EnsureSuccessStatusCode();
            return await HttpContentReader.ReadUpToAsync(file.Content, maxBytes, cancellationToken);
        }

        string rendered;
        if (kind == "issue" && asset.Metadata.TryGetValue("issueId", out var issueId))
        {
            var uri = new Uri(baseUri, $"issues/{Uri.EscapeDataString(issueId)}.json?include=journals");
            using var resp = await RetryHelper.SendWithRetryAsync(client, () => CreateGetRequest(uri, apiKey, authHeader), cancellationToken: cancellationToken);
            if (!resp.IsSuccessStatusCode) return [];
            rendered = RenderIssueMarkdown(await resp.Content.ReadAsStringAsync(cancellationToken));
        }
        else if (kind == "wiki" &&
                 asset.Metadata.TryGetValue("projectId", out var projId) &&
                 asset.Metadata.TryGetValue("wikiTitle", out var wikiTitle))
        {
            var uri = new Uri(baseUri, $"projects/{Uri.EscapeDataString(projId)}/wiki/{Uri.EscapeDataString(wikiTitle)}.json");
            using var resp = await RetryHelper.SendWithRetryAsync(client, () => CreateGetRequest(uri, apiKey, authHeader), cancellationToken: cancellationToken);
            if (!resp.IsSuccessStatusCode) return [];
            rendered = RenderWikiMarkdown(await resp.Content.ReadAsStringAsync(cancellationToken));
        }
        else
        {
            return [];
        }

        var liveBytes = Encoding.UTF8.GetBytes(rendered);
        return liveBytes.Length <= maxBytes ? liveBytes : liveBytes[..maxBytes];
    }

    private static string RenderIssueMarkdown(string rawJson)
    {
        var sb = new StringBuilder();
        try
        {
            using var doc = JsonDocument.Parse(rawJson);
            if (!doc.RootElement.TryGetProperty("issue", out var issue) || issue.ValueKind != JsonValueKind.Object)
            {
                return rawJson;
            }

            var id = issue.TryGetProperty("id", out var idEl) ? idEl.ToString() : "0";
            var subj = issue.TryGetProperty("subject", out var sEl) && sEl.ValueKind == JsonValueKind.String ? sEl.GetString() : "Untitled";
            var desc = issue.TryGetProperty("description", out var dEl) && dEl.ValueKind == JsonValueKind.String ? dEl.GetString() : string.Empty;

            sb.AppendLine($"# Issue #{id}: {subj}");
            sb.AppendLine();
            if (!string.IsNullOrWhiteSpace(desc))
            {
                sb.AppendLine(desc);
                sb.AppendLine();
            }

            if (issue.TryGetProperty("journals", out var journalsEl) && journalsEl.ValueKind == JsonValueKind.Array)
            {
                var idx = 0;
                foreach (var j in journalsEl.EnumerateArray())
                {
                    if (j.TryGetProperty("notes", out var nEl) && nEl.ValueKind == JsonValueKind.String)
                    {
                        var notes = nEl.GetString();
                        if (!string.IsNullOrWhiteSpace(notes))
                        {
                            idx++;
                            sb.AppendLine($"## Journal Note #{idx}");
                            sb.AppendLine(notes);
                            sb.AppendLine();
                        }
                    }
                }
            }
        }
        catch (JsonException)
        {
            return rawJson;
        }

        return sb.ToString();
    }

    private static string RenderWikiMarkdown(string rawJson)
    {
        var sb = new StringBuilder();
        try
        {
            using var doc = JsonDocument.Parse(rawJson);
            if (!doc.RootElement.TryGetProperty("wiki_page", out var page) || page.ValueKind != JsonValueKind.Object)
            {
                return rawJson;
            }

            var title = page.TryGetProperty("title", out var tEl) && tEl.ValueKind == JsonValueKind.String ? tEl.GetString() : "Wiki";
            var text = page.TryGetProperty("text", out var txtEl) && txtEl.ValueKind == JsonValueKind.String ? txtEl.GetString() : string.Empty;
            sb.AppendLine($"# Wiki: {title}");
            sb.AppendLine();
            sb.AppendLine(text);
        }
        catch (JsonException)
        {
            return rawJson;
        }

        return sb.ToString();
    }

    private async Task<ConnectorInventory> DiscoverLiveAsync(ConnectorContext context, CancellationToken ct)
    {
        var settings = context.Source.Settings;
        var baseUri = ValidateAndNormaliseEndpoint(settings.EndpointUrl);
        var (apiKey, authHeader, _) = ResolveAuth(settings);
        var region = settings.Region ?? "sovereign-onprem";
        var now = DateTimeOffset.UtcNow.ToString("O");
        var encrypted = baseUri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase);

        const string Kinds = "issues, wiki pages and files";
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, apiKey, authHeader));
        var next = NextPage.Offset("offset", static root => root.Whole("total_count"));
        var principals = new Dictionary<string, PrincipalRecord>(StringComparer.Ordinal);
        var repositories = new List<RepositoryRecord>();
        var assets = new List<DiscoveredAsset>();

        await foreach (var project in api.ListAsync(new Uri(baseUri, "projects.json?limit=100"), PagedApi.In("projects"), next, ct, required: true))
        {
            if (project.Text("identifier") is not { Length: > 0 } identifier) continue;
            var name = project.Text("name") ?? identifier;
            if (settings.IncludeSites is { Count: > 0 } wanted &&
                !wanted.Any(s => identifier.Equals(s.Trim(), StringComparison.OrdinalIgnoreCase) || name.Contains(s.Trim(), StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            var projectPath = $"projects/{Uri.EscapeDataString(identifier)}";
            var repoId = $"redmine:project:{baseUri.Host}:{identifier}";
            var repoName = $"Redmine: {name}";

            // Redmine can need a sign-in even for projects marked public.
            var isPublic = project.Flag("is_public") == true;
            var isOpen = isPublic && await api.AnyoneCanReadAsync(new Uri(baseUri, $"{projectPath}.json"), ct);
            var members = await ReadMembersAsync(projectPath, repoId);
            var access = isOpen
                ? [Grant(new PrincipalRecord("redmine:principal:anonymous", "Anyone, without signing in", "anonymous", External: true, BroadScope: true), "redmine-public-project", repoId, "read")]
                : isPublic
                    ? [Grant(new PrincipalRecord("redmine:group:signed-in", "Everyone who can sign in to Redmine", "group", BroadScope: true), "redmine-public-project", repoId, "read"), .. members]
                    : members;
            repositories.Add(new RepositoryRecord(
                repoId, context.Source.Id, ConnectorTypes.RedmineItsm, repoName,
                new Uri(baseUri, projectPath).AbsoluteUri, "redmine-project", encrypted, isOpen, true,
                new Dictionary<string, string> { ["host"] = baseUri.Host, ["project"] = identifier, ["region"] = region }, [], Region: region,
                PublicAccessReason: isOpen ? $"Redmine project '{identifier}' can be read without signing in" : null));

            var issues = new Uri(baseUri, $"issues.json?project_id={Uri.EscapeDataString(identifier)}&subproject_id=!*&status_id=*&include=attachments&sort=id&limit=100");
            await foreach (var issue in api.ListAsync(issues, PagedApi.In("issues"), next, ct))
            {
                if (api.IsFull(assets.Count, Kinds)) break;
                if (!issue.TryGetProperty("id", out var number)) continue;
                var id = number.ToString();

                // Members see a private issue only if their role allows it, or if it is theirs.
                var issueAccess = issue.Flag("is_private") == true
                    ? [Grant(new PrincipalRecord($"redmine:group:private-issues:{identifier}", $"People allowed to see private issues in {name}", "group"), "redmine-private-issue", repoId, "read")]
                    : access;
                Add($"redmine:{context.Source.Id}:issue:{id}", $"issues/{id}", $"issue-{id}.md", $"/{identifier}/issues/issue-{id}.md", "text/markdown", 0, issue.Text("updated_on"), issueAccess,
                    new() { ["kind"] = "issue", ["issueId"] = id, ["projectId"] = identifier, ["region"] = region });
                foreach (var file in issue.Array("attachments")) AddFile(file, issueAccess);
            }

            await foreach (var page in api.ListAsync(new Uri(baseUri, $"{projectPath}/wiki/index.json"), PagedApi.In("wiki_pages"), NextPage.None, ct))
            {
                if (api.IsFull(assets.Count, Kinds)) break;
                if (page.Text("title") is not { Length: > 0 } title) continue;
                Add($"redmine:{context.Source.Id}:wiki:{identifier}:{title}", $"{projectPath}/wiki/{Uri.EscapeDataString(title)}", $"wiki-{title}.md", $"/{identifier}/wiki/{title}.md", "text/markdown", 0, page.Text("updated_on"), access,
                    new() { ["kind"] = "wiki", ["projectId"] = identifier, ["wikiTitle"] = title, ["region"] = region });
            }

            await foreach (var file in api.ListAsync(new Uri(baseUri, $"{projectPath}/files.json"), PagedApi.In("files"), NextPage.None, ct))
            {
                if (api.IsFull(assets.Count, Kinds)) break;
                AddFile(file, access);
            }

            if (api.IsFull(assets.Count, Kinds)) break;

            void AddFile(JsonElement file, List<AccessGrant> grants)
            {
                if (!file.TryGetProperty("id", out var fileId) || file.Text("filename") is not { Length: > 0 } fileName || file.Text("content_url") is not { } url) return;
                Add($"redmine:{context.Source.Id}:file:{fileId}", $"attachments/{fileId}", fileName, $"/{identifier}/files/{fileId}/{fileName}", file.Text("content_type") ?? LocalFilesystemConnector.InferMimeType(Path.GetExtension(fileName)),
                    file.Whole("filesize") ?? 0, file.Text("created_on"), grants, new() { ["kind"] = "file", ["downloadUrl"] = url, ["region"] = region });
            }

            void Add(string id, string webPath, string fileName, string path, string mimeType, long size, string? modified, List<AccessGrant> grants, Dictionary<string, string> metadata) => assets.Add(new DiscoveredAsset(
                Id: id,
                CanonicalUri: new Uri(baseUri, webPath).AbsoluteUri,
                SourceId: context.Source.Id,
                ConnectorType: ConnectorTypes.RedmineItsm,
                RepositoryId: repoId,
                RepositoryName: repoName,
                Name: fileName,
                Path: path,
                MimeType: mimeType,
                SizeBytes: size,
                LastModifiedAt: modified ?? string.Empty,
                Grants: grants,
                Encrypted: encrypted,
                Metadata: metadata));
        }

        return new ConnectorInventory(
            ConnectorTypes.RedmineItsm, context.Source.Id, "live", now, principals.Values.ToList(), repositories, assets, []);

        async Task<List<AccessGrant>> ReadMembersAsync(string projectPath, string repoId)
        {
            var grants = new List<AccessGrant>();
            await foreach (var membership in api.ListAsync(new Uri(baseUri, $"{projectPath}/memberships.json?limit=100"), PagedApi.In("memberships"), next, ct, CoverageScopes.Identity))
            {
                foreach (var kind in new[] { "user", "group" })
                {
                    if (membership.Object(kind) is not { } who || !who.TryGetProperty("id", out var id)) continue;
                    var name = who.Text("name") ?? id.ToString();
                    grants.Add(Grant(new PrincipalRecord($"redmine:{kind}:{id}", name, kind, BroadScope: kind == "group" && PrincipalNaming.LooksOrganisationWide(name)), "redmine-project-members", repoId, "read"));
                }
            }

            return grants;
        }

        AccessGrant Grant(PrincipalRecord who, string mechanism, string target, string permission)
        {
            principals.TryAdd(who.Id, who);
            return new AccessGrant(
                $"{mechanism}:{target}:{who.Id}", who.Id, who.DisplayName, who.Type, permission, mechanism, target, $"{who.DisplayName} can {permission} it",
                External: who.External, Anonymous: who.Type == "anonymous", LinkScope: who.Type == "anonymous" ? "anonymous" : null);
        }
    }

    private static ConnectorInventory BuildFixtureInventory(string sourceId, string region)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");

        var anon = new PrincipalRecord("redmine:principal:anonymous", "Redmine Anonymous / Public Project Viewer", "anonymous", External: true, BroadScope: true);
        var members = new PrincipalRecord("redmine:group:project-members", "Redmine Project Members (All Internal Staff)", "group", BroadScope: true);
        var privateGroup = new PrincipalRecord("redmine:group:private-issue-assignees", "Redmine Private Issue Assignees", "group", BroadScope: false);

        const string pubRepoId = "redmine:fixture:citizen-portal-support";
        const string intRepoId = "redmine:fixture:grants-ops-internal";
        const string secRepoId = "redmine:fixture:secops-enclave";

        var pubGrants = new List<AccessGrant>
        {
            new("rm-fix-pub", anon.Id, anon.DisplayName, anon.Type, "read", "redmine-public-project", pubRepoId,
                "Redmine project 'citizen-portal-support' is marked is_public=true", External: true, Anonymous: true, LinkScope: "anonymous"),
        };
        var intGrants = new List<AccessGrant>
        {
            new("rm-fix-int", members.Id, members.DisplayName, members.Type, "read", "redmine-project-members", intRepoId,
                "Redmine project 'grants-ops-internal' visible to all staff members"),
        };
        var privGrants = new List<AccessGrant>
        {
            new("rm-fix-priv", privateGroup.Id, privateGroup.DisplayName, privateGroup.Type, "read", "redmine-private-issue", secRepoId,
                "Restricted private Redmine issue"),
        };

        var repositories = new List<RepositoryRecord>
        {
            new(pubRepoId, sourceId, ConnectorTypes.RedmineItsm, "Redmine: Citizen Portal Support",
                "https://redmine.agency.gov.au/projects/citizen-portal-support", "redmine-project", true, true, true,
                new Dictionary<string, string> { ["project"] = "citizen-portal-support", ["region"] = region },
                pubGrants, Region: region, PublicAccessReason: "Redmine project has is_public=true allowing anonymous read access"),
            new(intRepoId, sourceId, ConnectorTypes.RedmineItsm, "Redmine: Grants Ops Internal",
                "https://redmine.agency.gov.au/projects/grants-ops-internal", "redmine-project", true, false, true,
                new Dictionary<string, string> { ["project"] = "grants-ops-internal", ["region"] = region },
                intGrants, Region: region),
            new(secRepoId, sourceId, ConnectorTypes.RedmineItsm, "Redmine: SecOps Enclave",
                "https://redmine.agency.gov.au/projects/secops-enclave", "redmine-project", true, false, true,
                new Dictionary<string, string> { ["project"] = "secops-enclave", ["region"] = region },
                privGrants, Region: region),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: $"redmine:{sourceId}:issue-4102",
                CanonicalUri: "https://redmine.agency.gov.au/issues/4102",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.RedmineItsm,
                RepositoryId: pubRepoId,
                RepositoryName: "Redmine: Citizen Portal Support",
                Name: "issue-4102.md",
                Path: "/citizen-portal-support/issues/issue-4102.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["rm:pub:issue"]).Length,
                LastModifiedAt: now,
                Grants: pubGrants,
                OwnerDisplayName: "Portal Service Desk",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "rm:pub:issue", ["region"] = region }),
            new(
                Id: $"redmine:{sourceId}:wiki-db-failover",
                CanonicalUri: "https://redmine.agency.gov.au/projects/citizen-portal-support/wiki/Database-Failover",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.RedmineItsm,
                RepositoryId: pubRepoId,
                RepositoryName: "Redmine: Citizen Portal Support",
                Name: "wiki-Database-Failover.md",
                Path: "/citizen-portal-support/wiki/Database-Failover.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["rm:pub:wiki"]).Length,
                LastModifiedAt: now,
                Grants: pubGrants,
                OwnerDisplayName: "Platform SRE",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "rm:pub:wiki", ["region"] = region }),
            new(
                Id: $"redmine:{sourceId}:issue-5890",
                CanonicalUri: "https://redmine.agency.gov.au/issues/5890",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.RedmineItsm,
                RepositoryId: intRepoId,
                RepositoryName: "Redmine: Grants Ops Internal",
                Name: "issue-5890.md",
                Path: "/grants-ops-internal/issues/issue-5890.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["rm:int:issue"]).Length,
                LastModifiedAt: now,
                Grants: intGrants,
                OwnerDisplayName: "Grants Operations",
                DeclaredLabel: "OFFICIAL: Sensitive",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "rm:int:issue", ["region"] = region }),
            new(
                Id: $"redmine:{sourceId}:issue-6012",
                CanonicalUri: "https://redmine.agency.gov.au/issues/6012",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.RedmineItsm,
                RepositoryId: secRepoId,
                RepositoryName: "Redmine: SecOps Enclave",
                Name: "issue-6012-private.md",
                Path: "/secops-enclave/issues/issue-6012-private.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["rm:priv:clean"]).Length,
                LastModifiedAt: now,
                Grants: privGrants,
                OwnerDisplayName: "SecOps",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "rm:priv:clean", ["region"] = region }),
        };

        return new ConnectorInventory(
            ConnectorTypes.RedmineItsm,
            sourceId,
            "fixture",
            now,
            [anon, members, privateGroup],
            repositories,
            assets,
            []);
    }

    private static (string? ApiKey, AuthenticationHeaderValue? AuthHeader, string Identity) ResolveAuth(SourceSettings settings)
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
                    return (null, new AuthenticationHeaderValue("Basic", basic), $"redmine-basic-env:{envVar}");
                }

                return (trimmed, null, $"redmine-apikey-env:{envVar}");
            }
        }

        return (null, null, "unauthenticated-redmine-client");
    }

    private static HttpRequestMessage CreateGetRequest(Uri uri, string? apiKey, AuthenticationHeaderValue? authHeader)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        req.Headers.UserAgent.ParseAdd("Riffle-Sovereign-DSPM/1.0");
        if (!string.IsNullOrWhiteSpace(apiKey))
        {
            req.Headers.TryAddWithoutValidation("X-Redmine-API-Key", apiKey);
        }
        else if (authHeader is not null)
        {
            req.Headers.Authorization = authHeader;
        }

        return req;
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
