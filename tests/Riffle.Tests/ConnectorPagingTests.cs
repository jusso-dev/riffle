using System.Net;
using System.Text;
using Riffle.Connectors;
using Riffle.Core.Models;
using Xunit;

namespace Riffle.Tests;

/// <summary>
/// Every connector must list what is on later pages, say so when it cannot, and report only access
/// that the server states. Each case answers like the real server does.
/// </summary>
public sealed class ConnectorPagingTests : IDisposable
{
    private const string TokenVariable = "RIFFLE_TEST_PAGING_TOKEN";

    public ConnectorPagingTests() => Environment.SetEnvironmentVariable(TokenVariable, "made-up");

    public void Dispose() => Environment.SetEnvironmentVariable(TokenVariable, null);

    /// <summary>Answers by path and query. An answer can name its next page in a Link header.</summary>
    private sealed class Server(params (string Path, string Body, string? Link)[] answers) : HttpMessageHandler
    {
        public Dictionary<string, HttpStatusCode> Refuse { get; } = new(StringComparer.Ordinal);
        public List<string> Requests { get; } = [];

        /// <summary>All that someone who has not signed in is shown. Leave empty when the test does not look at this.</summary>
        public Dictionary<string, string> Visitor { get; } = new(StringComparer.Ordinal);

        /// <summary>What a database says about the rows it sent, such as "0-2/3572000".</summary>
        public Dictionary<string, string> ContentRange { get; } = new(StringComparer.Ordinal);

        /// <summary>The pass a container registry asks for, which its token service gives out.</summary>
        public string? Pass { get; init; }

        private static bool HasCredentials(HttpRequestMessage request) =>
            request.Headers.Authorization is not null || new[] { "X-Nomad-Token", "X-Consul-Token", "x-api-key", "X-Hasura-Admin-Secret", "X-ClickHouse-Key", "X-Cassandra-Token" }.Any(request.Headers.Contains);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            // A question asked by POST is written as its path, a space, and its body.
            var path = request.RequestUri!.PathAndQuery;
            if (request.Content is not null) path += $" {await request.Content.ReadAsStringAsync(cancellationToken)}";
            lock (Requests) Requests.Add(path);
            if (Visitor.Count > 0 && !HasCredentials(request))
            {
                return Visitor.TryGetValue(path, out var shown)
                    ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(shown, Encoding.UTF8, shown.StartsWith('<') ? "application/xml" : "application/json") }
                    : new HttpResponseMessage(HttpStatusCode.Forbidden);
            }

            if (Refuse.TryGetValue(path, out var status)) return new HttpResponseMessage(status);
            if (Pass is not null && request.Headers.Authorization?.ToString().EndsWith(Pass, StringComparison.Ordinal) != true && !path.StartsWith("/token?", StringComparison.Ordinal) && !path.StartsWith("/v3/auth/authenticate", StringComparison.Ordinal))
            {
                var refusal = new HttpResponseMessage(HttpStatusCode.Unauthorized);
                refusal.Headers.TryAddWithoutValidation("WWW-Authenticate", "Bearer realm=\"https://auth.example.gov.au/token\",service=\"registry\"");
                return refusal;
            }

            var answer = answers.FirstOrDefault(a => a.Path == path);
            if (answer.Path is null) return new HttpResponseMessage(HttpStatusCode.NotFound);
            var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(answer.Body, Encoding.UTF8, "application/json") };
            if (ContentRange.TryGetValue(path, out var range) && request.Headers.TryGetValues("Prefer", out var asked) && asked.Contains("count=estimated")) response.Content.Headers.TryAddWithoutValidation("Content-Range", range);
            if (answer.Link is not null) response.Headers.TryAddWithoutValidation("Link", $"<{answer.Link}>; rel=\"next\"");
            return response;
        }
    }

    private static async Task<(ConnectorInventory Inventory, List<string> Gaps)> DiscoverAsync(IDataConnector connector, Server server, SourceSettings? settings = null)
    {
        var context = new ConnectorContext(
            new DataSourceConfig("src", "Source", connector.ConnectorType, true, settings ?? new SourceSettings(Mode: "live", EndpointUrl: "https://git.example.gov.au/", DelegatedTokenEnvVar: TokenVariable), "", ""),
            HttpHandler: server,
            Coverage: new CoverageRecorder());
        var inventory = await connector.DiscoverAsync(context);
        return (inventory, context.Coverage!.Summarise().Concat(inventory.Gaps ?? []).Select(static g => g.Detail).ToList());
    }

    private static Server GitHub() => new(
        ("/user/repos?per_page=100&sort=full_name", """[{"full_name":"a/first","private":true,"default_branch":"main"}]""", "https://git.example.gov.au/user/repos?page=2"),
        ("/user/repos?page=2", """[{"full_name":"a/second","private":true,"default_branch":"main"}]""", null),
        ("/repos/a/first/git/trees/main?recursive=1", """{"tree":[{"type":"blob","path":"one.csv","size":1}]}""", null),
        ("/repos/a/second/git/trees/main?recursive=1", """{"tree":[{"type":"blob","path":"two.csv","size":1}]}""", null),
        ("/repos/a/first/collaborators?affiliation=all&per_page=100", """[{"login":"mina"}]""", "/repos/a/first/collaborators?page=2"),
        ("/repos/a/first/collaborators?page=2", """[{"login":"oli"}]""", null),
        ("/repos/a/first/issues?state=all&per_page=100&sort=created&direction=asc", """[{"number":1,"title":"x"}]""", "/repos/a/first/issues?page=2"),
        ("/repos/a/first/issues?page=2", """[{"number":2,"title":"y"}]""", null));

    [Fact]
    public async Task GitHub_ListsEveryRepositoryIssueAndPerson()
    {
        var (inventory, gaps) = await DiscoverAsync(new GitHubEnterpriseConnector(), GitHub());

        Assert.Equal(["issue-1.md", "issue-2.md", "one.csv", "two.csv"], inventory.Assets.Select(static a => a.Name).Order());
        Assert.Equal(["principal:ghes:user:mina", "principal:ghes:user:oli"], inventory.Principals.Single(static p => p.Id.EndsWith("team:a/first", StringComparison.Ordinal)).MemberIds);
        Assert.Empty(gaps);
    }

    [Fact]
    public async Task GitHub_SaysWhatItCouldNotList()
    {
        var server = GitHub();
        server.Refuse["/repos/a/first/issues?page=2"] = HttpStatusCode.InternalServerError;
        server.Refuse["/repos/a/second/git/trees/main?recursive=1"] = HttpStatusCode.Conflict; // An empty repository is not a gap.

        var (inventory, gaps) = await DiscoverAsync(new GitHubEnterpriseConnector(), server);

        Assert.Equal(["issue-1.md", "one.csv"], inventory.Assets.Select(static a => a.Name).Order());
        Assert.Contains(gaps, static g => g.Contains("issues", StringComparison.Ordinal) && g.Contains("rest of that list is missing", StringComparison.Ordinal));
        Assert.DoesNotContain(gaps, static g => g.Contains("409", StringComparison.Ordinal));
    }

    [Fact]
    public async Task StoppingAtTheLimit_IsAGap()
    {
        var settings = new SourceSettings(Mode: "live", EndpointUrl: "https://git.example.gov.au/", DelegatedTokenEnvVar: TokenVariable, MaxItemsPerRepository: 2);

        var (inventory, gaps) = await DiscoverAsync(new GitHubEnterpriseConnector(), GitHub(), settings);

        Assert.Equal(2, inventory.Assets.Count);
        Assert.Contains("more than 2 files and issues", Assert.Single(gaps), StringComparison.Ordinal);
    }

    [Fact]
    public async Task GitLab_FollowsEveryListAndSkipsFeaturesThatAreOff()
    {
        var server = new Server(
            ("/api/v4/projects?per_page=100&pagination=keyset&order_by=id&sort=asc", """[{"id":1,"path_with_namespace":"a/first","visibility":"private","default_branch":"main"}]""", "http://internal/api/v4/projects?id_after=1"),
            ("/api/v4/projects?id_after=1", """[{"id":2,"path_with_namespace":"a/second","visibility":"internal","empty_repo":true,"issues_access_level":"disabled","snippets_access_level":"disabled"}]""", null),
            ("/api/v4/projects/1/members/all?per_page=100", """[{"username":"mina","name":"Mina","access_level":40}]""", "/api/v4/projects/1/members/all?page=2"),
            ("/api/v4/projects/1/members/all?page=2", """[{"username":"oli","name":"Oli","access_level":20}]""", null),
            ("/api/v4/projects/1/repository/tree?recursive=true&per_page=100&ref=main", """[{"type":"blob","path":"one.csv"}]""", "/api/v4/projects/1/repository/tree?page=2"),
            ("/api/v4/projects/1/repository/tree?page=2", """[{"type":"blob","path":"two.csv"}]""", null),
            ("/api/v4/projects/1/issues?per_page=100&state=all&order_by=created_at&sort=asc", """[{"iid":7,"title":"x"}]""", null),
            ("/api/v4/projects/1/snippets?per_page=100", """[{"id":9,"file_name":"s.txt","visibility":"public"}]""", null));

        var (inventory, gaps) = await DiscoverAsync(new GitLabRepoConnector(), server);

        Assert.Equal(["issue-7.md", "one.csv", "s.txt", "two.csv"], inventory.Assets.Select(static a => a.Name).Order());
        Assert.Equal(["admin", "read"], inventory.Repositories[0].Grants.Select(static g => g.Permission));
        Assert.DoesNotContain(server.Requests, static r => r.StartsWith("/api/v4/projects/2/", StringComparison.Ordinal));
        Assert.Empty(gaps);
    }

    [Fact]
    public async Task Gitea_ReadsWhoHasAccessToEachPrivateRepository()
    {
        var server = new Server(
            ("/api/v1/repos/search?limit=50&sort=id&order=asc", """{"data":[{"full_name":"org/one","private":true,"default_branch":"main","owner":{"login":"org"}}]}""", "/api/v1/repos/search?page=2"),
            ("/api/v1/repos/search?page=2", """{"data":[{"full_name":"mina/two","private":true,"empty":true,"has_issues":false,"owner":{"login":"mina"}}]}""", null),
            ("/api/v1/repos/org/one/collaborators?limit=50", """[{"login":"oli","full_name":"Oli","permissions":{"push":true}}]""", null),
            ("/api/v1/repos/org/one/teams", """[{"id":5,"name":"Data","permission":"read"}]""", null),
            ("/api/v1/teams/5/members?limit=50", """[{"login":"sam","full_name":"Sam"}]""", null),
            ("/api/v1/repos/mina/two/collaborators?limit=50", "[]", null),
            ("/api/v1/repos/org/one/git/trees/main?recursive=true&per_page=1000", """{"truncated":true,"tree":[{"type":"blob","path":"one.csv","size":3}]}""", null),
            ("/api/v1/repos/org/one/git/trees/main?recursive=true&per_page=1000&page=2", """{"truncated":false,"tree":[{"type":"blob","path":"two.csv","size":3}]}""", null),
            ("/api/v1/repos/org/one/issues?state=all&limit=50", """[{"number":3,"title":"x"}]""", null));
        server.Refuse["/api/v1/repos/mina/two/teams"] = HttpStatusCode.MethodNotAllowed;

        var (inventory, gaps) = await DiscoverAsync(new GiteaRepoConnector(), server);

        Assert.Equal(["issue-3.md", "one.csv", "two.csv"], inventory.Assets.Select(static a => a.Name).Order());
        Assert.Equal(["gitea:owner:org", "gitea:team:5", "gitea:user:oli"], inventory.Repositories[0].Grants.Select(static g => g.PrincipalId).Order());
        Assert.Equal(["gitea:owner:mina"], inventory.Repositories[1].Grants.Select(static g => g.PrincipalId));
        Assert.Equal(["gitea:user:sam"], inventory.Principals.Single(static p => p.Id == "gitea:team:5").MemberIds);
        Assert.Empty(gaps);
    }

    [Fact]
    public async Task Bitbucket_ReportsOnlyAccessItCanSee()
    {
        var server = new Server(
            ("/rest/api/1.0/projects?limit=100", """{"isLastPage":false,"nextPageStart":1,"values":[{"key":"A"}]}""", null),
            ("/rest/api/1.0/projects?limit=100&start=1", """{"isLastPage":true,"values":[{"key":"B"}]}""", null),
            ("/rest/api/1.0/projects/A/repos?limit=100", """{"isLastPage":true,"values":[{"slug":"one"}]}""", null),
            ("/rest/api/1.0/projects/B/repos?limit=100", """{"isLastPage":true,"values":[{"slug":"two"}]}""", null),
            ("/rest/api/1.0/projects/A/permissions/users?limit=1000", """{"isLastPage":true,"values":[{"user":{"name":"mina","displayName":"Mina"},"permission":"PROJECT_ADMIN"}]}""", null),
            ("/rest/api/1.0/projects/A/permissions/groups?limit=1000", """{"isLastPage":true,"values":[]}""", null),
            ("/rest/api/1.0/projects/A/permissions/PROJECT_READ/all", """{"permitted":true}""", null),
            ("/rest/api/1.0/projects/A/repos/one/permissions/users?limit=1000", """{"isLastPage":true,"values":[{"user":{"name":"mina"},"permission":"REPO_READ"}]}""", null),
            ("/rest/api/1.0/projects/A/repos/one/permissions/groups?limit=1000", """{"isLastPage":true,"values":[{"group":{"name":"data"},"permission":"REPO_WRITE"}]}""", null),
            ("/rest/api/1.0/projects/A/repos/one/files?limit=1000", """{"isLastPage":false,"nextPageStart":1,"values":["one.csv"]}""", null),
            ("/rest/api/1.0/projects/A/repos/one/files?limit=1000&start=1", """{"isLastPage":true,"values":["two.csv"]}""", null),
            ("/rest/api/1.0/projects/A/repos/one/pull-requests?state=ALL&order=OLDEST&limit=100", """{"isLastPage":true,"values":[{"id":4,"title":"x","updatedDate":1750000000000}]}""", null),
            ("/rest/api/1.0/projects/B/repos/two/files?limit=1000", """{"isLastPage":true,"values":[]}""", null),
            ("/rest/api/1.0/projects/B/repos/two/pull-requests?state=ALL&order=OLDEST&limit=100", """{"isLastPage":true,"values":[]}""", null));
        foreach (var path in new[] { "/rest/api/1.0/projects/B", "/rest/api/1.0/projects/B/repos/two" })
        {
            foreach (var kind in new[] { "users?limit=1000", "groups?limit=1000", "PROJECT_READ/all" }) server.Refuse[$"{path}/permissions/{kind}"] = HttpStatusCode.Unauthorized;
        }

        var (inventory, gaps) = await DiscoverAsync(new BitbucketDcConnector(), server);

        Assert.Equal(["one.csv", "pr-4.md", "two.csv"], inventory.Assets.Select(static a => a.Name).Order());
        Assert.Equal(
            [("principal:bitbucket:everyone", "read"), ("principal:bitbucket:group:data", "write"), ("principal:bitbucket:user:mina", "admin")],
            inventory.Repositories[0].Grants.Select(static g => (g.PrincipalId, g.Permission)).Order());
        Assert.Empty(inventory.Repositories[1].Grants);
        Assert.Contains("401", Assert.Single(gaps), StringComparison.Ordinal);
    }

    [Fact]
    public async Task AzureDevOps_NamesTheMembersOfEachProject()
    {
        var server = new Server(
            ("/_apis/projects?$top=100&api-version=7.1", """{"value":[{"id":"p1","name":"security","visibility":"private"}]}""", null),
            ("/_apis/projects?$top=100&api-version=7.1&%24skip=1", """{"value":[{"id":"p2","name":"open","visibility":"public"}]}""", null),
            ("/_apis/projects?$top=100&api-version=7.1&%24skip=2", """{"value":[]}""", null),
            ("/_apis/projects/p1/teams?$top=100&api-version=7.1", """{"value":[{"id":"t1"}]}""", null),
            ("/_apis/projects/p1/teams?$top=100&api-version=7.1&%24skip=1", """{"value":[]}""", null),
            ("/_apis/projects/p1/teams/t1/members?$top=100&api-version=7.1", """{"value":[{"identity":{"id":"u1","displayName":"Mina","uniqueName":"mina@agency.gov.au"}}]}""", null),
            ("/_apis/projects/p1/teams/t1/members?$top=100&api-version=7.1&%24skip=1", """{"value":[]}""", null),
            ("/security/_apis/git/repositories?api-version=7.1", """{"value":[{"id":"r1","name":"app","defaultBranch":"refs/heads/main"},{"id":"r2","name":"empty"}]}""", null),
            ("/security/_apis/git/repositories/r1/items?recursionLevel=Full&api-version=7.1", """{"value":[{"path":"/one.csv","gitObjectType":"blob"}]}""", null),
            ("/security/_apis/wiki/wikis?api-version=7.1", """{"value":[{"id":"w1","name":"Wiki"}]}""", null),
            ("/security/_apis/wiki/wikis/w1/pages?path=/&recursionLevel=Full&includeContent=true&api-version=7.1", """{"path":"/","subPages":[{"path":"/Home","content":"x"}]}""", null),
            ("/open/_apis/git/repositories?api-version=7.1", """{"value":[]}""", null),
            ("/open/_apis/wiki/wikis?api-version=7.1", """{"value":[]}""", null));

        var (inventory, gaps) = await DiscoverAsync(new AzureDevOpsConnector(), server);

        Assert.Equal(["Home.md", "one.csv"], inventory.Assets.Select(static a => a.Name).Order());
        var grant = Assert.Single(inventory.Assets[0].Grants);
        var people = inventory.Principals.Single(p => p.Id == grant.PrincipalId);
        Assert.Equal(["ado:user:u1"], people.MemberIds);
        Assert.False(people.BroadScope);
        Assert.Empty(gaps);
    }

    private static string Escaped(string text) => Uri.EscapeDataString(text);

    [Fact]
    public async Task GoogleDrive_TakesAccessToSharedDrivesFromTheirMembers()
    {
        var fields = Escaped("nextPageToken,incompleteSearch,files(id,name,mimeType,size,modifiedTime,webViewLink,hasAugmentedPermissions,owners(emailAddress),permissions(id,type,role,domain,emailAddress,displayName))");
        var drive = $"/drive/v3/files?corpora=drive&driveId=d1&includeItemsFromAllDrives=true&supportsAllDrives=true&pageSize=1000&q=trashed%3Dfalse&fields={fields}";
        var mine = $"/drive/v3/files?corpora=user&pageSize=100&q=trashed%3Dfalse&fields={fields}";
        static string Permissions(string id) => $"/drive/v3/files/{id}/permissions?supportsAllDrives=true&pageSize=100&fields={Escaped("nextPageToken,permissions(id,type,role,domain,emailAddress,displayName,deleted)")}";
        var server = new Server(
            ("/drive/v3/about?fields=user(emailAddress)", """{"user":{"emailAddress":"audit@agency.gov.au"}}""", null),
            ("/drive/v3/drives?pageSize=100", """{"nextPageToken":"p2","drives":[]}""", null),
            ("/drive/v3/drives?pageSize=100&pageToken=p2", """{"drives":[{"id":"d1","name":"Finance"}]}""", null),
            (Permissions("d1"), """{"permissions":[{"type":"group","role":"fileOrganizer","emailAddress":"finance@agency.gov.au","displayName":"Finance"},{"type":"user","role":"reader","emailAddress":"gone@agency.gov.au","deleted":true}]}""", null),
            (drive, """{"nextPageToken":"f2","files":[{"id":"1","name":"one.csv","mimeType":"text/csv"}]}""", null),
            ($"{drive}&pageToken=f2", """{"incompleteSearch":true,"files":[{"id":"2","name":"two.csv","mimeType":"text/csv","hasAugmentedPermissions":true}]}""", null),
            (Permissions("2"), """{"permissions":[{"type":"anyone","role":"reader"},{"type":"user","role":"writer","emailAddress":"sam@contractor.example"}]}""", null),
            (mine, """{"files":[]}""", null));

        var (inventory, gaps) = await DiscoverAsync(new GoogleDriveConnector(), server);

        Assert.Equal(["one.csv", "two.csv"], inventory.Assets.Select(static a => a.Name));
        Assert.Equal([("Finance", "admin", false)], inventory.Assets[0].Grants.Select(static g => (g.PrincipalName, g.Permission, g.External)));
        Assert.Equal([true, false], inventory.Assets[1].Grants.Select(static g => g.Anonymous));
        Assert.True(inventory.Assets[1].Grants[1].External);
        Assert.True(Assert.Single(inventory.Repositories).PublicAccessEnabled);
        Assert.Contains("did not search all of Finance", Assert.Single(gaps), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Box_PassesFolderAccessDownToEveryFileHoweverDeep()
    {
        const string Fields = "fields=id,type,name,size,modified_at,shared_link,owned_by,has_collaborations";
        static string Items(string id, string marker = "") => $"/2.0/folders/{id}/items?{Fields}&limit=1000&usemarker=true{marker}";
        var answers = new List<(string, string, string?)>
        {
            ("/2.0/users/me", """{"login":"audit@agency.gov.au"}""", null),
            (Items("0"), """{"next_marker":"m2","entries":[{"type":"file","id":"f0","name":"top.csv","has_collaborations":false}]}""", null),
            (Items("0", "&marker=m2"), """{"entries":[{"type":"folder","id":"1","name":"L1","has_collaborations":true}]}""", null),
            ("/2.0/folders/1/collaborations?fields=id,role,status,accessible_by", """{"entries":[{"role":"editor","status":"accepted","accessible_by":{"type":"group","id":"9","name":"Data"}},{"role":"viewer","status":"pending","accessible_by":{"type":"user","login":"no@agency.gov.au"}}]}""", null),
        };
        for (var level = 1; level < 7; level++) answers.Add((Items($"{level}"), $$"""{"entries":[{"type":"folder","id":"{{level + 1}}","name":"L{{level + 1}}","has_collaborations":false}]}""", null));
        answers.Add((Items("7"), """{"entries":[{"type":"file","id":"f7","name":"deep.csv","has_collaborations":true}]}""", null));
        answers.Add(("/2.0/files/f7/collaborations?fields=id,role,status,accessible_by", """{"entries":[{"role":"viewer","status":"accepted","accessible_by":{"type":"user","login":"sam@contractor.example"}}]}""", null));

        var (inventory, gaps) = await DiscoverAsync(new BoxEnterpriseConnector(), new Server([.. answers]));

        Assert.Equal(["deep.csv", "top.csv"], inventory.Assets.Select(static a => a.Name).Order());
        var deep = inventory.Assets.Single(static a => a.Name == "deep.csv");
        Assert.Equal("/L1/L2/L3/L4/L5/L6/L7/deep.csv", deep.Path);
        Assert.Equal([("box:group:9", "write", false), ("box:user:sam@contractor.example", "read", true)], deep.Grants.Select(static g => (g.PrincipalId, g.Permission, g.External)).Order());
        Assert.Empty(inventory.Assets.Single(static a => a.Name == "top.csv").Grants);
        Assert.Empty(gaps);
    }

    [Fact]
    public async Task Dropbox_FollowsCursorsAndReadsSharedFolderMembers()
    {
        var server = new Server(
            ("/2/users/get_current_account null", """{"account_id":"me","email":"audit@agency.gov.au"}""", null),
            ("/2/sharing/list_shared_links {}", """{"has_more":true,"cursor":"l2","links":[]}""", null),
            ("""/2/sharing/list_shared_links {"cursor":"l2"}""", """{"has_more":false,"links":[{"path_lower":"/b.csv","link_permissions":{"resolved_visibility":{".tag":"password"}}}]}""", null),
            ("""/2/files/list_folder {"path":"","recursive":true,"limit":2000}""", """{"has_more":true,"cursor":"c2","entries":[{".tag":"file","id":"1","name":"a.csv","path_lower":"/s/a.csv","sharing_info":{"parent_shared_folder_id":"sf"}}]}""", null),
            ("""/2/files/list_folder/continue {"cursor":"c2"}""", """{"has_more":false,"cursor":"c3","entries":[{".tag":"file","id":"2","name":"b.csv","path_lower":"/b.csv"}]}""", null),
            ("""/2/sharing/list_folder_members {"shared_folder_id":"sf","limit":1000}""", """{"cursor":"m2","users":[{"access_type":{".tag":"editor"},"user":{"account_id":"u1","display_name":"Sam","same_team":false}}],"groups":[]}""", null),
            ("""/2/sharing/list_folder_members/continue {"cursor":"m2"}""", """{"users":[],"groups":[{"access_type":{".tag":"viewer"},"group":{"group_id":"g1","group_name":"Data","same_team":true,"member_count":4}}]}""", null));

        var (inventory, gaps) = await DiscoverAsync(new DropboxBusinessConnector(), server);

        Assert.Equal(["a.csv", "b.csv"], inventory.Assets.Select(static a => a.Name));
        Assert.Equal([("Sam", "write", true), ("Data", "read", false)], inventory.Assets[0].Grants.Select(static g => (g.PrincipalName, g.Permission, g.External)));
        Assert.Equal(["dropbox:user:me", "dropbox:principal:password-link"], inventory.Assets[1].Grants.Select(static g => g.PrincipalId));
        Assert.False(inventory.Repositories[0].PublicAccessEnabled);
        Assert.Empty(gaps);
    }

    [Fact]
    public async Task Confluence_ReadsAttachmentsAndLimitsSetHigherUpTheTree()
    {
        const string Expand = "&limit=100&expand=version,ancestors,restrictions.read.restrictions.user,restrictions.read.restrictions.group";
        var attachments = $"/rest/api/content/search?cql={Escaped("space = \"HR\" and type = attachment")}&limit=100&expand=version,container,metadata.mediaType";
        var server = new Server(
            ("/rest/api/space?limit=100&expand=permissions", """{"results":[{"key":"A"}],"_links":{"next":"/rest/api/space?start=1"}}""", null),
            ("/rest/api/space?limit=100&expand=permissions&start=1", """{"results":[{"key":"HR","name":"People"}],"_links":{}}""", null),
            ("/rest/api/space/HR/permissions", """[{"operation":{"targetType":"space","operationKey":"read"},"subject":{"type":"group","displayName":"confluence-users"}},{"operation":{"targetType":"page","operationKey":"create"},"subject":{"type":"user","displayName":"Editor"}}]""", null),
            ("/rest/api/space/HR/permissions/anonymous", "[]", null),
            ($"/rest/api/content?spaceKey=HR&type=page{Expand}", """{"results":[{"id":"1","title":"Top","restrictions":{"read":{"restrictions":{"user":{"results":[{"username":"mina","displayName":"Mina"}]},"group":{"results":[]}}}}}],"_links":{"next":"x"}}""", null),
            ($"/rest/api/content?spaceKey=HR&type=page{Expand}&start=1", """{"results":[{"id":"2","title":"Below","ancestors":[{"id":"1"}]},{"id":"3","title":"Beside"}]}""", null),
            ($"/rest/api/content?spaceKey=HR&type=blogpost{Expand}", """{"results":[{"id":"4","title":"News"}]}""", null),
            (attachments, """{"results":[{"id":"att9","title":"pay.csv","container":{"id":"2"},"metadata":{"mediaType":"text/csv"},"_links":{"download":"/download/attachments/2/pay.csv?version=1"}}]}""", null),
            ("/download/attachments/2/pay.csv?version=1", "123 456 782", null),
            ("/rest/api/content/3?expand=body.storage", """{"body":{"storage":{"value":"<p>page</p>"}}}""", null),
            ("/rest/api/content/3/child/comment?depth=all&limit=100&expand=body.storage", """{"results":[{"body":{"storage":{"value":"<p>in a comment</p>"}}}]}""", null));
        var settings = new SourceSettings(Mode: "live", EndpointUrl: "https://git.example.gov.au/", DelegatedTokenEnvVar: TokenVariable, IncludeSites: ["HR"]);

        var (inventory, gaps) = await DiscoverAsync(new ConfluenceDcConnector(), server, settings);

        Assert.Equal(["Below.html", "Beside.html", "News.html", "Top.html", "pay.csv"], inventory.Assets.Select(static a => a.Name).Order(StringComparer.Ordinal));
        string Who(string name) => Assert.Single(inventory.Assets.Single(a => a.Name == name).Grants).PrincipalName;
        Assert.Equal(["Mina", "Mina", "Mina", "confluence-users"], new[] { Who("Top.html"), Who("Below.html"), Who("pay.csv"), Who("Beside.html") });
        Assert.True(inventory.Principals.Single(static p => p.DisplayName == "confluence-users").BroadScope);
        Assert.Empty(gaps);

        async Task<string> ReadAsync(string name) => Encoding.UTF8.GetString(await new ConfluenceDcConnector().ReadAssetSampleAsync(
            new ConnectorContext(new DataSourceConfig("src", "Source", ConnectorTypes.ConfluenceDc, true, settings, "", ""), HttpHandler: server), inventory.Assets.Single(a => a.Name == name), 4096));
        Assert.Equal("123 456 782", await ReadAsync("pay.csv"));
        Assert.Contains("in a comment", await ReadAsync("Beside.html"), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Jira_ListsEveryIssueWithItsAttachmentsAndNamesTheProjectRoles()
    {
        var search = $"/rest/api/2/search?jql={Escaped("project = \"HR\" ORDER BY key ASC")}&maxResults=100&fields=summary,description,comment,updated,security,attachment";
        var server = new Server(
            ("/rest/api/2/project", """[{"key":"HR"}]""", null),
            ("/rest/api/2/project/HR/permissionscheme?expand=permissions,user,group,projectRole", """{"permissions":[{"permission":"BROWSE_PROJECTS","holder":{"type":"projectRole","parameter":"10"}},{"permission":"BROWSE_PROJECTS","holder":{"type":"group","parameter":"jira-software-users"}},{"permission":"ADMINISTER_PROJECTS","holder":{"type":"anyone"}}]}""", null),
            ("/rest/api/2/project/HR/role/10", """{"actors":[{"type":"atlassian-user-role-actor","name":"mina","displayName":"Mina"},{"type":"atlassian-group-role-actor","name":"payroll"}]}""", null),
            (search, """{"total":2,"issues":[{"key":"HR-1","fields":{"summary":"x","attachment":[{"id":"7","filename":"pay.csv","size":9,"content":"http://jira.internal/secure/attachment/7/pay.csv"}]}}]}""", null),
            ($"{search}&startAt=1", """{"total":2,"issues":[{"key":"HR-2","fields":{"summary":"y","security":{"name":"Managers"}}}]}""", null),
            ("/secure/attachment/7/pay.csv", "123 456 782", null));

        var (inventory, gaps) = await DiscoverAsync(new JiraDcConnector(), server);

        Assert.Equal(["HR-1.md", "HR-2.md", "pay.csv"], inventory.Assets.Select(static a => a.Name).Order(StringComparer.Ordinal));
        Assert.Equal(["Mina", "jira-software-users", "payroll"], inventory.Assets.Single(static a => a.Name == "pay.csv").Grants.Select(static g => g.PrincipalName).Order(StringComparer.Ordinal));
        Assert.Equal("People in the security level Managers", Assert.Single(inventory.Assets.Single(static a => a.Name == "HR-2.md").Grants).PrincipalName);
        Assert.False(inventory.Repositories[0].PublicAccessEnabled);
        Assert.Empty(gaps);

        var context = new ConnectorContext(new DataSourceConfig("src", "Source", ConnectorTypes.JiraDc, true, new SourceSettings(Mode: "live", EndpointUrl: "https://git.example.gov.au/", DelegatedTokenEnvVar: TokenVariable), "", ""), HttpHandler: server);
        Assert.Equal("123 456 782", Encoding.UTF8.GetString(await new JiraDcConnector().ReadAssetSampleAsync(context, inventory.Assets.Single(static a => a.Name == "pay.csv"), 100)));
    }

    [Fact]
    public async Task Slack_ReadsThreadsFilesAndWhoIsInPrivateChannels()
    {
        var server = new Server(
            ("/api/users.list?limit=200", """{"ok":true,"members":[{"id":"U1","name":"mina"}],"response_metadata":{"next_cursor":"u2"}}""", null),
            ("/api/users.list?limit=200&cursor=u2", """{"ok":true,"members":[{"id":"U2","name":"guest","is_restricted":true}],"response_metadata":{"next_cursor":""}}""", null),
            ("/api/conversations.list?types=public_channel,private_channel&exclude_archived=false&limit=200", """{"ok":true,"channels":[{"id":"C1","name":"general"}],"response_metadata":{"next_cursor":"c2"}}""", null),
            ("/api/conversations.list?types=public_channel,private_channel&exclude_archived=false&limit=200&cursor=c2", """{"ok":true,"channels":[{"id":"C2","name":"pay","is_private":true}]}""", null),
            ("/api/conversations.members?channel=C2&limit=200", """{"ok":true,"members":["U1","U2"]}""", null),
            ("/api/files.list?count=200", """{"ok":true,"paging":{"page":1,"pages":2},"files":[{"id":"F1","name":"open.csv","channels":["C1"],"public_url_shared":true,"url_private_download":"https://files.slack.com/F1/open.csv"}]}""", null),
            ("/api/files.list?count=200&page=2", """{"ok":true,"paging":{"page":2,"pages":2},"files":[{"id":"F2","name":"pay.csv","groups":["C2"],"url_private_download":"https://files.slack.com/F2/pay.csv"}]}""", null),
            ("/F2/pay.csv", "123 456 782", null),
            ("/api/conversations.history?channel=C2&limit=200", """{"ok":true,"messages":[{"ts":"1.0","user":"U1","text":"start","reply_count":1}],"response_metadata":{"next_cursor":"h2"}}""", null),
            ("/api/conversations.history?channel=C2&limit=200&cursor=h2", """{"ok":true,"messages":[{"ts":"0.5","user":"U1","text":"older"}]}""", null),
            ("/api/conversations.replies?channel=C2&limit=200&ts=1.0", """{"ok":true,"messages":[{"ts":"1.0","text":"start"},{"ts":"1.1","user":"U2","text":"in a thread"}]}""", null));
        var settings = new SourceSettings(Mode: "live", EndpointUrl: "https://git.example.gov.au/", DelegatedTokenEnvVar: TokenVariable);
        var connector = new SlackWorkspaceConnector();

        var (inventory, gaps) = await DiscoverAsync(connector, server, settings);

        Assert.Empty(gaps);
        Assert.Equal(["general.md", "open.csv", "pay.csv", "pay.md"], inventory.Assets.Select(static a => a.Name).Order(StringComparer.Ordinal));
        IEnumerable<string> Who(string name) => inventory.Assets.Single(a => a.Name == name).Grants.Select(static g => g.PrincipalName);
        Assert.Equal(["mina", "guest"], Who("pay.csv"));
        Assert.Equal(["Everyone in the workspace", "Anyone with the link"], Who("open.csv"));
        Assert.Equal(["slack:user:U1"], inventory.Principals.Single(static p => p.BroadScope && !p.External).MemberIds);

        var context = new ConnectorContext(new DataSourceConfig("src", "Source", ConnectorTypes.SlackWorkspace, true, settings, "", ""), HttpHandler: server);
        var channel = inventory.Assets.Single(static a => a.Name == "pay.md");
        var transcript = Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(context, channel, 4096));
        Assert.Contains("in a thread", transcript, StringComparison.Ordinal);
        Assert.Contains("older", transcript, StringComparison.Ordinal);
        Assert.DoesNotContain(DiscoveredAsset.SampledKey, channel.Metadata!.Keys);
        Assert.Equal("123 456 782", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(context, inventory.Assets.Single(static a => a.Name == "pay.csv"), 100)));

        var short_ = context with { Source = context.Source with { Settings = settings with { MaxSampleRows = 1 } } };
        await connector.ReadAssetSampleAsync(short_, channel, 4096);
        Assert.Contains(DiscoveredAsset.SampledKey, channel.Metadata!.Keys);
    }

    [Fact]
    public void Slack_SendsItsTokenOnlyToSlack()
    {
        var api = new Uri("https://slack.com/");
        Assert.Equal("https://files.slack.com/a", SlackWorkspaceConnector.FileAddress(api, "https://files.slack.com/a").AbsoluteUri);
        Assert.Equal("https://slack.com/a", SlackWorkspaceConnector.FileAddress(api, "https://files.slack.com.evil.example/a").AbsoluteUri);
        Assert.Equal("https://slack.com/a", SlackWorkspaceConnector.FileAddress(api, "http://files.slack.com/a").AbsoluteUri);
    }

    [Fact]
    public async Task Slack_ThatRefusesAQuestion_IsAGap()
    {
        var server = new Server(
            ("/api/users.list?limit=200", """{"ok":false,"error":"missing_scope"}""", null),
            ("/api/conversations.list?types=public_channel,private_channel&exclude_archived=false&limit=200", """{"ok":true,"channels":[]}""", null),
            ("/api/files.list?count=200", """{"ok":false,"error":"missing_scope"}""", null));

        var (_, gaps) = await DiscoverAsync(new SlackWorkspaceConnector(), server);

        Assert.Equal(["Slack refused files.list (missing_scope)", "Slack refused users.list (missing_scope)"], gaps.Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task Mattermost_ListsPrivateChannelsWithTheirMembers()
    {
        var server = new Server(
            ("/api/v4/teams?page=0&per_page=200", """[{"id":"t1","name":"ops"}]""", null),
            ("/api/v4/teams?per_page=200&page=1", "[]", null),
            ("/api/v4/users?in_team=t1&page=0&per_page=200", """[{"id":"u1","username":"mina"}]""", null),
            ("/api/v4/users?in_team=t1&per_page=200&page=1", "[]", null),
            ("/api/v4/teams/t1/channels?page=0&per_page=200", """[{"id":"c1","name":"town","type":"O"}]""", null),
            ("/api/v4/teams/t1/channels?per_page=200&page=1", """[{"id":"c2","name":"more","type":"O"}]""", null),
            ("/api/v4/teams/t1/channels?per_page=200&page=2", "[]", null),
            ("/api/v4/teams/t1/channels/private?page=0&per_page=200", """[{"id":"c3","name":"pay","type":"P"}]""", null),
            ("/api/v4/teams/t1/channels/private?per_page=200&page=1", "[]", null),
            ("/api/v4/users?in_channel=c3&page=0&per_page=200", """[{"id":"u2","username":"guest","roles":"system_guest"}]""", null),
            ("/api/v4/users?in_channel=c3&per_page=200&page=1", "[]", null));

        var (inventory, gaps) = await DiscoverAsync(new MattermostChatConnector(), server);

        Assert.Empty(gaps);
        Assert.Equal(["more.md", "pay.md", "town.md"], inventory.Assets.Select(static a => a.Name).Order(StringComparer.Ordinal));
        Assert.Equal(["principal:mm:user:u2"], inventory.Principals.Single(static p => p.Id == "principal:mm:channel:c3").MemberIds);
        Assert.True(inventory.Principals.Single(static p => p.Id == "principal:mm:user:u2").External);
    }

    [Fact]
    public async Task TeamsAndMail_CoverEveryMailboxAttachmentAndReply()
    {
        const string Mail = "/v1.0/users/u1/messages?$top=100&$orderby=receivedDateTime%20desc&$select=id,subject,receivedDateTime,toRecipients,ccRecipients,internetMessageHeaders,hasAttachments";
        var server = new Server(
            ("/v1.0/organization?$select=id", """{"value":[{"id":"home"}]}""", null),
            ("/v1.0/teams?$top=999&$select=id,displayName,visibility", """{"value":[],"@odata.nextLink":"https://graph.example.gov.au/v1.0/teams?skip=1"}""", null),
            ("/v1.0/teams?skip=1", """{"value":[{"id":"t1","displayName":"Payroll","visibility":"private"}]}""", null),
            ("/v1.0/teams/t1/channels?$select=id,displayName,membershipType", """{"value":[{"id":"c1","displayName":"General","membershipType":"standard"},{"id":"c2","displayName":"Vendors","membershipType":"shared"}]}""", null),
            ("/v1.0/teams/t1/channels/c2/allMembers", """{"value":[{"userId":"u1","displayName":"Mina","tenantId":"home","roles":[]},{"userId":"x9","displayName":"Vendor","tenantId":"elsewhere","roles":[]}]}""", null),
            ("/v1.0/groups/t1/members?$top=999&$select=id,displayName,userPrincipalName,mail,userType", """{"value":[{"@odata.type":"#microsoft.graph.user","id":"u1","displayName":"Mina"}]}""", null),
            ("/v1.0/users?$top=999&$select=id,displayName,mail,userPrincipalName,userType", """{"value":[{"id":"g","mail":"g@other.example","userType":"Guest"}],"@odata.nextLink":"https://graph.example.gov.au/v1.0/users?skip=1"}""", null),
            ("/v1.0/users?skip=1", """{"value":[{"id":"u1","displayName":"Mina","mail":"mina@agency.gov.au"}]}""", null),
            (Mail, """{"value":[{"id":"m1","subject":"One","hasAttachments":true,"toRecipients":[{"emailAddress":{"address":"sam@contractor.example"}},{"emailAddress":{"address":"oli@agency.gov.au"}}]}],"@odata.nextLink":"https://graph.example.gov.au/v1.0/users/u1/messages?skip=1"}""", null),
            ("/v1.0/users/u1/messages?skip=1", """{"value":[{"id":"m2","subject":"Two"},{"id":"m3","subject":"Three"}]}""", null),
            ("/v1.0/users/u1/messages/m1/attachments?$select=id,name,contentType,size,isInline", """{"value":[{"@odata.type":"#microsoft.graph.fileAttachment","id":"a1","name":"pay.csv","size":9},{"@odata.type":"#microsoft.graph.referenceAttachment","id":"a2","name":"link.docx"}]}""", null),
            ("/v1.0/users/u1/messages/m1/attachments/a1/$value", "123 456 782", null),
            ("/v1.0/teams/t1/channels/c1/messages?$top=50&$expand=replies", """{"value":[{"messageType":"message","body":{"content":"first"},"replies":[{"messageType":"message","body":{"content":"a reply"}}],"replies@odata.nextLink":"https://graph.example.gov.au/v1.0/more"}]}""", null),
            ("/v1.0/more", """{"value":[{"messageType":"message","body":{"content":"a late reply"}}]}""", null));
        var settings = new SourceSettings(Mode: "live", EndpointUrl: "https://graph.example.gov.au", DelegatedTokenEnvVar: TokenVariable, MaxItemsPerRepository: 2);
        var connector = new M365TeamsMailConnector();

        var (inventory, gaps) = await DiscoverAsync(connector, server, settings);

        Assert.Equal(["General.md", "One.eml", "Two.eml", "Vendors.md", "pay.csv"], inventory.Assets.Select(static a => a.Name).Order(StringComparer.Ordinal));
        Assert.Contains("more than 2 messages", Assert.Single(gaps), StringComparison.Ordinal);
        Assert.Equal(["Mina", "sam@contractor.example"], inventory.Assets.Single(static a => a.Name == "pay.csv").Grants.Select(static g => g.PrincipalName));
        Assert.Equal([false, true], inventory.Assets.Single(static a => a.Name == "Vendors.md").Grants.Select(static g => g.External));
        Assert.Equal(["entra:user:u1"], inventory.Principals.Single(static p => p.Id == "entra:group:t1").MemberIds);

        var context = new ConnectorContext(new DataSourceConfig("src", "Source", ConnectorTypes.M365TeamsMail, true, settings with { MaxSampleRows = 100 }, "", ""), HttpHandler: server);
        Assert.Contains("a late reply", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(context, inventory.Assets.Single(static a => a.Name == "General.md"), 4096)), StringComparison.Ordinal);
        Assert.Equal("123 456 782", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(context, inventory.Assets.Single(static a => a.Name == "pay.csv"), 100)));
    }

    [Fact]
    public async Task ASettingCalledPublic_IsNotBelievedUntilAnyoneCanRead()
    {
        static Server GitHubWith(string body) => new(
            ("/user/repos?per_page=100&sort=full_name", """[{"full_name":"a/open","private":false,"visibility":"public","default_branch":"main"}]""", null),
            ("/repos/a/open", body, null));

        Assert.True((await DiscoverAsync(new GitHubEnterpriseConnector(), GitHubWith("{}"))).Inventory.Repositories[0].PublicAccessEnabled);

        var needsSignIn = GitHubWith("{}");
        needsSignIn.Refuse["/repos/a/open"] = HttpStatusCode.Unauthorized;
        var (inventory, gaps) = await DiscoverAsync(new GitHubEnterpriseConnector(), needsSignIn);
        Assert.False(inventory.Repositories[0].PublicAccessEnabled);
        Assert.Equal("Everyone who can sign in to GitHub", Assert.Single(inventory.Repositories[0].Grants).PrincipalName);
        Assert.DoesNotContain(gaps, static g => g.Contains("401", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Zendesk_IncludesArchivedTicketsAndTheAgentsWhoCanSeeThem()
    {
        var server = new Server(
            ("/api/v2/users.json?role[]=agent&role[]=admin&page[size]=100", """{"users":[{"id":1,"name":"Mina","role":"agent"}],"meta":{"has_more":true},"links":{"next":"https://git.example.gov.au/api/v2/users.json?after=1"}}""", null),
            ("/api/v2/users.json?after=1", """{"users":[{"id":2,"name":"Oli","role":"agent","ticket_restriction":"groups"}],"meta":{"has_more":false}}""", null),
            ("/api/v2/groups.json?page[size]=100", """{"groups":[{"id":7,"name":"Payroll"}]}""", null),
            ("/api/v2/group_memberships.json?page[size]=100", """{"group_memberships":[{"group_id":7,"user_id":2}]}""", null),
            ("/api/v2/help_center/articles.json?page[size]=100", """{"articles":[{"id":5,"title":"FAQ","user_segment_id":3},{"id":6,"title":"Open"}]}""", null),
            ("/api/v2/help_center/user_segments/3.json", """{"user_segment":{"name":"Customers","user_type":"signed_in_users"}}""", null),
            ("/api/v2/incremental/tickets/cursor.json?start_time=1", """{"end_of_stream":false,"after_url":"https://git.example.gov.au/api/v2/incremental/tickets/cursor.json?cursor=2","tickets":[{"id":10,"group_id":7,"subject":"One"}]}""", null),
            ("/api/v2/incremental/tickets/cursor.json?cursor=2", """{"end_of_stream":true,"after_url":"https://git.example.gov.au/x","tickets":[{"id":11,"status":"deleted"},{"id":12,"subject":"Two"}]}""", null));
        server.Refuse["/api/v2/help_center/articles/6.json"] = HttpStatusCode.Unauthorized;

        var (inventory, gaps) = await DiscoverAsync(new ZendeskSupportConnector(), server);

        Assert.Empty(gaps);
        Assert.Equal(["KB-5.md", "KB-6.md", "ZD-10.md", "ZD-12.md"], inventory.Assets.Select(static a => a.Name).Order(StringComparer.Ordinal));
        IEnumerable<string> Who(string name) => inventory.Assets.Single(a => a.Name == name).Grants.Select(static g => g.PrincipalName);
        Assert.Equal(["Agents who can see every ticket", "Zendesk group Payroll"], Who("ZD-10.md"));
        Assert.Equal(["People in the segment Customers"], Who("KB-5.md"));
        Assert.Equal(["Everyone who can sign in to the help centre"], Who("KB-6.md"));
        Assert.Equal(["zendesk:user:1"], inventory.Principals.Single(static p => p.Id == "zendesk:group:all-support-agents").MemberIds);
    }

    [Fact]
    public async Task ServiceNow_ReadsAttachmentsAndWhoHoldsTheRoles()
    {
        static string Table(string table, string query, string fields) => $"/api/now/{table}?sysparm_query={Escaped($"{query}ORDERBYsys_id")}&sysparm_display_value=true&sysparm_fields={fields}&sysparm_limit=1000";
        static (string, string, string?)[] Pages(string path, string rows) => [(path, $$"""{"result":[{{rows}}]}""", null), ($"{path}&sysparm_offset=1", """{"result":[]}""", null)];
        const string Rule = "sys_security_acl.name=incident^sys_security_acl.operation=read^sys_security_acl.active=true^";
        var server = new Server(
        [
            .. Pages(Table("table/sys_security_acl_role", Rule, "sys_user_role"), """{"sys_user_role":{"display_value":"itil"}}"""),
            .. Pages(Table("table/sys_user_has_role", "role.name=itil^user.active=true^", "user.sys_id,user.name,user.email"), """{"user.sys_id":"u1","user.name":"Mina"}"""),
            .. Pages(Table("table/incident", string.Empty, "sys_id,number,sys_updated_on"), """{"sys_id":"i1","number":"INC1"}"""),
            .. Pages(Table("attachment", "table_name=incident^", "sys_id,file_name,content_type,size_bytes,table_sys_id,sys_updated_on"), """{"sys_id":"f1","file_name":"pay.csv","size_bytes":"9","table_sys_id":"i1"}"""),
            ("/api/now/attachment/f1/file", "123 456 782", null),
        ]);
        var settings = new SourceSettings(Mode: "live", EndpointUrl: "https://git.example.gov.au/", DelegatedTokenEnvVar: TokenVariable, IncludeSites: ["incident"]);

        var (inventory, gaps) = await DiscoverAsync(new ServiceNowItsmConnector(), server, settings);

        Assert.Empty(gaps);
        Assert.Equal(["INC1.md", "pay.csv"], inventory.Assets.Select(static a => a.Name));
        Assert.All(inventory.Assets, static a => Assert.Equal("People with the role itil", Assert.Single(a.Grants).PrincipalName));
        Assert.Equal(["snow:user:u1"], inventory.Principals.Single(static p => p.Id == "snow:role:itil").MemberIds);
        var context = new ConnectorContext(new DataSourceConfig("src", "Source", ConnectorTypes.ServiceNowItsm, true, settings, "", ""), HttpHandler: server);
        Assert.Equal("123 456 782", Encoding.UTF8.GetString(await new ServiceNowItsmConnector().ReadAssetSampleAsync(context, inventory.Assets[1], 100)));
    }

    [Fact]
    public async Task Redmine_ReadsEveryIssueFileAndMember()
    {
        const string Issues = "/issues.json?project_id=hr&subproject_id=!*&status_id=*&include=attachments&sort=id&limit=100";
        var server = new Server(
            ("/projects.json?limit=100", """{"total_count":1,"projects":[{"identifier":"hr","name":"HR","is_public":false}]}""", null),
            ("/projects/hr/memberships.json?limit=100", """{"total_count":2,"memberships":[{"user":{"id":1,"name":"Mina"}}]}""", null),
            ("/projects/hr/memberships.json?limit=100&offset=1", """{"total_count":2,"memberships":[{"group":{"id":2,"name":"All staff"}}]}""", null),
            (Issues, """{"total_count":2,"issues":[{"id":1,"attachments":[{"id":8,"filename":"pay.csv","content_url":"http://internal/attachments/download/8/pay.csv"}]}]}""", null),
            ($"{Issues}&offset=1", """{"total_count":2,"issues":[{"id":2,"is_private":true}]}""", null),
            ("/projects/hr/wiki/index.json", """{"wiki_pages":[{"title":"Home"}]}""", null),
            ("/projects/hr/files.json", """{"files":[{"id":9,"filename":"plan.txt","content_url":"http://internal/attachments/download/9/plan.txt"}]}""", null));

        var (inventory, gaps) = await DiscoverAsync(new RedmineItsmConnector(), server);

        Assert.Empty(gaps);
        Assert.Equal(["issue-1.md", "issue-2.md", "pay.csv", "plan.txt", "wiki-Home.md"], inventory.Assets.Select(static a => a.Name).Order(StringComparer.Ordinal));
        Assert.Equal(["Mina", "All staff"], inventory.Assets.Single(static a => a.Name == "pay.csv").Grants.Select(static g => g.PrincipalName));
        Assert.Equal(["People allowed to see private issues in HR"], inventory.Assets.Single(static a => a.Name == "issue-2.md").Grants.Select(static g => g.PrincipalName));
    }

    [Fact]
    public async Task Notion_ReadsTablesAndDatabaseEntries()
    {
        static string Blocks(string id, string cursor = "") => $"/v1/blocks/{id}/children?page_size=100{cursor}";
        static string Text(string text) => $$"""{"rich_text":[{"plain_text":"{{text}}"}]}""";
        var server = new Server(
            ("""/v1/search {"filter":{"value":"page","property":"object"},"page_size":100}""", """{"has_more":true,"next_cursor":"s2","results":[]}""", null),
            ("""/v1/search {"filter":{"value":"page","property":"object"},"page_size":100,"start_cursor":"s2"}""", """{"has_more":false,"results":[{"id":"p1","parent":{"type":"database_id"}}]}""", null),
            ("/v1/pages/p1", """{"properties":{"Staff member":{"type":"title","title":[{"plain_text":"Mina"}]},"TFN":{"type":"number","number":123456782},"Contact":{"type":"email","email":"mina@agency.gov.au"},"Status":{"type":"select","select":{"id":"x","name":"Active","color":"red"}}}}""", null),
            (Blocks("p1"), $$"""{"has_more":true,"next_cursor":"b2","results":[{"id":"t","type":"table","table":{},"has_children":true}]}""", null),
            (Blocks("p1", "&start_cursor=b2"), $$"""{"has_more":false,"results":[{"id":"g","type":"toggle","toggle":{{Text("More")}},"has_children":true}]}""", null),
            (Blocks("t"), """{"results":[{"id":"r","type":"table_row","table_row":{"cells":[[{"plain_text":"In a table"}]]}}]}""", null),
            (Blocks("g"), $$"""{"results":[{"id":"q","type":"paragraph","paragraph":{{Text("In a toggle")}}}]}""", null));
        var connector = new NotionWorkspaceConnector();

        var (inventory, gaps) = await DiscoverAsync(connector, server);

        Assert.Empty(gaps);
        var page = Assert.Single(inventory.Assets);
        Assert.False(inventory.Principals.Single().BroadScope);
        var context = new ConnectorContext(new DataSourceConfig("src", "Source", ConnectorTypes.NotionWorkspace, true, new SourceSettings(Mode: "live", EndpointUrl: "https://git.example.gov.au/", DelegatedTokenEnvVar: TokenVariable), "", ""), HttpHandler: server);
        var text = Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(context, page, 4096));
        foreach (var expected in new[] { "TFN: 123456782", "Contact: mina@agency.gov.au", "Status: Active", "In a table", "In a toggle" }) Assert.Contains(expected, text, StringComparison.Ordinal);
    }

    private static async Task<string> ReadAsync(IDataConnector connector, Server server, DiscoveredAsset asset, SourceSettings settings) =>
        Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(new ConnectorContext(new DataSourceConfig("src", "Source", connector.ConnectorType, true, settings, "", ""), HttpHandler: server), asset, 4096));

    private static SourceSettings Live(string? project = null) => new(Mode: "live", EndpointUrl: "https://git.example.gov.au/", DelegatedTokenEnvVar: TokenVariable, ProjectId: project);

    [Fact]
    public async Task ArgoCd_TakesAccessFromProjectRolesAndFromWhatAVisitorIsShown()
    {
        var server = new Server(
            ("/api/v1/projects", """
                {"items":[{"metadata":{"name":"web"},"spec":{"roles":[
                  {"name":"readers","groups":["web-team"],"policies":["p, proj:web:readers, applications, get, web/*, allow"]},
                  {"name":"ci","jwtTokens":[{"iat":1}],"policies":["p, proj:web:ci, applications, *, web/shop, allow"]},
                  {"name":"kept-out","groups":["guests"],"policies":["p, proj:web:kept-out, applications, get, web/*, allow","p, proj:web:kept-out, applications, get, web/shop, deny"]},
                  {"name":"repos","groups":["repo-team"],"policies":["p, proj:web:repos, repositories, get, web/*, allow"]}]}}]}
                """, null),
            ("/api/v1/applications", """
                {"items":[
                  {"metadata":{"name":"shop","namespace":"argocd"},"spec":{"project":"web","source":{"plugin":{"env":[{"name":"API_KEY","value":"in-plugin"}]},"directory":{"jsonnet":{"extVars":[{"name":"dbPass","value":"in-jsonnet"}]}}}}},
                  {"metadata":{"name":"shop","namespace":"team-b"},"spec":{"project":"web"}}]}
                """, null));
        server.Visitor["/api/v1/applications"] = """{"items":[{"metadata":{"name":"shop","namespace":"argocd"}}]}""";

        var (inventory, gaps) = await DiscoverAsync(new ArgoCdGitOpsConnector(), server);

        Assert.Empty(gaps);
        Assert.Equal(["Anyone, without signing in", "web-team", "Tokens for the ci role in web", "People whose Argo CD role covers every project"], inventory.Assets[0].Grants.Select(static g => g.PrincipalName));
        Assert.DoesNotContain(inventory.Assets[1].Grants, static g => g.Anonymous);
        Assert.False(Assert.Single(inventory.Repositories).PublicAccessEnabled);
        var text = await ReadAsync(new ArgoCdGitOpsConnector(), server, inventory.Assets[0], Live());
        Assert.Contains("API_KEY: in-plugin", text, StringComparison.Ordinal);
        Assert.Contains("dbPass: in-jsonnet", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Buildkite_ReadsEveryPipelineAndTheTeamsThatCanOpenIt()
    {
        const string Home = "/v2/organizations/acme";
        var server = new Server(
            ($"{Home}/teams?per_page=1", """[{"id":"t1"}]""", null),
            ($"{Home}/teams?per_page=100", """[{"id":"t1","name":"Payments","default":false}]""", $"{Home}/teams?page=2"),
            ($"{Home}/teams?page=2", """[{"id":"t2","name":"New starters","default":true}]""", null),
            ($"{Home}/teams/t1/members?per_page=100", """[{"user_id":"u1","user_name":"Mina"}]""", null),
            ($"{Home}/teams/t1/pipelines?per_page=100", """[{"pipeline_id":"p1","access_level":"manage_build_and_read"}]""", null),
            ($"{Home}/teams/t2/members?per_page=100", "[]", null),
            ($"{Home}/teams/t2/pipelines?per_page=100", """[{"pipeline_id":"p2","access_level":"read_only"}]""", null),
            ($"{Home}/pipelines?per_page=100", """[{"id":"p1","slug":"pay","name":"Pay","steps":[{"command":"deploy --key abc","env":{"TOKEN":"xyz"}}]}]""", $"{Home}/pipelines?page=2"),
            ($"{Home}/pipelines?page=2", """[{"id":"p2","slug":"docs","name":"Docs","configuration":"steps: []","provider":{"settings":{"build_pull_request_forks":true}}}]""", null));

        var (inventory, gaps) = await DiscoverAsync(new BuildkiteCiConnector(), server, Live("acme"));

        Assert.Empty(gaps);
        Assert.Equal(["Payments:write", "New starters:read"], inventory.Assets.SelectMany(static a => a.Grants).Select(static g => $"{g.PrincipalName}:{g.Permission}"));
        Assert.True(inventory.Principals.Single(static p => p.DisplayName == "New starters").BroadScope);
        Assert.Contains("TOKEN: xyz", await ReadAsync(new BuildkiteCiConnector(), server, inventory.Assets[0], Live("acme")), StringComparison.Ordinal);
        Assert.Contains("Docs", Assert.Single(inventory.Warnings), StringComparison.Ordinal); // Private, so nobody outside is certain.

        server.Refuse[$"{Home}/teams?per_page=1"] = HttpStatusCode.Forbidden;
        (inventory, gaps) = await DiscoverAsync(new BuildkiteCiConnector(), server, Live("acme"));
        Assert.Contains("403", Assert.Single(gaps), StringComparison.Ordinal);
        Assert.All(inventory.Assets, static a => Assert.Equal("People in acme who can open the pipeline", Assert.Single(a.Grants).PrincipalName));
    }

    [Fact]
    public async Task Jenkins_ReadsJobsInFoldersAndEveryBuildThatIsKept()
    {
        const string Jobs = "api/json?tree=jobs[name,description,jobs[name]]";
        const string Builds = "api/json?tree=allBuilds[number,timestamp,duration,artifacts[relativePath]]{0,5001}";
        static string Path(string path) => new Uri($"https://ci.example/{path}").PathAndQuery;
        var server = new Server(
            (Path(Jobs), """{"jobs":[{"name":"web"},{"name":"hr","jobs":[{"name":"pay run"}]}]}""", null),
            (Path($"job/hr/{Jobs}"), """{"jobs":[{"name":"pay run","jobs":[{"name":"feature%2Fx"}]}]}""", null),
            (Path($"job/hr/job/pay%20run/{Jobs}"), """{"jobs":[{"name":"feature%2Fx"}]}""", null),
            (Path($"job/web/{Builds}"), """{"allBuilds":[{"number":1,"timestamp":1000,"duration":1000}]}""", null),
            (Path($"job/hr/job/pay%20run/job/feature%252Fx/{Builds}"), """{"allBuilds":[{"number":8,"timestamp":9000,"duration":0,"artifacts":[{"relativePath":"out/pay list.csv"}]},{"number":7,"timestamp":5000,"duration":0}]}""", null),
            ("/job/hr/job/pay%20run/job/feature%252Fx/8/artifact/out/pay%20list.csv", "123 456 782", null));
        server.Visitor[Path(Jobs)] = """{"jobs":[{"name":"web"}]}""";

        var (inventory, gaps) = await DiscoverAsync(new JenkinsCiConnector(), server);

        Assert.Empty(gaps);
        Assert.Equal(
            ["/web/config.xml", "/hr/pay run/feature%2Fx/config.xml", "/hr/pay run/feature%2Fx/builds/8/console.log", "/hr/pay run/feature%2Fx/builds/8/out/pay list.csv", "/hr/pay run/feature%2Fx/builds/7/console.log", "/web/builds/1/console.log"],
            inventory.Assets.Select(static a => a.Path));

        // A visitor can open the job and its logs, but was refused its settings.
        Assert.Equal(["/web/builds/1/console.log"], inventory.Assets.Where(static a => a.Grants.Any(static g => g.Anonymous)).Select(static a => a.Path));
        Assert.Equal([true, false], inventory.Repositories.Select(static r => r.PublicAccessEnabled));
        Assert.Equal("123 456 782", await ReadAsync(new JenkinsCiConnector(), server, inventory.Assets[3], Live()));
    }

    [Fact]
    public async Task Terraform_ReadsStateAndVariableSetsAndTheTeamsThatCanSeeThem()
    {
        const string Home = "/api/v2/organizations/acme";
        var server = new Server(
            ($"{Home}/teams?page%5Bsize%5D=100", """{"data":[{"id":"t0","attributes":{"name":"owners","users-count":2}},{"id":"t1","attributes":{"name":"Web","users-count":5}}],"meta":{"pagination":{"next-page":2}}}""", null),
            ($"{Home}/teams?page%5Bsize%5D=100&page%5Bnumber%5D=2", """{"data":[{"id":"t2","attributes":{"name":"Audit","users-count":3}}],"meta":{"pagination":{"next-page":null}}}""", null),
            ($"{Home}/workspaces?page%5Bsize%5D=100", """
                {"data":[{"id":"ws1","attributes":{"name":"shop","latest-change-at":"2026-12-01T00:00:00Z"},
                  "relationships":{"project":{"data":{"id":"prj1"}},"current-state-version":{"data":{"id":"sv1"}}}}],"meta":{"pagination":{"next-page":null}}}
                """, null),
            ("/api/v2/team-workspaces?filter%5Bworkspace%5D%5Bid%5D=ws1&page%5Bsize%5D=100", """{"data":[{"attributes":{"variables":"write","state-versions":"read-outputs"},"relationships":{"team":{"data":{"id":"t1"}}}}]}""", null),
            ("/api/v2/team-projects?filter%5Bproject%5D%5Bid%5D=prj1&page%5Bsize%5D=100", """{"data":[{"attributes":{"workspace-access":{"variables":"none","state-versions":"read"}},"relationships":{"team":{"data":{"id":"t2"}}}}]}""", null),
            ($"{Home}/varsets?page%5Bsize%5D=100", """{"data":[{"id":"vs1","attributes":{"name":"Shared keys","global":true}}]}""", null),
            ("/api/v2/varsets/vs1/relationships/vars", """{"data":[{"attributes":{"key":"KEY","value":"abc","sensitive":false}},{"attributes":{"key":"HIDDEN","value":null,"sensitive":true}}]}""", null),
            ("/api/v2/workspaces/ws1/current-state-version", """{"data":{"attributes":{"hosted-state-download-url":"https://git.example.gov.au/_archivist/v1/object/x?sig=1"}}}""", null),
            ("/_archivist/v1/object/x?sig=1", """{"resources":[{"password":"S3cret"}]}""", null));
        var connector = new TerraformCloudConnector();

        var (inventory, gaps) = await DiscoverAsync(connector, server, Live("acme"));

        Assert.Empty(gaps);
        Assert.Equal(
            ["workspace-shop.env: owners, Web", "shop.tfstate: owners, Audit", "variable-set-Shared keys.env: owners, Web"],
            inventory.Assets.Select(static a => $"{a.Name}: {string.Join(", ", a.Grants.Select(static g => g.PrincipalName.Replace(" (Terraform team)", string.Empty, StringComparison.Ordinal)))}"));
        Assert.Contains("S3cret", await ReadAsync(connector, server, inventory.Assets[1], Live("acme")), StringComparison.Ordinal);
        Assert.EndsWith("KEY=abc\n", await ReadAsync(connector, server, inventory.Assets[2], Live("acme")), StringComparison.Ordinal);
    }

    private static string Readers(ConnectorInventory inventory) => string.Join("; ", inventory.Repositories.Select(static r => $"{r.Name}: {string.Join(", ", r.Grants.Select(static g => $"{g.PrincipalName} {g.Permission}"))}"));

    [Fact]
    public async Task Artifactory_TakesAccessFromItsOwnPermissions()
    {
        var server = new Server(
            ("/api/repositories", """[{"key":"releases","type":"LOCAL","packageType":"Generic"},{"key":"all","type":"VIRTUAL"},{"key":"images","type":"LOCAL","packageType":"Docker"}]""", null),
            ("/api/storage/releases?permissions", """{"principals":{"users":{"mina":["r","w","m"],"anonymous":["r"]},"groups":{"readers":["r"],"build":["w"]}}}""", null),
            ("/api/security/groups/readers?includeUsers=true", """{"name":"readers","autoJoin":true,"userNames":["mina","oli"]}""", null),
            ("/api/storage/releases?list&deep=1", """{"files":[{"uri":"/app.jar","size":9},{"uri":"/pay list.xlsx","size":7,"lastModified":"2026-01-02T00:00:00Z"}]}""", null),
            ("/releases/pay%20list.xlsx", "content", null));
        server.Visitor["/api/storage/releases"] = "{}";

        var (inventory, gaps) = await DiscoverAsync(new ArtifactRepoConnector(), server);

        Assert.Empty(gaps);
        Assert.Equal("Artifactory: releases: Anyone, without signing in read, mina admin, readers read", Readers(inventory).Replace(";", ",", StringComparison.Ordinal));
        Assert.True(inventory.Principals.Single(static p => p.DisplayName == "readers") is { BroadScope: true, MemberCount: 2 });
        Assert.Contains("images", Assert.Single(inventory.Warnings), StringComparison.Ordinal);
        Assert.Equal("content", await ReadAsync(new ArtifactRepoConnector(), server, Assert.Single(inventory.Assets), Live()));
    }

    [Fact]
    public async Task Nexus_WorksOutWhichRolesCanReadARepository()
    {
        var settings = Live() with { Branch = "nexus" };
        var server = new Server(
            ("/service/rest/v1/repositories", """[{"name":"raw","type":"hosted","format":"raw"},{"name":"everything","type":"group","format":"raw"}]""", null),
            ("/service/rest/v1/security/roles", """
                [{"id":"nx-admin","name":"nx-admin","privileges":["nx-all"],"roles":[]},{"id":"dev","name":"Developers","privileges":[],"roles":["raw-reader"]},
                 {"id":"raw-reader","name":"Raw reader","privileges":["raw-read"],"roles":["dev"]},{"id":"maven","name":"Maven","privileges":["maven-read"],"roles":[]}]
                """, null),
            ("/service/rest/v1/security/privileges", """
                [{"type":"wildcard","name":"nx-all","pattern":"nexus:*"},{"type":"repository-view","name":"raw-read","format":"raw","repository":"*","actions":["READ"]},
                 {"type":"repository-view","name":"maven-read","format":"maven2","repository":"*","actions":["READ"]}]
                """, null),
            ("/service/rest/v1/security/users", """[{"userId":"mina","firstName":"Mina","lastName":"Lee","roles":["dev"]},{"userId":"anonymous","roles":["dev"]}]""", null),
            ("/service/rest/v1/assets?repository=raw", """{"items":[{"path":"/a.csv"}],"continuationToken":"n2"}""", null),
            ("/service/rest/v1/assets?repository=raw&continuationToken=n2", """{"items":[{"path":"/b.csv","uploader":"mina"}],"continuationToken":null}""", null));
        server.Visitor["/service/rest/v1/assets?repository=raw"] = """{"items":[],"continuationToken":null}"""; // Allowed to ask, and shown nothing.

        var (inventory, gaps) = await DiscoverAsync(new ArtifactRepoConnector(), server, settings);

        Assert.Empty(gaps);
        Assert.Equal(["a.csv", "b.csv"], inventory.Assets.Select(static a => a.Name));
        Assert.Equal("Nexus: raw: People with the role nx-admin read, People with the role Developers read, People with the role Raw reader read", Readers(inventory));
        Assert.Equal(["nexus:user:mina"], inventory.Principals.Single(static p => p.Id == "nexus:role:dev").MemberIds);
    }

    [Fact]
    public async Task Registry_SwapsCredentialsForAPassAndReadsEveryImage()
    {
        static string Digest(char c) => $"sha256:{new string(c, 64)}";
        static string Manifest(char c, string type = "application/vnd.oci.image.config.v1+json") => $$"""{"config":{"mediaType":"{{type}}","digest":"{{Digest(c)}}"} }""";
        var settings = new SourceSettings(Mode: "live", EndpointUrl: "https://git.example.gov.au/", DelegatedTokenEnvVar: "RIFFLE_TEST_REGISTRY");
        Environment.SetEnvironmentVariable("RIFFLE_TEST_REGISTRY", "robot:made-up");
        try
        {
            var server = new Server(
                ("/token?service=registry&scope=registry%3Acatalog%3A%2A", """{"token":"short-lived"}""", null),
                ("/token?service=registry&scope=repository%3Aweb%2Fshop%3Apull", """{"access_token":"short-lived"}""", null),
                ("/v2/_catalog?n=100", """{"repositories":["web/shop"]}""", null),
                ("/v2/web/shop/tags/list?n=100", """{"tags":["1.0","1.0-again","chart"]}""", "/v2/web/shop/tags/list?last=chart&n=100"),
                ("/v2/web/shop/tags/list?last=chart&n=100", """{"tags":["2.0"]}""", null),
                ("/v2/web/shop/manifests/1.0", Manifest('a'), null),
                ("/v2/web/shop/manifests/1.0-again", Manifest('a'), null),
                ("/v2/web/shop/manifests/chart", Manifest('c', "application/vnd.cncf.helm.config.v1+json"), null),
                ("/v2/web/shop/manifests/2.0", $$"""{"manifests":[{"digest":"{{Digest('d')}}","platform":{"os":"windows"} },{"digest":"{{Digest('e')}}","platform":{"os":"linux"} }] }""", null),
                ($"/v2/web/shop/manifests/{Uri.EscapeDataString(Digest('e'))}", Manifest('b'), null),
                ($"/v2/web/shop/blobs/{Digest('b')}", """{"config":{"Env":["KEY=abc"],"Cmd":["serve","--password=x"]}}""", null)) { Pass = "short-lived" };

            var (inventory, gaps) = await DiscoverAsync(new OciRegistryConnector(), server, settings);

            Assert.Empty(gaps);
            Assert.Equal(["shop-1.0.env", "shop-2.0.env"], inventory.Assets.Select(static a => a.Name));
            var text = await ReadAsync(new OciRegistryConnector(), server, inventory.Assets[1], settings);
            Assert.Contains("KEY=abc", text, StringComparison.Ordinal);
            Assert.Contains("CMD=serve --password=x", text, StringComparison.Ordinal);
        }
        finally
        {
            Environment.SetEnvironmentVariable("RIFFLE_TEST_REGISTRY", null);
        }
    }

    [Fact]
    public async Task Harbor_SaysWhoIsInEachProject()
    {
        var server = new Server(
            ("/api/v2.0/systeminfo", """{"auth_mode":"ldap_auth"}""", null),
            ("/api/v2.0/projects?page_size=100", """[{"name":"web"}]""", null),
            ("/api/v2.0/projects/web/members?page_size=100", """[{"entity_name":"mina","entity_type":"u"},{"entity_name":"Domain Users","entity_type":"g"}]""", null),
            ("/api/v2.0/projects/web/repositories?page_size=100", """[{"name":"web/shop"}]""", "/api/v2.0/projects/web/repositories?page=2"),
            ("/api/v2.0/projects/web/repositories?page=2", """[{"name":"web/blog"}]""", null));
        server.Visitor["/v2/web/blog/tags/list?n=1"] = """{"tags":["1"]}""";

        var (inventory, gaps) = await DiscoverAsync(new OciRegistryConnector(), server);

        Assert.Empty(gaps);
        Assert.Equal("Container images: web/shop: mina read, Domain Users read; Container images: web/blog: Anyone, without signing in read, mina read, Domain Users read", Readers(inventory));
        Assert.True(inventory.Principals.Single(static p => p.DisplayName == "Domain Users").BroadScope);
    }

    [Fact]
    public async Task Airflow3_ReadsRolesAndEveryPage()
    {
        var server = new Server(
            ("/api/v2/variables?limit=100", """{"variables":[{"key":"a","value":"1"}],"total_entries":2}""", null),
            ("/api/v2/variables?limit=100&offset=1", """{"variables":[{"key":"b","value":null}],"total_entries":2}""", null),
            ("/api/v2/connections?limit=100", """{"connections":[{"connection_id":"db"}],"total_entries":1}""", null),
            ("/api/v2/dags?limit=100&exclude_stale=false", """{"dags":[{"dag_id":"pay","fileloc":"/x.py","owners":["mina"]},{"dag_id":"pay-too","fileloc":"/x.py"}],"total_entries":2}""", null),
            ("/api/v2/dagSources/pay", """{"content":"password = 'x'"}""", null),
            ("/auth/fab/v1/roles?limit=1", """{"roles":[]}""", null),
            ("/auth/fab/v1/users?limit=100", """{"users":[{"username":"mina","roles":[{"name":"Op"}]}],"total_entries":1}""", null),
            ("/auth/fab/v1/roles?limit=100", """
                {"roles":[{"name":"Op","actions":[{"action":{"name":"can_read"},"resource":{"name":"Variables"}},{"action":{"name":"can_read"},"resource":{"name":"DAG Code"}},{"action":{"name":"can_read"},"resource":{"name":"DAG:pay"}}]},
                          {"name":"Viewer","actions":[{"action":{"name":"can_edit"},"resource":{"name":"Variables"}},{"action":{"name":"can_read"},"resource":{"name":"DAG Code"}}]}],"total_entries":2}
                """, null));
        server.Visitor["/api/v2/version"] = """{"version":"3.1.0"}""";

        var (inventory, gaps) = await DiscoverAsync(new AirflowVarsConnector(), server);

        Assert.Empty(gaps);
        Assert.Equal(
            ["a.env: People with the role Op", "b.env: People with the role Op", "db.connection.txt: ", "pay.py: People with the role Op"],
            inventory.Assets.Select(static a => $"{a.Name}: {string.Join(", ", a.Grants.Select(static g => g.PrincipalName))}"));
        Assert.Equal("password = 'x'", await ReadAsync(new AirflowVarsConnector(), server, inventory.Assets[3], Live()));
    }

    [Fact]
    public async Task Octopus_ReadsStepsAndTheTeamsWhoseRoleCoversThem()
    {
        var server = new Server(
            ("/api/spaces/all", """[{"Id":"Spaces-1","Name":"Default"}]""", null),
            ("/api/userroles/all", """
                [{"Id":"userroles-admin","GrantedSystemPermissions":["AdministerSystem"]},{"Id":"userroles-dev","GrantedSpacePermissions":["VariableView","ProcessView"]},{"Id":"userroles-other","GrantedSpacePermissions":["TaskView"]}]
                """, null),
            ("/api/users?take=1000", """{"Items":[{"Id":"Users-1","DisplayName":"Mina","IsActive":true}],"Links":{"Page.Next":"/api/users?skip=1000"}}""", null),
            ("/api/users?skip=1000", """{"Items":[{"Id":"Users-2","DisplayName":"Oli","IsActive":true}],"Links":{}}""", null),
            ("/api/teams?spaces=all&includeSystem=true&take=1000", """
                {"Items":[{"Id":"teams-everyone","Name":"Everyone"},{"Id":"Teams-1","Name":"Admins","MemberUserIds":["Users-1"]},{"Id":"Teams-2","Name":"Pay","MemberUserIds":["Users-2"]},{"Id":"Teams-3","Name":"Other"}],"Links":{}}
                """, null),
            ("/api/scopeduserroles?spaces=all&includeSystem=true&take=1000", """
                {"Items":[{"TeamId":"Teams-1","SpaceId":null,"UserRoleId":"userroles-admin"},{"TeamId":"Teams-2","SpaceId":"Spaces-1","UserRoleId":"userroles-dev","ProjectIds":["Projects-1"]},
                          {"TeamId":"Teams-3","SpaceId":"Spaces-1","UserRoleId":"userroles-dev","ProjectIds":["Projects-2"]},{"TeamId":"teams-everyone","SpaceId":"Spaces-1","UserRoleId":"userroles-other"}],"Links":{}}
                """, null),
            ("/api/Spaces-1/libraryvariablesets/all", "[]", null),
            ("/api/Spaces-1/projects/all", """[{"Id":"Projects-1","Name":"Payroll","VariableSetId":"variableset-1","DeploymentProcessId":"process-1"}]""", null),
            ("/api/Spaces-1/deploymentprocesses/process-1", """{"Steps":[{"Name":"Run","Actions":[{"Name":"Script","Properties":{"Octopus.Action.Script.ScriptBody":"$key = 'abc'","Hidden":{"HasValue":true}}}]}]}""", null));

        var (inventory, gaps) = await DiscoverAsync(new OctopusDeployConnector(), server, Live() with { ProjectId = null });

        Assert.Empty(gaps);
        Assert.Equal(["project-Payroll-vars.env", "Payroll-steps.txt"], inventory.Assets.Select(static a => a.Name));
        Assert.All(inventory.Assets, static a => Assert.Equal(["Admins (Octopus team)", "Pay (Octopus team)"], a.Grants.Select(static g => g.PrincipalName)));
        var text = await ReadAsync(new OctopusDeployConnector(), server, inventory.Assets[1], Live());
        Assert.Contains("$key = 'abc'", text, StringComparison.Ordinal);
        Assert.DoesNotContain("Hidden", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task SonarQube_ReadsEveryFileAndWhoMaySeeTheCode()
    {
        static string Paging(int page, int total) => $$"""  "paging":{"pageIndex":{{page}},"pageSize":1,"total":{{total}}}  """;
        var server = new Server(
            ("/api/components/search_projects?ps=100", $$"""{ {{Paging(1, 2)}},"components":[{"key":"web","visibility":"public"}]}""", null),
            ("/api/components/search_projects?ps=100&p=2", $$"""{ {{Paging(2, 2)}},"components":[{"key":"hr","visibility":"private"}]}""", null),
            ("/api/permissions/groups?projectKey=hr&permission=codeviewer&ps=100", $$"""{ {{Paging(1, 2)}},"groups":[{"name":"sonar-users"}]}""", null),
            ("/api/permissions/groups?projectKey=hr&permission=codeviewer&ps=100&p=2", $$"""{ {{Paging(2, 2)}},"groups":[{"name":"hr-devs"}]}""", null),
            ("/api/permissions/users?projectKey=hr&permission=codeviewer&ps=100", $$"""{ {{Paging(1, 1)}},"users":[{"login":"mina","name":"Mina"}]}""", null),
            ("/api/components/tree?component=hr&qualifiers=FIL,UTS&ps=100", $$"""{ {{Paging(1, 2)}},"components":[{"key":"hr:a.cs","path":"a.cs"}]}""", null),
            ("/api/components/tree?component=hr&qualifiers=FIL,UTS&ps=100&p=2", $$"""{ {{Paging(2, 2)}},"components":[{"key":"hr:b.cs","path":"b.cs"}]}""", null));
        server.Visitor["/none"] = "{}";

        var (inventory, gaps) = await DiscoverAsync(new SonarQubeCodeConnector(), server);

        Assert.Empty(gaps);
        Assert.Equal(["a.cs", "b.cs"], inventory.Assets.Select(static a => a.Name));
        Assert.Equal("SonarQube: web: Everyone who can sign in to SonarQube read; SonarQube: hr: sonar-users read, hr-devs read, Mina read", Readers(inventory));
        Assert.All(inventory.Repositories, static r => Assert.False(r.PublicAccessEnabled));
    }

    [Fact]
    public async Task Sentry_ReadsEveryEventAndTheTeamsOfAProject()
    {
        const string Home = "/api/0/projects/acme/web";
        var server = new Server(
            ("/api/0/projects/", """[{"slug":"web","name":"Web","organization":{"slug":"acme"}}]""", null),
            ($"{Home}/", """{"dataScrubber":false}""", null),
            ("/api/0/organizations/acme/", """{"openMembership":false}""", null),
            ($"{Home}/teams/", """[{"slug":"shop","name":"Shop","memberCount":2}]""", null),
            ("/api/0/teams/acme/shop/members/", """[{"email":"mina@example.gov.au","name":"Mina"}]""", "/api/0/teams/acme/shop/members/?cursor=2"),
            ("/api/0/teams/acme/shop/members/?cursor=2", """[{"email":"oli@example.gov.au","name":"Oli"}]""", null),
            ($"{Home}/issues/?query=&limit=100", """[{"id":"1","shortId":"WEB-1"}]""", $"{Home}/issues/?cursor=2"),
            ($"{Home}/issues/?cursor=2", """[{"id":"2","shortId":"WEB-2"}]""", null),
            ("/api/0/issues/1/events/?full=true", """[{"user":"first"}]""", "/api/0/issues/1/events/?cursor=2"),
            ("/api/0/issues/1/events/?cursor=2", """[{"user":"second"}]""", null));

        var (inventory, gaps) = await DiscoverAsync(new SentryEventsConnector(), server);

        Assert.Empty(gaps);
        Assert.Equal(["issue-WEB-1.jsonl", "issue-WEB-2.jsonl"], inventory.Assets.Select(static a => a.Name));
        Assert.Equal("Sentry: Web: Shop (Sentry team) read", Readers(inventory));
        Assert.Equal(["sentry:user:mina@example.gov.au", "sentry:user:oli@example.gov.au"], inventory.Principals.Single(static p => p.Type == "group").MemberIds);
        Assert.Single(inventory.Warnings);
        Assert.Equal("{\"user\":\"first\"}\n{\"user\":\"second\"}\n", await ReadAsync(new SentryEventsConnector(), server, inventory.Assets[0], Live()));
    }

    [Fact]
    public async Task Kubernetes_WorksOutWhoCanReadEachObject()
    {
        const string Rules = "/apis/rbac.authorization.k8s.io/v1";
        static string Rule(string name, string resource, string verbs, string more = "") => $$"""{"metadata":{"name":"{{name}}","namespace":"pay"},"rules":[{"apiGroups":[""],"resources":["{{resource}}"],"verbs":[{{verbs}}]{{more}} }] }""";
        static string Bind(string kind, string role, string subjects, string place = "pay") => $$"""{"metadata":{"namespace":"{{place}}"},"roleRef":{"kind":"{{kind}}","name":"{{role}}"},"subjects":[{{subjects}}] }""";
        var server = new Server(
            ($"{Rules}/clusterrolebindings?limit=1", """{"items":[]}""", null),
            ($"{Rules}/clusterroles?limit=500", $$"""{"items":[{{Rule("view", "configmaps", "\"get\",\"list\"")}},{{Rule("secrets", "secrets", "\"get\"")}}],"metadata":{"continue":"c2"} }""", null),
            ($"{Rules}/clusterroles?limit=500&continue=c2", """{"items":[{"metadata":{"name":"cluster-admin"},"rules":[{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}]}]}""", null),
            ($"{Rules}/roles?limit=500", $$"""{"items":[{{Rule("one", "configmaps", "\"get\"", ",\"resourceNames\":[\"rates\"]")}},{{Rule("writer", "configmaps", "\"update\"")}}]}""", null),
            ($"{Rules}/clusterrolebindings?limit=500", $$"""{"items":[{{Bind("ClusterRole", "cluster-admin", """{"kind":"Group","name":"system:masters"}""")}},{{Bind("ClusterRole", "secrets", """{"kind":"User","name":"sam"}""")}}]}""", null),
            ($"{Rules}/rolebindings?limit=500", $$"""
                {"items":[{{Bind("ClusterRole", "view", """{"kind":"User","name":"mina"},{"kind":"Group","name":"system:authenticated"}""")}},{{Bind("Role", "one", """{"kind":"ServiceAccount","name":"web"}""")}},
                          {{Bind("Role", "writer", """{"kind":"User","name":"writer"}""")}},{{Bind("ClusterRole", "view", """{"kind":"User","name":"other-place"}""", "elsewhere")}}]}
                """, null),
            ("/api/v1/namespaces?limit=500", """{"items":[{"metadata":{"name":"pay"}}]}""", null),
            ("/api/v1/namespaces/pay/configmaps?limit=100", """{"items":[{"metadata":{"name":"app","managedFields":[{"time":"2026-01-01T00:00:00Z"},{"time":"2026-03-01T00:00:00Z"}]},"data":{"a":"1"}}],"metadata":{"continue":"more"}}""", null),
            ("/api/v1/namespaces/pay/configmaps?limit=100&continue=more", """{"items":[{"metadata":{"name":"rates"},"data":{"b":"2"}}]}""", null),
            ("/api/v1/namespaces/pay/configmaps/app", """{"data":{"KEY":"abc","app.ini":"user=x\npassword=y\n"}}""", null),
            ("/apis/batch/v1/namespaces/pay/cronjobs?limit=100", """
                {"items":[{"metadata":{"name":"nightly"},"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"run","args":["--token=t"],"env":[{"name":"TFN","value":"123 456 782"},{"name":"SAFE","valueFrom":{"secretKeyRef":{}}}]}]}}}}}},
                          {"metadata":{"name":"quiet"},"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"run"}]}}}}}}]}
                """, null));
        server.Visitor["/none"] = "{}";

        var (inventory, gaps) = await DiscoverAsync(new KubernetesClusterConnector(), server);

        Assert.Empty(gaps);
        Assert.Equal(
            [
                "app.env: Cluster administrators, mina, Every account and workload in the cluster",
                "rates.env: Cluster administrators, mina, Every account and workload in the cluster, pay/web (service account)",
                "nightly-cronjob.env: Cluster administrators",
            ],
            inventory.Assets.Select(static a => $"{a.Name}: {string.Join(", ", a.Grants.Select(static g => g.PrincipalName))}"));
        Assert.Equal("2026-03-01T00:00:00Z", inventory.Assets[0].LastModifiedAt);
        Assert.EndsWith("KEY=abc\n# app.ini\nuser=x\npassword=y\n\n", await ReadAsync(new KubernetesClusterConnector(), server, inventory.Assets[0], Live()), StringComparison.Ordinal);
        Assert.Equal("# run\ncommand: --token=t\nTFN=123 456 782\n", await ReadAsync(new KubernetesClusterConnector(), server, inventory.Assets[2], Live()));
    }

    [Fact]
    public async Task Nomad_ReadsEveryNamespaceAndThePoliciesThatCoverIt()
    {
        var server = new Server(
            ("/v1/jobs?namespace=*&per_page=100", """[{"ID":"web","Namespace":"default","SubmitTime":1767225600000000000},{"ID":"pay","Namespace":"prod-pay"}]""", null),
            ("/v1/acl/policies", """[{"Name":"ops"},{"Name":"kept-out"},{"Name":"anonymous"}]""", null),
            ("/v1/acl/policy/ops", """{"RulesJSON":{"Namespaces":[{"Name":"*","Capabilities":["read-job"]}]}}""", null),
            ("/v1/acl/policy/kept-out", """{"RulesJSON":{"Namespaces":[{"Name":"*","Policy":"read"},{"Name":"prod-*","Capabilities":["deny"]}]}}""", null),
            ("/v1/acl/roles", """[{"ID":"r1","Policies":[{"Name":"ops"}]}]""", null),
            ("/v1/acl/tokens?per_page=100", """[{"AccessorID":"t1","Name":"CI","Type":"client","Roles":[{"ID":"r1"}]},{"AccessorID":"t2","Name":"Root","Type":"management"}]""", null));
        server.Visitor["/none"] = "{}";

        var (inventory, gaps) = await DiscoverAsync(new NomadJobsConnector(), server);

        Assert.Empty(gaps);
        Assert.Equal(
            ["web.env: Management tokens in Nomad, Tokens with the policy ops, Tokens with the policy kept-out", "pay.env: Management tokens in Nomad, Tokens with the policy ops"],
            inventory.Assets.Select(static a => $"{a.Name}: {string.Join(", ", a.Grants.Select(static g => g.PrincipalName))}"));
        Assert.Equal(["nomad:token:t1"], inventory.Principals.Single(static p => p.Id == "nomad:policy:ops").MemberIds);
        Assert.StartsWith("2026-01-01", inventory.Assets[0].LastModifiedAt, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("""key_prefix "" { policy = "deny" } key_prefix "services/" { policy = "read" }""", "services/pay/db", true)]
    [InlineData("""key_prefix "" { policy = "write" } key_prefix "services/pay" { policy = "deny" }""", "services/pay/db", false)]
    [InlineData("""key_prefix "services/" { policy = "deny" } key "services/pay/db" { policy = "read" }""", "services/pay/db", true)]
    [InlineData("""key_prefix "services/" { policy = "list" }""", "services/pay/db", false)]
    [InlineData("""node_prefix "" { policy = "read" }""", "services/pay/db", false)]
    [InlineData("""{"key_prefix":{"services/":{"policy":"read"}}}""", "services/pay/db", true)]
    public void Consul_FollowsTheClosestRule(string rules, string key, bool expected) =>
        Assert.Equal(expected, ConsulKvConnector.Reads(ConsulKvConnector.ReadRules(rules), key));

    [Fact]
    public async Task Consul_ReadsEveryKeyAndThePoliciesThatCoverIt()
    {
        static string Value(string key, string value) => $$"""{"Key":"{{key}}","Value":"{{Convert.ToBase64String(Encoding.UTF8.GetBytes(value))}}"}""";
        var server = new Server(
            ("/v1/kv/?keys=true", """["motd","apps/pay/db","apps/pay/deep/er","apps/web/port"]""", null),
            ("/v1/acl/policies", """[{"ID":"p1"},{"ID":"p2"}]""", null),
            ("/v1/acl/policy/p1", """{"Name":"pay","Rules":"key_prefix \"apps/pay\" { policy = \"read\" }"}""", null),
            ("/v1/acl/policy/p2", """{"Name":"all","Rules":"key_prefix \"\" { policy = \"write\" }"}""", null),
            ("/v1/acl/roles", """[{"ID":"r1","Policies":[{"ID":"p1"}]}]""", null),
            ("/v1/acl/tokens", """[{"AccessorID":"t1","Description":"CI","Roles":[{"ID":"r1"}]}]""", null),
            ("/v1/kv/motd", $"[{Value("motd", "hello")}]", null),
            ("/v1/kv/apps/pay/?recurse=true", $"[{Value("apps/pay/db", "secret")},{Value("apps/pay/deep/er", "more")},{Value("apps/pay/blob", "a\0b")}]", null));
        server.Visitor["/v1/kv/?keys=true"] = """["apps/web/port","apps/pay/db"]""";
        server.Visitor["/v1/kv/apps/web/port"] = "[{}]"; // The other name is shown, but not its value.

        var (inventory, gaps) = await DiscoverAsync(new ConsulKvConnector(), server);

        Assert.Empty(gaps);
        Assert.Equal(
            ["keys-outside-folders.env: Tokens with the policy all", "apps_pay.env: Tokens with the policy pay, Tokens with the policy all", "apps_web.env: Anyone, without signing in, Tokens with the policy all"],
            inventory.Assets.Select(static a => $"{a.Name}: {string.Join(", ", a.Grants.Select(static g => g.PrincipalName))}"));
        Assert.Equal(["consul:token:t1"], inventory.Principals.Single(static p => p.Id == "consul:policy:p1").MemberIds);
        Assert.EndsWith("motd=hello\n", await ReadAsync(new ConsulKvConnector(), server, inventory.Assets[0], Live()), StringComparison.Ordinal);
        Assert.EndsWith("db=secret\ner=more\n", await ReadAsync(new ConsulKvConnector(), server, inventory.Assets[1], Live()), StringComparison.Ordinal);
        Assert.True(inventory.Assets[1].Metadata!.ContainsKey(DiscoveredAsset.SampledKey)); // One value is not text.
    }

    [Fact]
    public async Task Etcd_SignsInAndReadsEveryKeyAndRole()
    {
        static string B(string text) => Convert.ToBase64String(Encoding.UTF8.GetBytes(text));
        static string Range(string from, string to, bool keysOnly, int limit) => $$"""/v3/kv/range {"key":"{{B(from)}}","range_end":"{{B(to)}}","keys_only":{{(keysOnly ? "true" : "false")}},"limit":{{limit}}}""";
        Environment.SetEnvironmentVariable("RIFFLE_TEST_ETCD", "root:pass:word");
        try
        {
            var settings = Live() with { DelegatedTokenEnvVar = "RIFFLE_TEST_ETCD" };
            var server = new Server(
                ("""/v3/auth/authenticate {"name":"root","password":"pass:word"}""", """{"token":"short-lived"}""", null),
                (Range("\0", "\0", true, 1_000), $$"""{"more":true,"kvs":[{"key":"{{B("/pay/db")}}"}]}""", null),
                (Range("/pay/db\0", "\0", true, 1_000), $$"""{"kvs":[{"key":"{{B("app/port")}}"},{"key":"{{B("motd")}}"}]}""", null),
                ("/v3/auth/role/list {}", """{"roles":["pay","root","writer"]}""", null),
                ("""/v3/auth/role/get {"role":"pay"}""", $$"""{"perm":[{"key":"{{B("/pay/")}}","range_end":"{{B("/pay0")}}"}]}""", null),
                ("""/v3/auth/role/get {"role":"writer"}""", $$"""{"perm":[{"permType":"WRITE","key":"AA==","range_end":"AA=="},{"permType":"READWRITE","key":"{{B("motd")}}"}]}""", null),
                ("/v3/auth/user/list {}", """{"users":["mina"]}""", null),
                ("""/v3/auth/user/get {"name":"mina"}""", """{"roles":["pay"]}""", null),
                (Range("app/", "app0", false, 100), $$"""{"kvs":[{"key":"{{B("app/port")}}","value":"{{B("8080")}}"}]}""", null),
                (Range("motd", "motd\0", false, 100), $$"""{"kvs":[{"key":"{{B("motd")}}","value":"{{B("hello")}}"}]}""", null)) { Pass = "short-lived" };

            var (inventory, gaps) = await DiscoverAsync(new EtcdKvConnector(), server, settings);

            Assert.Empty(gaps);
            Assert.Equal(
                ["prefix-pay.env: etcd users with the role pay, etcd users with the role root", "prefix-app.env: etcd users with the role root", "prefix-motd.env: etcd users with the role root, etcd users with the role writer"],
                inventory.Assets.Select(static a => $"{a.Name}: {string.Join(", ", a.Grants.Select(static g => g.PrincipalName))}"));
            Assert.Equal(["etcd:user:mina"], inventory.Principals.Single(static p => p.Id == "etcd:role:pay").MemberIds);
            Assert.Equal("APP_PORT=8080\n", await ReadAsync(new EtcdKvConnector(), server, inventory.Assets[1], settings));
            Assert.Equal("MOTD=hello\n", await ReadAsync(new EtcdKvConnector(), server, inventory.Assets[2], settings));
        }
        finally
        {
            Environment.SetEnvironmentVariable("RIFFLE_TEST_ETCD", null);
        }
    }

    [Fact]
    public async Task Vault_DoesNotCallAnUnansweredQuestionAProblem()
    {
        var server = new Server(("/v1/sys/policies/acl?list=true", """{"data":{"keys":["app"]}}""", null), ("/v1/sys/policies/acl/app", """{"data":{"policy":"path \"kv/app\" { capabilities = [\"read\"] }"}}""", null));
        server.Refuse["/v1/sys/audit"] = HttpStatusCode.Forbidden;

        var (inventory, gaps) = await DiscoverAsync(new VaultPostureConnector(), server);

        Assert.Empty(inventory.Warnings);
        Assert.Contains("403", Assert.Single(gaps), StringComparison.Ordinal);
        Assert.Equal("Anyone given the Vault policy app", Assert.Single(Assert.Single(inventory.Assets).Grants).PrincipalName);
    }

    [Fact]
    public async Task Grafana_ReadsPermissionsSnapshotsAndDashboardsSharedByLink()
    {
        const string Search = "/api/search?type=dash-db&limit=1000";
        var server = new Server(
            (Search, """[{"uid":"d1","title":"Pay","folderTitle":"HR"}]""", null),
            ($"{Search}&page=2", """[{"uid":"d2","title":"Shop"}]""", null),
            ($"{Search}&page=3", "[]", null),
            ("/api/dashboards/public-dashboards", """{"page":1,"perPage":1000,"totalCount":2,"publicDashboards":[{"dashboardUid":"d2","accessToken":"key","isEnabled":true},{"dashboardUid":"d1","accessToken":"off","isEnabled":false}]}""", null),
            ("/api/dashboards/uid/d1/permissions", """[{"role":"Admin","permission":4},{"teamId":7,"team":"Payroll","permission":2},{"userLogin":"oli","permission":1}]""", null),
            ("/api/teams/7/members", """[{"login":"mina","name":"Mina"}]""", null),
            ("/api/dashboards/uid/d2/permissions", """[{"role":"Viewer","permission":1},{"role":"Editor","permission":2}]""", null),
            ("/api/dashboard/snapshots?limit=5000", """[{"key":"s1","name":"Month end"}]""", null),
            ("/api/v1/provisioning/alert-rules", """[{"uid":"a1","title":"Late","folderUID":"f1"}]""", null),
            ("/api/folders/f1/permissions", """[{"userLogin":"oli","permission":1}]""", null),
            ("/api/datasources", """[{"uid":"db","name":"Ledger","url":"postgres://u:p@db"}]""", null),
            ("/api/v1/provisioning/contact-points", "[]", null));
        server.Visitor["/api/public/dashboards/key"] = "{}";
        server.Visitor["/api/snapshots/s1"] = "{}";

        var (inventory, gaps) = await DiscoverAsync(new GrafanaDashboardsConnector(), server);

        Assert.Empty(gaps);
        Assert.Equal(
            [
                "d1.json: Grafana administrators, Payroll (Grafana team), oli", "d2.json: Anyone, without signing in, Grafana administrators, Everyone in the Grafana organisation, Grafana editors",
                "Month end.snapshot.json: Anyone, without signing in", "Late.alert.json: Grafana administrators, oli", "Ledger.data-source.json: Grafana administrators",
            ],
            inventory.Assets.Select(static a => $"{a.Name}: {string.Join(", ", a.Grants.Select(static g => g.PrincipalName))}"));
        Assert.False(inventory.Repositories[0].PublicAccessEnabled);
        Assert.Contains("postgres://u:p@db", await ReadAsync(new GrafanaDashboardsConnector(), server, inventory.Assets[4], Live()), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Alertmanager_HasItsSettingsRead()
    {
        var server = new Server(("/api/v2/status", """{"config":{"original":"receivers:\n- webhook: https://hooks.example/x\n"}}""", null));
        server.Visitor["/none"] = "{}";

        var (inventory, gaps) = await DiscoverAsync(new PrometheusRulesConnector(), server);

        Assert.Empty(gaps);
        Assert.Contains("hooks.example", await ReadAsync(new PrometheusRulesConnector(), server, Assert.Single(inventory.Assets), Live()), StringComparison.Ordinal);
        Assert.Equal("Alertmanager: git.example.gov.au: People who can sign in to Alertmanager read", Readers(inventory));
    }

    [Fact]
    public async Task RabbitMq_KnowsAnAccountCalledGuestIsNotAnOpenDoor()
    {
        var server = new Server(
            ("/api/users", """[{"name":"guest","tags":"administrator"},{"name":"mina","tags":["policymaker"]},{"name":"oli","tags":["management"]}]""", null),
            ("/api/permissions", """[{"user":"mina","vhost":"pay"},{"user":"oli","vhost":"pay"}]""", null),
            ("/api/parameters", """[{"vhost":"pay","component":"shovel","name":"out","value":{"dest-uri":"amqps://u:p@other"}},{"vhost":"/","component":"shovel","name":"out","value":{}}]""", null),
            ("/api/global-parameters", "[]", null),
            ("/api/policies", """[{"vhost":"pay","name":"limits","definition":{"max-length":5}}]""", null));
        server.Refuse["/api/whoami"] = HttpStatusCode.Unauthorized;

        var (inventory, gaps) = await DiscoverAsync(new RabbitMqBrokerConnector(), server);

        Assert.Empty(gaps);
        Assert.Empty(inventory.Warnings);
        Assert.Equal(
            ["shovel-out.env: guest (RabbitMQ user), mina (RabbitMQ user)", "shovel-out.env: guest (RabbitMQ user)", "policies-limits.env: guest (RabbitMQ user), mina (RabbitMQ user)"],
            inventory.Assets.Select(static a => $"{a.Name}: {string.Join(", ", a.Grants.Select(static g => g.PrincipalName))}"));
        Assert.Equal(3, inventory.Assets.Select(static a => a.Id).Distinct().Count());
        Assert.DoesNotContain(inventory.Repositories, static r => r.PublicAccessEnabled);
    }

    [Fact]
    public void SchemaRegistry_FindsExamplesInFieldsOfFields()
    {
        const string Schema = """{"type":"record","fields":[{"name":"person","type":["null",{"type":"record","fields":[{"name":"tfn","type":"string","default":"123 456 782"}]}]},{"name":"past","type":{"type":"array","items":{"type":"record","fields":[{"name":"bsb","type":"string","doc":"062-000"}]}}}]}""";

        var text = SchemaRegistryConnector.NormaliseAvroSchemaForInspection(Schema);

        Assert.Contains("\"person.tfn\":\"123 456 782\"", text, StringComparison.Ordinal);
        Assert.Contains("\"past.bsb\":\"062-000\"", text, StringComparison.Ordinal);
    }

    private static string Access(ConnectorInventory inventory) => string.Join("\n", inventory.Assets.Select(static a => $"{a.Name}: {string.Join(", ", a.Grants.Select(static g => $"{g.PrincipalName} {g.Permission}"))}"));

    [Fact]
    public async Task Metabase_FollowsCollectionsAndTestsPublicLinks()
    {
        var server = new Server(
            ("/api/collection", """[{"id":"root"},{"id":5,"name":"Mina's","personal_owner_id":2,"location":"/"},{"id":6,"name":"Drafts","location":"/5/"},{"id":7,"name":"Pay","location":"/"}]""", null),
            ("/api/user?limit=100", """{"total":2,"data":[{"id":1,"common_name":"Oli"}]}""", null),
            ("/api/user?limit=100&offset=1", """{"total":2,"data":[{"id":2,"common_name":"Mina"}]}""", null),
            ("/api/collection/graph", """{"groups":{"1":{"root":"read","7":"none"},"2":{"root":"write"},"3":{"7":"write"}}}""", null),
            ("/api/permissions/membership", """{"1":[{"group_id":3}],"2":[{"group_id":1}]}""", null),
            ("/api/permissions/group", """[{"id":1,"name":"All Users","member_count":2},{"id":2,"name":"Administrators","member_count":1},{"id":3,"name":"Payroll","member_count":1}]""", null),
            ("/api/card", """[{"id":1,"name":"Open","public_uuid":"on"},{"id":2,"name":"Dead link","public_uuid":"off","collection_id":7},{"id":3,"name":"Mine","collection_id":6}]""", null),
            ("/api/card?f=archived", "[]", null),
            ("/api/search?models=dashboard&limit=100", """{"total":1,"data":[{"id":9,"name":"Month end","collection":{"id":7}}]}""", null),
            ("/api/dashboard/9", """{"name":"Month end","dashcards":[{"visualization_settings":{"text":"Call 0491 570 156"}},{"card":{"dataset_query":{"stages":[{"native":"SELECT 1"}]}}}],"parameters":[{"name":"Person","default":"Mina"}]}""", null));
        server.Visitor["/api/public/card/on"] = "{}";

        var (inventory, gaps) = await DiscoverAsync(new MetabaseBiConnector(), server);

        Assert.Empty(gaps);
        Assert.Equal(
            """
            card-1-open.md: Anyone, without signing in read, Everyone in Metabase read, Administrators (Metabase group) write
            card-2-dead-link.md: Payroll (Metabase group) write, Administrators (Metabase group) admin
            card-3-mine.md: Mina write, Administrators (Metabase group) admin
            dashboard-9-month-end.md: Payroll (Metabase group) write, Administrators (Metabase group) admin
            """,
            Access(inventory), ignoreCase: true);
        Assert.Equal(["metabase:user:1"], inventory.Principals.Single(static p => p.Id == "metabase:group:3").MemberIds);
        Assert.Equal("# Month end\n\nCall 0491 570 156\n\n```sql\nSELECT 1\n```\n\nPerson: Mina\n", await ReadAsync(new MetabaseBiConnector(), server, inventory.Assets[3], Live()));
    }

    [Fact]
    public async Task Superset_ShowsASavedQueryOnlyToItsAuthor()
    {
        static string List(string kind, int page) => $"/api/v1/{kind}/?q={Uri.EscapeDataString($"(order_column:changed_on_delta_humanized,order_direction:asc,page:{page},page_size:100)")}";
        Environment.SetEnvironmentVariable("RIFFLE_TEST_SUPERSET", "mina:made up");
        try
        {
            var settings = Live() with { DelegatedTokenEnvVar = "RIFFLE_TEST_SUPERSET" };
            var server = new Server(
                (List("dashboard", 0), """{"count":2,"result":[{"id":1,"dashboard_title":"Pay","owners":[{"id":3,"first_name":"Oli","last_name":"Tan"}]}]}""", null),
                (List("dashboard", 1), """{"count":2,"result":[{"id":2,"dashboard_title":"Shop","roles":[{"name":"Public"},{"name":"Sales"}]}]}""", null),
                (List("chart", 0), """{"count":1,"result":[{"id":3,"slice_name":"Late"}]}""", null),
                (List("dataset", 0), """{"count":2,"result":[{"id":4,"table_name":"plain"},{"id":5,"table_name":"joined","sql":"SELECT 1"}]}""", null),
                (List("saved_query", 0), """{"count":1,"result":[{"id":6,"label":"Mine","created_by":{"id":2,"first_name":"Mina","last_name":"Lee"}}]}""", null),
                ("/api/v1/chart/3", """{"result":{"slice_name":"Late","params":"{\"adhoc_filters\":[\"TFN\"]}"}}""", null));
            server.Visitor[List("dashboard", 0)] = """{"count":1,"result":[{"id":2}]}""";
            server.Visitor["""/api/v1/security/login {"username":"mina","password":"made up","provider":"db","refresh":false}"""] = """{"access_token":"short-lived"}""";

            var (inventory, gaps) = await DiscoverAsync(new SupersetBiConnector(), server, settings);

            Assert.Empty(gaps);
            Assert.Equal(
                """
                dashboard-1-pay.md: Oli Tan write, People who Superset lets use the data behind this read
                dashboard-2-shop.md: Anyone, without signing in read, People with the Superset role Sales read
                chart-3-late.md: People who Superset lets use the data behind this read
                dataset-5-joined.md: People who Superset lets use the data behind this read
                saved-query-6-mine.md: Mina Lee write
                """,
                Access(inventory), ignoreCase: true);
            Assert.Contains("adhoc_filters", await ReadAsync(new SupersetBiConnector(), server, inventory.Assets[2], settings), StringComparison.Ordinal);
        }
        finally
        {
            Environment.SetEnvironmentVariable("RIFFLE_TEST_SUPERSET", null);
        }
    }

    [Fact]
    public async Task PostgRest_KeepsItsPathAndFindsTablesOpenToVisitors()
    {
        var settings = Live() with { EndpointUrl = "https://git.example.gov.au/rest/v1/", MaxSampleRows = 2 };
        var server = new Server(
            ("/rest/v1/", """{"paths":{"/":{"get":{}},"/staff":{"get":{}},"/pay-runs":{"get":{}},"/rpc/x":{"post":{}}}}""", null),
            ("/rest/v1/pay-runs?limit=3", """[{"id":1},{"id":2},{"id":3}]""", null));
        server.ContentRange["/rest/v1/pay-runs?limit=3"] = "0-2/3572000";
        server.Visitor["/rest/v1/staff?limit=1"] = """[{"id":1}]""";
        server.Visitor["/rest/v1/pay-runs?limit=1"] = "[]"; // Protected row by row.

        var (inventory, gaps) = await DiscoverAsync(new PostgRestApiConnector(), server, settings);

        Assert.Empty(gaps);
        Assert.Equal("staff.jsonl: Anyone, without signing in read, Database roles that may read this table read\npay-runs.jsonl: Database roles that may read this table read", Access(inventory));
        Assert.False(inventory.Repositories[0].PublicAccessEnabled);
        Assert.Equal("{\"id\":1}\n{\"id\":2}\n", await ReadAsync(new PostgRestApiConnector(), server, inventory.Assets[1], settings));
        Assert.True(inventory.Assets[1].Metadata!.ContainsKey(DiscoveredAsset.SampledKey));
        Assert.Equal((2, 3_572_000), inventory.Assets[1].Rows);
    }

    [Fact]
    public async Task Hasura_ReadsRowsAndTestsWhatVisitorsCanSee()
    {
        static string Ask(string query) => $$"""/v1/graphql {"query":"{{System.Text.Json.JsonEncodedText.Encode(query)}}"}""";
        const string Metadata = """
            {"sources":[{"name":"db","configuration":{"connection_info":{"database_url":{"from_env":"DB"}}},"tables":[
               {"table":{"schema":"public","name":"news"},"select_permissions":[{"role":"anonymous","permission":{"filter":{}}}]},
               {"table":{"schema":"hr","name":"staff"},"select_permissions":[{"role":"anonymous","permission":{"filter":{}}},{"role":"user","permission":{"filter":{}}},{"role":"manager","permission":{"filter":{"team":{"_eq":"X"}}}}]},
               {"table":{"schema":"public","name":"keys"}}]}],
             "cron_triggers":[{"name":"nightly","webhook":"https://hooks.example/x","payload":{"tfn":"123 456 782"}}]}
            """;
        var server = new Server(
            ("""/v1/metadata {"type":"export_metadata","args":{}}""", Metadata, null),
            (Ask("{ __type(name: \"hr_staff\") { fields { name type { kind ofType { kind } } } } }"), """{"data":{"__type":{"fields":[{"name":"tfn","type":{"kind":"NON_NULL","ofType":{"kind":"SCALAR"}}},{"name":"team","type":{"kind":"OBJECT"}}]}}}""", null),
            (Ask("{ rows: hr_staff(limit: 201) { tfn } }"), """{"data":{"rows":[{"tfn":"123 456 782"}]}}""", null));
        server.Visitor[Ask("{ __typename }")] = """{"data":{"__typename":"query_root"}}""";
        server.Visitor[Ask("{ rows: news(limit: 1) { __typename } }")] = """{"data":{"rows":[]}}""";
        server.Visitor[Ask("{ rows: hr_staff(limit: 1) { __typename } }")] = """{"errors":[{"message":"field not found"}]}""";
        Environment.SetEnvironmentVariable("RIFFLE_TEST_HASURA", "made-up");
        try
        {
            var settings = Live() with { DelegatedTokenEnvVar = "RIFFLE_TEST_HASURA" };
            var (inventory, gaps) = await DiscoverAsync(new HasuraGraphqlConnector(), server, settings);

            Assert.Empty(gaps);
            Assert.Equal(
                """
                hasura-timer-nightly.env: Whoever has the Hasura admin secret admin
                public.news.jsonl: Anyone, without signing in read, People with the Hasura role anonymous read, Whoever has the Hasura admin secret admin
                hr.staff.jsonl: People with the Hasura role anonymous read, People with the Hasura role user read, People with the Hasura role manager read, Whoever has the Hasura admin secret admin
                public.keys.jsonl: Whoever has the Hasura admin secret admin
                """,
                Access(inventory));
            Assert.Equal(["hasura:role:user"], inventory.Principals.Where(static p => p.BroadScope && p.Type != "anonymous").Select(static p => p.Id));
            Assert.Contains("123 456 782", await ReadAsync(new HasuraGraphqlConnector(), server, inventory.Assets[0], settings), StringComparison.Ordinal);
            Assert.Equal("{\"tfn\":\"123 456 782\"}\n", await ReadAsync(new HasuraGraphqlConnector(), server, inventory.Assets[2], settings));
        }
        finally
        {
            Environment.SetEnvironmentVariable("RIFFLE_TEST_HASURA", null);
        }
    }

    [Fact]
    public async Task Snowflake_FollowsNestedRolesAndAnswersInParts()
    {
        const string Utc = "'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'";
        static string Ask(string sql) => $$"""/api/v2/statements {"statement":{{System.Text.Json.JsonSerializer.Serialize(sql)}},"timeout":30}""";
        static string Rows(string columns, string rows, string more = "") =>
            $$"""{"statementHandle":"h","resultSetMetaData":{"rowType":[{{string.Join(',', columns.Split(' ').Select(static c => $"{{\"name\":\"{c}\"}}"))}}]{{more}} },"data":[{{rows}}] }""";
        var tables = Ask($"SELECT table_schema, table_name, bytes, row_count, TO_VARCHAR(CONVERT_TIMEZONE('UTC', last_altered), {Utc}), TO_VARCHAR(CONVERT_TIMEZONE('UTC', created), {Utc}), table_owner FROM \"HR\".INFORMATION_SCHEMA.TABLES WHERE table_schema <> 'INFORMATION_SCHEMA'");
        var server = new Server(
            (Ask("SELECT CURRENT_REGION(), CURRENT_ROLE()"), Rows("a b", """["PUBLIC.AZURE_AUSTRALIAEAST","RIFFLE"]"""), null),
            (Ask("SHOW TERSE DATABASES"), Rows("created_on name", """["1","HR"],["1","SNOWFLAKE"]"""), null),
            (Ask("SELECT table_schema, table_name, grantee, privilege_type FROM \"HR\".INFORMATION_SCHEMA.TABLE_PRIVILEGES WHERE privilege_type IN ('SELECT', 'OWNERSHIP')"), Rows("a b c d", """["PAY","Pay runs","ANALYST","SELECT"],["PAY","Pay runs","LOADER","OWNERSHIP"],["PAY","NEWS","PUBLIC","SELECT"]"""), null),
            (tables, """{"statementStatusUrl":"/api/v2/statements/slow"}""", null),
            ("/api/v2/statements/slow", Rows("a b c d e f g", """["PAY","Pay runs","2048","9100","2026-12-01T00:00:00Z",null,"LOADER"]""", ""","partitionInfo":[{},{}]"""), null),
            ("/api/v2/statements/h?partition=1", """{"data":[["PAY","NEWS",null,null,null,null,null]]}""", null),
            (Ask("SHOW GRANTS OF ROLE \"ANALYST\""), Rows("role granted_to grantee_name", """["ANALYST","USER","MINA"],["ANALYST","ROLE","BOSS"]"""), null),
            (Ask("SHOW GRANTS OF ROLE \"BOSS\""), Rows("role granted_to grantee_name", """["BOSS","USER","OLI"]"""), null),
            (Ask("SHOW GRANTS OF ROLE \"LOADER\""), Rows("role granted_to grantee_name", ""), null),
            (Ask("SELECT * FROM \"HR\".\"PAY\".\"Pay runs\" LIMIT 2"), Rows("TFN NOTE", """["123 456 782",null],["865 414 088",null]"""), null));

        var (inventory, gaps) = await DiscoverAsync(new SnowflakeWarehouseConnector(), server);

        Assert.Empty(gaps);
        Assert.Equal("HR.PAY.Pay runs.jsonl: People with the Snowflake role ANALYST read, People with the Snowflake role LOADER admin\nHR.PAY.NEWS.jsonl: Everyone in the Snowflake account read", Access(inventory));
        Assert.Equal(["sf:user:MINA", "sf:user:OLI"], inventory.Principals.Single(static p => p.Id == "sf:role:ANALYST").MemberIds);
        Assert.Equal("australiaeast", Assert.Single(inventory.Repositories).Region);
        Assert.Null(inventory.Assets[0].Rows); // Nothing has been read yet.
        Assert.Equal("{\"TFN\":\"123 456 782\",\"NOTE\":null}\n", await ReadAsync(new SnowflakeWarehouseConnector(), server, inventory.Assets[0], Live() with { MaxSampleRows = 1 }));
        Assert.Equal((1, 9_100), inventory.Assets[0].Rows);
    }

    [Fact]
    public async Task Trino_WaitsForEveryPartOfAnAnswer()
    {
        const string Statement = "/v1/statement ";
        static string Rows(string rows, string? next = null) => $$"""{"columns":[{"name":"a"},{"name":"b"}],"data":[{{rows}}]{{(next is null ? string.Empty : $",\"nextUri\":\"http://coordinator:8080{next}\"")}} }""";
        var server = new Server(
            ($"{Statement}SHOW CATALOGS", """{"nextUri":"http://coordinator:8080/v1/statement/queued/1"}""", null),
            ("/v1/statement/queued/1", Rows("""["hive"],["system"],["other"]"""), null),
            ($"{Statement}SELECT table_schema, table_name, grantee, grantee_type FROM \"hive\".information_schema.table_privileges WHERE privilege_type = 'SELECT'", Rows("""["pay","runs","mina","USER"],["pay","runs","public","ROLE"]"""), null),
            ($"{Statement}SELECT table_schema, table_name FROM \"hive\".information_schema.tables WHERE table_schema <> 'information_schema'", Rows("""["pay","runs"]""", "/v1/statement/executing/2"), null),
            ("/v1/statement/executing/2", Rows("""["pay","run-log"],["pay","bad\"name"],["elsewhere","x"]"""), null),
            ($"{Statement}SELECT * FROM \"hive\".\"pay\".\"run-log\" LIMIT 2", Rows("""[1,"x"],[2,"y"]"""), null),
            ($"{Statement}SELECT * FROM \"hive\".\"pay\".\"runs\" LIMIT 2", """{"error":{"errorName":"PERMISSION_DENIED","message":"no"}}""", null));
        server.Visitor["/none"] = "{}";
        var settings = Live() with { IncludeSites = ["hive.pay"], MaxSampleRows = 1 };

        var (inventory, gaps) = await DiscoverAsync(new TrinoLakehouseConnector(), server, settings);

        Assert.Contains("names with characters", Assert.Single(gaps), StringComparison.Ordinal);
        Assert.Equal("hive.pay.runs.jsonl: mina read, Everyone who can use Trino read\nhive.pay.run-log.jsonl: People who Trino lets read this table read", Access(inventory));
        Assert.Equal("{\"a\":1,\"b\":\"x\"}\n", await ReadAsync(new TrinoLakehouseConnector(), server, inventory.Assets[1], settings));
        Assert.True(inventory.Assets[1].Metadata!.ContainsKey(DiscoveredAsset.SampledKey));
        await Assert.ThrowsAsync<HttpRequestException>(() => ReadAsync(new TrinoLakehouseConnector(), server, inventory.Assets[0], settings)); // Refused, which must not look like an empty table.
    }

    [Fact]
    public async Task ClickHouse_AppliesGrantsAndTheirExceptions()
    {
        static string Ask(string sql) => $"/?readonly=1&query={Uri.EscapeDataString($"{sql} FORMAT JSON")}";
        const string Tables = "SELECT database, name, total_bytes, total_rows, toUnixTimestamp(metadata_modification_time) AS changed FROM system.tables WHERE database NOT IN ('system', 'INFORMATION_SCHEMA', 'information_schema') AND NOT is_temporary ORDER BY database, name";
        var server = new Server(
            (Ask(Tables), """{"data":[{"database":"pay","name":"runs","total_bytes":"4096","total_rows":"80","changed":1},{"database":"pay","name":"news","changed":1}]}""", null),
            (Ask("SELECT database, table, toUnixTimestamp(max(modification_time)) AS changed FROM system.parts WHERE active GROUP BY database, table"), """{"data":[{"database":"pay","table":"runs","changed":1767225600}]}""", null),
            (Ask("SELECT user_name, role_name, database, table, is_partial_revoke AS taken FROM system.grants WHERE access_type IN ('SELECT', 'ALL') AND column IS NULL"), """
                {"data":[{"user_name":"admin","role_name":null,"database":null,"table":null,"taken":0},{"user_name":null,"role_name":"reader","database":"pay","table":null,"taken":0},{"user_name":null,"role_name":"reader","database":"pay","table":"runs","taken":1}]}
                """, null),
            (Ask("SELECT user_name, role_name, granted_role_name AS given FROM system.role_grants"), """{"data":[{"user_name":"mina","role_name":null,"given":"staff"},{"user_name":null,"role_name":"staff","given":"reader"}]}""", null),
            ($"/?readonly=1&query={Uri.EscapeDataString("SELECT * FROM `pay`.`runs` LIMIT 3 FORMAT JSONEachRow")}", "{\"a\":1}\n{\"a\":2}\n{\"a\":3}\n", null));
        server.Visitor[Ask(Tables)] = """{"data":[{"database":"pay","name":"news"}]}""";
        var settings = Live() with { MaxSampleRows = 2 };

        var (inventory, gaps) = await DiscoverAsync(new ClickHouseDbConnector(), server, settings);

        Assert.Empty(gaps);
        Assert.Equal("pay.runs.jsonl: admin (ClickHouse user) read\npay.news.jsonl: Anyone, without signing in read, admin (ClickHouse user) read, Users with the role reader read", Access(inventory));
        Assert.Equal(["clickhouse:user:mina"], inventory.Principals.Single(static p => p.Id == "clickhouse:role:reader").MemberIds);
        Assert.Equal((4096L, "2026-01-01T00:00:00.0000000+00:00"), (inventory.Assets[0].SizeBytes, inventory.Assets[0].LastModifiedAt));
        Assert.Equal("{\"a\":1}\n{\"a\":2}\n", await ReadAsync(new ClickHouseDbConnector(), server, inventory.Assets[0], settings));
        Assert.True(inventory.Assets[0].Metadata!.ContainsKey(DiscoveredAsset.SampledKey));
        Assert.Equal((2, 80), inventory.Assets[0].Rows);
    }

    [Fact]
    public async Task CouchDb_SaysNothingAboutAListItCouldNotRead()
    {
        var server = new Server(
            ("/_all_dbs", """["empty","named","kept","_users"]""", null),
            ("/empty/_security", """{"members":{"names":[],"roles":[]},"admins":{"roles":["_admin"]}}""", null),
            ("/named/_security", """{"members":{"names":["mina"],"roles":["all-staff"]}}""", null),
            ("/named/_all_docs?include_docs=true&limit=3", """{"rows":[{"doc":{"a":1}},{"doc":{"a":2}},{"doc":{"a":3}}]}""", null));
        server.Refuse["/kept/_security"] = HttpStatusCode.Forbidden;
        server.Visitor["/none"] = "{}";
        var settings = Live() with { MaxSampleRows = 2 };

        var (inventory, gaps) = await DiscoverAsync(new CouchDbStoreConnector(), server, settings);

        Assert.Contains("403", Assert.Single(gaps), StringComparison.Ordinal);
        Assert.Equal("empty.jsonl: Everyone who can sign in to CouchDB read, CouchDB administrators admin\nnamed.jsonl: mina read, People with the role all-staff read\nkept.jsonl: People who CouchDB lets read this database read", Access(inventory));
        Assert.All(inventory.Repositories, static r => Assert.False(r.PublicAccessEnabled));
        Assert.Equal("{\"a\":1}\n{\"a\":2}\n", await ReadAsync(new CouchDbStoreConnector(), server, inventory.Assets[1], settings));
        Assert.True(inventory.Assets[1].Metadata!.ContainsKey(DiscoveredAsset.SampledKey));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Search_FindsStreamsAndTheRolesThatCoverThem(bool isOpenSearch)
    {
        const string List = "/_cat/indices?format=json&bytes=b&expand_wildcards=all&h=index,status,store.size,creation.date";
        var server = new Server(
        [
            ("/", isOpenSearch ? """{"version":{"distribution":"opensearch"}}""" : """{"version":{"number":"9.2.0"}}""", null),
            (List, """[{"index":".kibana_1"},{"index":".ds-logs-web-000001","store.size":"2048","creation.date":"1767225600000"},{"index":"pay"}]""", null),
            ("/_data_stream", """{"data_streams":[{"name":"logs-web","indices":[{"index_name":".ds-logs-web-000001"}]}]}""", null),
            ("/pay/_search?size=1&track_total_hits=true", """{"hits":{"total":{"value":7},"hits":[{"_source":{"a":1}}]}}""", null),
            .. isOpenSearch
                ? new (string, string, string?)[]
                {
                    ("/_plugins/_security/api/roles", """{"viewer":{"index_permissions":[{"index_patterns":["logs-*"],"allowed_actions":["read"]}]},"payroll":{"index_permissions":[{"index_patterns":["pay"],"allowed_actions":["indices:data/read*"]}]},"writer":{"index_permissions":[{"index_patterns":["*"],"allowed_actions":["index"]}]}}""", null),
                    ("/_plugins/_security/api/rolesmapping", """{"viewer":{"users":["*"]},"payroll":{"users":["mina"]}}""", null),
                }
                : new (string, string, string?)[]
                {
                    ("/_security/role", """{"viewer":{"indices":[{"names":["logs-*"],"privileges":["read"]}]},"payroll":{"indices":[{"names":["pay"],"privileges":["all"]}]},"writer":{"indices":[{"names":["*"],"privileges":["create_doc"]}]}}""", null),
                    ("/_security/user", """{"mina":{"roles":["payroll"],"enabled":true},"gone":{"roles":["payroll"],"enabled":false}}""", null),
                },
        ]);
        server.Visitor["/none"] = "{}";
        var settings = Live() with { MaxSampleRows = 1 };

        var (inventory, gaps) = await DiscoverAsync(new OpenSearchIndexConnector(), server, settings);

        Assert.Empty(gaps);
        Assert.Equal(".ds-logs-web-000001.jsonl: People with the role viewer read\npay.jsonl: People with the role payroll read", Access(inventory));
        Assert.Equal(["search:user:mina"], inventory.Principals.Single(static p => p.Id == "search:role:payroll").MemberIds);
        Assert.Equal(isOpenSearch, inventory.Principals.Single(static p => p.Id == "search:role:viewer").BroadScope);
        Assert.Equal(2048, inventory.Assets[0].SizeBytes);
        Assert.Equal("{\"a\":1}\n", await ReadAsync(new OpenSearchIndexConnector(), server, inventory.Assets[1], settings));
        Assert.True(inventory.Assets[1].Metadata!.ContainsKey(DiscoveredAsset.SampledKey));
    }

    [Fact]
    public async Task Neo4j_ReadsLinksAndTheRulesOfEachRole()
    {
        static string Ask(string database, string cypher) => $$"""/db/{{database}}/tx/commit {"statements":[{"statement":{{System.Text.Json.JsonSerializer.Serialize(cypher)}}}]}""";
        static string Rows(string rows) => $$"""{"results":[{"data":[{{rows}}]}],"errors":[]}""";
        var server = new Server(
            ("/", """{"neo4j_edition":"enterprise"}""", null),
            (Ask("system", "SHOW USERS YIELD user, roles RETURN user, roles"), Rows("""{"row":["mina",["pay"]]},{"row":["oli",[]]}"""), null),
            (Ask("system", "SHOW PRIVILEGES YIELD access, action, graph, segment, role RETURN access, action, graph, segment, role"), Rows("""
                {"row":["GRANTED","match","*","NODE(*)","pay"]},{"row":["DENIED","read","*","NODE(Secret)","pay"]},{"row":["GRANTED","match","neo4j","RELATIONSHIP(PAID)","PUBLIC"]},{"row":["GRANTED","access","*","database","PUBLIC"]}
                """), null),
            (Ask("system", "SHOW DATABASES YIELD name RETURN name"), Rows("""{"row":["neo4j"]},{"row":["system"]}"""), null),
            (Ask("neo4j", "CALL db.labels() YIELD label RETURN label"), Rows("""{"row":["Grant"]},{"row":["Secret"]}"""), null),
            (Ask("neo4j", "CALL db.relationshipTypes() YIELD relationshipType RETURN relationshipType"), Rows("""{"row":["PAID"]}"""), null),
            (Ask("neo4j", "MATCH (x:`Grant`) RETURN properties(x) AS props LIMIT 201"), Rows("""{"row":[{"tfn":"123 456 782"}]}"""), null),
            (Ask("neo4j", "MATCH ()-[x:`PAID`]->() RETURN properties(x) AS props LIMIT 201"), """{"results":[],"errors":[{"code":"Neo.ClientError.Security.Forbidden"}]}""", null));
        server.Visitor["/none"] = "{}";

        var (inventory, gaps) = await DiscoverAsync(new Neo4jGraphConnector(), server);

        Assert.Empty(gaps);
        Assert.Equal("neo4j.grant.jsonl: People with the role pay read\nneo4j.secret.jsonl: \nneo4j.paid.jsonl: Everyone with an account in Neo4j read", Access(inventory));
        Assert.Equal("{\"tfn\":\"123 456 782\"}\n", await ReadAsync(new Neo4jGraphConnector(), server, inventory.Assets[0], Live()));
        await Assert.ThrowsAsync<HttpRequestException>(() => ReadAsync(new Neo4jGraphConnector(), server, inventory.Assets[2], Live()));
    }

    [Fact]
    public async Task Cassandra_ReadsPagesUpToTheRowLimit()
    {
        var server = new Server(
            ("/v2/schemas/keyspaces", """{"data":[{"name":"system"},{"name":"pay"}]}""", null),
            ("/v2/schemas/keyspaces/pay/tables", """{"data":[{"name":"runs"}]}""", null),
            ("/v2/keyspaces/pay/runs/rows?page-size=3", """{"pageState":"p2","data":[{"a":1},{"a":2}]}""", null),
            ("/v2/keyspaces/pay/runs/rows?page-size=3&page-state=p2", """{"pageState":"p3","data":[{"a":3},{"a":4}]}""", null));
        server.Visitor["/none"] = "{}";
        var settings = Live() with { MaxSampleRows = 3 };
        Environment.SetEnvironmentVariable("RIFFLE_TEST_CASSANDRA", "AstraCS:made-up");
        try
        {
            settings = settings with { DelegatedTokenEnvVar = "RIFFLE_TEST_CASSANDRA" };
            var (inventory, gaps) = await DiscoverAsync(new CassandraStargateConnector(), server, settings);

            Assert.Empty(gaps);
            Assert.Equal("Cassandra: pay: People and services whose Cassandra role can read this read", Readers(inventory));
            Assert.Equal("{\"a\":1}\n{\"a\":2}\n{\"a\":3}\n", await ReadAsync(new CassandraStargateConnector(), server, inventory.Assets[0], settings));
            Assert.True(inventory.Assets[0].Metadata!.ContainsKey(DiscoveredAsset.SampledKey));
        }
        finally
        {
            Environment.SetEnvironmentVariable("RIFFLE_TEST_CASSANDRA", null);
        }
    }

    [Fact]
    public async Task Databricks_CoversEveryFolderAndTheCatalogue()
    {
        const string Catalog = "/api/2.1/unity-catalog";
        const string Where = "catalog_name=hr&schema_name=pay";
        var server = new Server(
            ("/api/2.0/preview/scim/v2/Users?attributes=id,userName,displayName&startIndex=1&count=100", """{"Resources":[{"id":"1","userName":"mina@example.gov.au","displayName":"Mina"}]}""", null),
            ("/api/2.0/preview/scim/v2/Users?attributes=id,userName,displayName&count=100&startIndex=2", """{"Resources":[]}""", null),
            ("/api/2.0/preview/scim/v2/Groups?startIndex=1&count=100", """{"Resources":[{"displayName":"payroll","members":[{"value":"1"}]}]}""", null),
            ("/api/2.0/preview/scim/v2/Groups?count=100&startIndex=2", """{"Resources":[]}""", null),
            ("/api/2.0/workspace/list?path=%2F", """{"objects":[{"object_type":"DIRECTORY","path":"/Users"},{"object_type":"LIBRARY","path":"/lib"}]}""", null),
            ("/api/2.0/workspace/list?path=%2FUsers", """{"objects":[{"object_type":"NOTEBOOK","path":"/Users/Load","language":"PYTHON","object_id":5,"modified_at":1767225600000}]}""", null),
            ("/api/2.0/permissions/notebooks/5", """{"access_control_list":[{"group_name":"users","all_permissions":[{"permission_level":"CAN_READ"}]},{"user_name":"mina@example.gov.au","all_permissions":[{"permission_level":"CAN_MANAGE"}]}]}""", null),
            ("/api/2.1/clusters/list?page_size=100", """{"clusters":[{"cluster_id":"c1","cluster_name":"Loader","spark_env_vars":{"KEY":"abc"}}]}""", null),
            ("/api/2.0/permissions/clusters/c1", """{"access_control_list":[{"group_name":"payroll","all_permissions":[{"permission_level":"CAN_ATTACH_TO"}]}]}""", null),
            ("/api/2.1/jobs/list?limit=100&expand_tasks=true", "{}", null),
            ($"{Catalog}/catalogs?max_results=0", """{"catalogs":[{"name":"system"}],"next_page_token":"c2"}""", null),
            ($"{Catalog}/catalogs?max_results=0&page_token=c2", """{"catalogs":[{"name":"hr"}]}""", null),
            ($"{Catalog}/schemas?catalog_name=hr&max_results=0", """{"schemas":[{"name":"pay"}]}""", null),
            ($"{Catalog}/tables?{Where}&max_results=0&omit_columns=true", """{"tables":[{"name":"runs","owner":"payroll"}]}""", null),
            ($"{Catalog}/effective-permissions/table/hr.pay.runs", """{"privilege_assignments":[{"principal":"account users","privileges":[{"privilege":"BROWSE"}]},{"principal":"mina@example.gov.au","privileges":[{"privilege":"SELECT"}]}]}""", null),
            ($"{Catalog}/volumes?{Where}", """{"volumes":[{"name":"in"}]}""", null),
            ($"{Catalog}/effective-permissions/volume/hr.pay.in", """{"privilege_assignments":[{"principal":"account users","privileges":[{"privilege":"READ_VOLUME"}]}]}""", null),
            ("/api/2.0/fs/directories/Volumes/hr/pay/in", """{"contents":[{"path":"/Volumes/hr/pay/in/a b.csv","file_size":3},{"path":"/Volumes/hr/pay/in/part.orc"}]}""", null),
            ("/api/2.0/fs/files/Volumes/hr/pay/in/a%20b.csv", "1,2", null),
            ($$"""/api/2.0/sql/statements {"warehouse_id":"wh","statement":"{{System.Text.Json.JsonEncodedText.Encode("SELECT * FROM `hr`.`pay`.`runs` LIMIT 2")}}","wait_timeout":"30s"}""", """{"statement_id":"s1","status":{"state":"PENDING"}}""", null),
            ("/api/2.0/sql/statements/s1", """{"statement_id":"s1","status":{"state":"SUCCEEDED"},"manifest":{"schema":{"columns":[{"name":"tfn"}]}},"result":{"data_array":[["123 456 782"]],"next_chunk_index":1}}""", null),
            ("/api/2.0/sql/statements/s1/result/chunks/1", """{"data_array":[["another"]]}""", null));
        server.Refuse["/api/2.0/dbfs/list?path=%2F"] = HttpStatusCode.Forbidden; // Switched off, which is not a gap.
        var settings = Live("wh") with { MaxSampleRows = 1 };

        var (inventory, gaps) = await DiscoverAsync(new DatabricksWorkspaceConnector(), server, settings);

        Assert.Contains("1 ORC file was not read", Assert.Single(gaps), StringComparison.Ordinal);
        Assert.Equal("Load.py: Everyone in the Databricks workspace read, Mina admin\nLoader.cluster.json: payroll read\nhr.pay.runs.jsonl: payroll admin, Mina read\na b.csv: Everyone in the Databricks workspace read", Access(inventory));
        Assert.Equal(["dbx:user:mina@example.gov.au"], inventory.Principals.Single(static p => p.Id == "dbx:group:payroll").MemberIds);
        Assert.Equal("{\"tfn\":\"123 456 782\"}\n", await ReadAsync(new DatabricksWorkspaceConnector(), server, inventory.Assets[2], settings));
        Assert.True(inventory.Assets[2].Metadata!.ContainsKey(DiscoveredAsset.SampledKey));
        Assert.Equal("1,2", await ReadAsync(new DatabricksWorkspaceConnector(), server, inventory.Assets[3], settings));
        await Assert.ThrowsAsync<InvalidOperationException>(() => ReadAsync(new DatabricksWorkspaceConnector(), server, inventory.Assets[2], Live())); // No warehouse, so nothing was read.
    }

    [Fact]
    public async Task ServerThatSendsAWholeFileInsteadOfAPart_IsNotTakenAtItsWord()
    {
        static HttpResponseMessage Reply(HttpStatusCode status) => new(status) { Content = new StringContent("0123456789") };

        Assert.Equal("0123"u8.ToArray(), await HttpContentReader.ReadPartAsync(Reply(HttpStatusCode.OK), 0, 4, default));
        Assert.Equal("0123"u8.ToArray(), await HttpContentReader.ReadPartAsync(Reply(HttpStatusCode.PartialContent), 500, 4, default));
        await Assert.ThrowsAsync<InvalidOperationException>(static () => HttpContentReader.ReadPartAsync(Reply(HttpStatusCode.OK), 500, 4, default));
    }
}
