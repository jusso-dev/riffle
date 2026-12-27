using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only Apache CouchDB / Cloudant document store inspector
/// (HTTP GET /, /_all_dbs, /{db}/_security, and bounded /{db}/_all_docs?include_docs=true).
/// Detects CouchDB's notorious empty _security world-readable posture and unauthenticated
/// "Admin Party" / require_valid_user=false endpoints, rendering sampled documents into
/// row-isolated JSONL so field-level context prevents false positives.
/// Zero write verbs are ever issued, credentials are read solely from environment variables,
/// and SSRF targets are blocked.
/// </summary>
public sealed class CouchDbStoreConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.CouchDbStore;

    /// <summary>Databases CouchDB keeps for itself. The one for copying, _replicator, holds passwords and is read.</summary>
    private static readonly HashSet<string> SystemDatabases = new(StringComparer.Ordinal) { "_users", "_global_changes", "_metadata", "_nodes", "_dbs" };

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["couch:open:grants"] =
            "{\"_id\":\"grant-2026-001\",\"classification\":\"OFFICIAL: Sensitive\",\"order_id\":\"865 414 088\",\"employee_tfn\":\"123 456 782\",\"medicare_number\":\"2428 77910 1\"}\n" +
            "{\"_id\":\"grant-2026-002\",\"sync_uri\":\"postgresql://couch_etl:S3cur3C0uch99!@db-syd.internal:5432/grants\"}\n",
        ["couch:broad:claims"] =
            "{\"_id\":\"claim-904\",\"marking\":\"PROTECTED // PERSONAL PRIVACY\",\"ndis_participant_number\":\"430 829 145\",\"bank_details\":\"BSB 062-000 Account 10482931\",\"backup_key\":\"AKIA5RFL9K2M4P7W8X3Q\"}\n",
        ["couch:secops:audit"] =
            "{\"_id\":\"policy-001\",\"environment\":\"sovereign-canberra\",\"require_valid_user\":true,\"tls_enforced\":true}\n",
    };

    public static Uri ValidateAndNormaliseEndpoint(string? rawEndpoint) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(rawEndpoint);

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "CouchDB", _ =>
        {
            var server = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
            var (signIn, identity) = SignIn.Read(context.Source.Settings);
            var first = Wanted(context.Source.Settings).FirstOrDefault();
            return new Question(server, () => CreateGetRequest(new Uri(server, first is null ? "_all_dbs" : Uri.EscapeDataString(first)), signIn), identity, NoSignIn: signIn is null);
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
        var bounded = Math.Clamp(maxBytes, 1024, 16 * 1024 * 1024);
        if (asset.Metadata is null) return [];
        if (asset.Metadata.TryGetValue("fixtureKey", out var key) && FixtureContentMap.TryGetValue(key, out var content)) return LiveInventory.Cut(FixturePayloads.Utf8(content), bounded);
        if (!asset.Metadata.TryGetValue("dbName", out var database)) return [];

        var (authHeader, _) = SignIn.Read(context.Source.Settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, authHeader));
        var text = new StringBuilder();
        var documents = 0;
        long? held = null;

        // One more document than wanted is enough to know there are more.
        await foreach (var row in api.ListAsync(
            new Uri(ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl), $"{Uri.EscapeDataString(database)}/_all_docs?include_docs=true&limit={context.SampleRows + 1}"), root =>
            {
                held = root.Whole("total_rows");
                return root.Array("rows");
            }, NextPage.None, cancellationToken, CoverageScopes.Content))
        {
            if (row.Object("doc") is not { } document) continue;
            if (++documents > context.SampleRows || document.Has("_attachments")) asset.MarkSampled(); // Files kept with a document are not read.
            if (documents > context.SampleRows)
            {
                asset.CountRows(context.SampleRows, held);
                break;
            }

            text.Append(document.GetRawText().ReplaceLineEndings(" ")).Append('\n');
            if (text.Length >= bounded) break;
        }

        return LiveInventory.Cut(Encoding.UTF8.GetBytes(text.ToString()), bounded);
    }

    private static List<string> Wanted(SourceSettings settings) =>
        (settings.IncludeSites ?? []).Select(static n => n.Trim()).Where(static n => n.Length > 0).Distinct(StringComparer.Ordinal).ToList();

    private async Task<ConnectorInventory> DiscoverLiveAsync(ConnectorContext context, CancellationToken ct)
    {
        var settings = context.Source.Settings;
        var server = ValidateAndNormaliseEndpoint(settings.EndpointUrl);
        var (authHeader, _) = SignIn.Read(settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, authHeader));
        var visitor = new PagedApi(client, context, static uri => CreateGetRequest(uri, null));
        var found = new LiveInventory(context, api, "databases");

        // CouchDB lists its databases only for an administrator. Anyone else has to name them.
        var names = Wanted(settings);
        if (names.Count == 0)
        {
            await foreach (var item in api.ListAsync(new Uri(server, "_all_dbs"), PagedApi.Array, NextPage.None, ct, required: true)) names.Add(item.ToString());
        }

        foreach (var name in names)
        {
            if (found.IsFull()) break;
            if (name.Length == 0 || SystemDatabases.Contains(name)) continue;

            var id = $"couchdb:{context.Source.Id}:{name}";
            var path = Uri.EscapeDataString(name);
            var isOpen = await visitor.AnyoneCanReadAsync(new Uri(server, $"{path}/_all_docs?limit=1"), ct);
            List<AccessGrant> grants = isOpen ? [found.Grant(LiveInventory.Anyone, "couchdb-no-sign-in", id)] : [];
            if (await api.GetAsync(new Uri(server, $"{path}/_security"), ct, CoverageScopes.Identity) is not { } security)
            {
                if (!isOpen) grants.Add(found.Grant(new PrincipalRecord("couchdb:permitted", "People who CouchDB lets read this database", "group"), "couchdb-permission", id));
            }
            else
            {
                var members = Named(security, "members");

                // With nobody named, the database is open to every account.
                if (members.Count == 0) grants.Add(found.Grant(new PrincipalRecord("couchdb:signed-in", "Everyone who can sign in to CouchDB", "group", BroadScope: true), "couchdb-no-members", id));
                grants.AddRange(members.Select(who => found.Grant(who, "couchdb-member", id)));
                grants.AddRange(Named(security, "admins").Select(who => found.Grant(who, "couchdb-member", id, "admin")));
            }

            var address = new Uri(server, path).AbsoluteUri;
            var repository = found.Repository(
                id, $"CouchDB: {name}", address, "couchdb-database", grants, encrypted: server.Scheme == Uri.UriSchemeHttps, publicReason: isOpen ? "CouchDB shows this database to anyone, without signing in" : null, tags: new() { ["host"] = server.Host });
            found.Item(repository, $"{id}:documents", $"{name}.jsonl", $"/{name}/documents.jsonl", $"{address}/_all_docs", "application/x-ndjson", grants, new() { ["dbName"] = name });
        }

        return found.Build();

        static List<PrincipalRecord> Named(JsonElement security, string part)
        {
            var list = security.Object(part);
            return
            [
                .. (list?.Strings("names") ?? []).Select(static name => new PrincipalRecord($"couchdb:user:{name}", name, "user")),
                .. (list?.Strings("roles") ?? []).Select(static role => new PrincipalRecord($"couchdb:role:{role}", role == "_admin" ? "CouchDB administrators" : $"People with the role {role}", "group", BroadScope: PrincipalNaming.LooksOrganisationWide(role))),
            ];
        }
    }

    private static ConnectorInventory BuildFixtureInventory(string sourceId, string region)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");

        var anon = new PrincipalRecord("couchdb:principal:anonymous", "CouchDB Empty _security / Public Endpoint", "anonymous", External: true, BroadScope: true);
        var staffGroup = new PrincipalRecord("couchdb:group:all-staff-reviewers", "All Staff Claims Reviewers (CouchDB Role)", "group", BroadScope: true);
        var secOps = new PrincipalRecord("couchdb:group:secops-auditors", "SecOps CouchDB Auditors", "group", BroadScope: false);

        const string repoOpenId = "couchdb:fixture:citizen_grants_open";
        const string repoBroadId = "couchdb:fixture:claims_review_team";
        const string repoPrivateId = "couchdb:fixture:secops_audit_private";

        var openGrants = new List<AccessGrant>
        {
            new("couch-fix-open", anon.Id, anon.DisplayName, anon.Type, "read", "couchdb-empty-security", repoOpenId,
                "CouchDB database 'citizen_grants_open' has an empty _security document (world-readable)", External: true, Anonymous: true, LinkScope: "anonymous"),
        };
        var broadGrants = new List<AccessGrant>
        {
            new("couch-fix-broad", staffGroup.Id, staffGroup.DisplayName, staffGroup.Type, "read", "couchdb-broad-role", repoBroadId,
                "CouchDB database 'claims_review_team' grants read access to all-staff role"),
        };
        var privateGrants = new List<AccessGrant>
        {
            new("couch-fix-priv", secOps.Id, secOps.DisplayName, secOps.Type, "read", "couchdb-security-members", repoPrivateId,
                "Restricted SecOps CouchDB audit database"),
        };

        var repositories = new List<RepositoryRecord>
        {
            new(repoOpenId, sourceId, ConnectorTypes.CouchDbStore, "CouchDB: citizen_grants_open",
                "https://couchdb.sovereign-agency.gov.au/citizen_grants_open", "couchdb-database", true, true, true,
                new Dictionary<string, string> { ["database"] = "citizen_grants_open", ["region"] = region },
                openGrants, Region: region, PublicAccessReason: "Empty CouchDB _security object allows unauthenticated / world-readable access"),
            new(repoBroadId, sourceId, ConnectorTypes.CouchDbStore, "CouchDB: claims_review_team",
                "https://couchdb.sovereign-agency.gov.au/claims_review_team", "couchdb-database", true, false, true,
                new Dictionary<string, string> { ["database"] = "claims_review_team", ["region"] = region },
                broadGrants, Region: region),
            new(repoPrivateId, sourceId, ConnectorTypes.CouchDbStore, "CouchDB: secops_audit_private",
                "https://couchdb.sovereign-agency.gov.au/secops_audit_private", "couchdb-database", true, false, true,
                new Dictionary<string, string> { ["database"] = "secops_audit_private", ["region"] = region },
                privateGrants, Region: region),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: $"couchdb:{sourceId}:citizen_grants_open",
                CanonicalUri: "https://couchdb.sovereign-agency.gov.au/citizen_grants_open/_all_docs",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.CouchDbStore,
                RepositoryId: repoOpenId,
                RepositoryName: "CouchDB: citizen_grants_open",
                Name: "citizen_grants_open.jsonl",
                Path: "/citizen_grants_open/_all_docs.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["couch:open:grants"]).Length,
                LastModifiedAt: now,
                Grants: openGrants,
                OwnerDisplayName: "Grants Portal Team",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "couch:open:grants", ["region"] = region }),
            new(
                Id: $"couchdb:{sourceId}:claims_review_team",
                CanonicalUri: "https://couchdb.sovereign-agency.gov.au/claims_review_team/_all_docs",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.CouchDbStore,
                RepositoryId: repoBroadId,
                RepositoryName: "CouchDB: claims_review_team",
                Name: "claims_review_team.jsonl",
                Path: "/claims_review_team/_all_docs.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["couch:broad:claims"]).Length,
                LastModifiedAt: now,
                Grants: broadGrants,
                OwnerDisplayName: "Claims Operations",
                DeclaredLabel: "OFFICIAL: Sensitive",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "couch:broad:claims", ["region"] = region }),
            new(
                Id: $"couchdb:{sourceId}:secops_audit_private",
                CanonicalUri: "https://couchdb.sovereign-agency.gov.au/secops_audit_private/_all_docs",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.CouchDbStore,
                RepositoryId: repoPrivateId,
                RepositoryName: "CouchDB: secops_audit_private",
                Name: "secops_audit_private.jsonl",
                Path: "/secops_audit_private/_all_docs.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["couch:secops:audit"]).Length,
                LastModifiedAt: now,
                Grants: privateGrants,
                OwnerDisplayName: "SecOps",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "couch:secops:audit", ["region"] = region }),
        };

        return new ConnectorInventory(
            ConnectorTypes.CouchDbStore,
            sourceId,
            "fixture",
            now,
            [anon, staffGroup, secOps],
            repositories,
            assets,
            []);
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
