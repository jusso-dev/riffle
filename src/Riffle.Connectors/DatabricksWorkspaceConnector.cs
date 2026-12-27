using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only Databricks inspector. Reads notebooks, files and dashboards in every
/// folder, file storage, the settings of clusters and jobs, and the tables and volumes of Unity
/// Catalog. Rows are only read when the source names a SQL warehouse, because using one costs money.
/// Access comes from the permissions of each object. Credentials are read solely from the environment.
/// </summary>
public sealed class DatabricksWorkspaceConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.DatabricksWs;

    /// <summary>A file of rows in a form that Riffle does not read. Most are the parts of a table.</summary>
    private const string UnreadTable = ".orc";

    /// <summary>Pictures and programs.</summary>
    private static readonly HashSet<string> SkippedFiles = new(StringComparer.OrdinalIgnoreCase)
    {
        ".png", ".jpg", ".jpeg", ".gif", ".jar", ".whl", ".egg", ".bin", ".pkl", ".pt", ".onnx", ".so", ".crc",
    };

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["dbx:dbfs:payroll"] =
            "Order ID,Employee TFN,Medicare Number,Department\n" +
            "865 414 088,123 456 782,2428 77910 1,Treasury Analytics\n",
        ["dbx:shared:etl"] =
            "# Databricks notebook source\n" +
            "# PROTECTED - Sovereign Grants Lakehouse Ingestion\n" +
            "DATABRICKS_TOKEN = \"dapi" + "8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e\"\n" +
            "STORAGE_CONN = \"DefaultEndpointsProtocol=https;AccountName=ausovlakehouse;Acco" + "untKey=k9LmNpQrStUvWxYz0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01234567==;EndpointSuffix=core.windows.net\"\n" +
            "PG_DSN = \"postgresql://lakehouse_svc:S3cur3Dbx99!@pg-syd.australiaeast.internal:5432/grants\"\n",
        ["dbx:shared:sql"] =
            "-- Databricks notebook source\n" +
            "-- OFFICIAL: Sensitive\n" +
            "INSERT INTO temp_disbursements (order_id, employee_tfn, bsb_account) VALUES\n" +
            "  (865414088, '123 456 782', 'BSB 062-000 Account 10482931');\n",
        ["dbx:secops:clean"] =
            "# Databricks notebook source\n" +
            "# Aggregated non-sensitive cluster utilisation metrics\n" +
            "spark.sql(\"SELECT cluster_id, avg(cpu_pct) FROM telemetry.cluster_health GROUP BY cluster_id\")\n",
    };

    public static Uri ValidateAndNormaliseEndpoint(string? rawEndpoint) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(rawEndpoint);

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Databricks", _ =>
        {
            var server = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
            var (signIn, identity) = SignIn.Read(context.Source.Settings);
            return new Question(server, () => CreateGetRequest(new Uri(server, "api/2.0/workspace/list?path=%2F"), signIn), identity);
        }, cancellationToken);

    public async Task<ConnectorInventory> DiscoverAsync(
        ConnectorContext context,
        CancellationToken cancellationToken = default)
    {
        if (IsFixtureMode(context.Source.Settings))
        {
            return BuildFixtureInventory(context.Source.Id, context.Source.Settings.Region ?? "australiaeast");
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

        if (LiveInventory.ListedText(asset, maxBytes) is { } listed) return listed;
        if (asset.Metadata is null || !asset.Metadata.TryGetValue("kind", out var kind) || !asset.Metadata.TryGetValue("path", out var path)) return [];

        var settings = context.Source.Settings;
        var server = ValidateAndNormaliseEndpoint(settings.EndpointUrl);
        var (authHeader, _) = SignIn.Read(settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, authHeader));
        switch (kind)
        {
            case "table":
                return await ReadTableAsync(api, server, authHeader, context, asset, path, maxBytes, cancellationToken);
            case "volume":
                using (var response = await RetryHelper.SendWithRetryAsync(client, () => CreateGetRequest(new Uri(server, $"api/2.0/fs/files{Escape(path)}"), authHeader), cancellationToken: cancellationToken))
                {
                    response.EnsureSuccessStatusCode();
                    return await HttpContentReader.ReadUpToAsync(response.Content, maxBytes, cancellationToken);
                }

            case "dbfs":
                // A megabyte at a time is as much as it gives.
                using (var all = new MemoryStream())
                {
                    while (all.Length < maxBytes)
                    {
                        var part = await api.GetAsync(new Uri(server, $"api/2.0/dbfs/read?path={Uri.EscapeDataString(path)}&offset={all.Length}&length={Math.Min(1_048_576, maxBytes - all.Length)}"), cancellationToken, CoverageScopes.Content);
                        var bytes = Convert.FromBase64String(part?.Text("data") ?? string.Empty);
                        if (bytes.Length == 0) break;
                        all.Write(bytes);
                    }

                    return all.ToArray();
                }

            default:
                var file = await api.GetAsync(new Uri(server, $"api/2.0/workspace/export?path={Uri.EscapeDataString(path)}&format={(kind == "notebook" ? "SOURCE" : "AUTO")}"), cancellationToken, CoverageScopes.Content);
                return LiveInventory.Cut(Convert.FromBase64String(file?.Text("content") ?? string.Empty), maxBytes);
        }
    }

    /// <summary>Reads rows through the SQL warehouse the source names, and waits for it to start.</summary>
    private static async Task<byte[]> ReadTableAsync(PagedApi api, Uri server, AuthenticationHeaderValue? auth, ConnectorContext context, DiscoveredAsset asset, string table, int maxBytes, CancellationToken ct)
    {
        if (context.Source.Settings.ProjectId?.Trim() is not { Length: > 0 } warehouse) throw new InvalidOperationException("The source does not name a SQL warehouse, so rows were not read.");
        var sql = $"SELECT * FROM {table} LIMIT {context.SampleRows + 1}";
        TrinoLakehouseConnector.EnsureReadOnlySql(sql);
        var body = $"{{\"warehouse_id\":\"{JsonEncodedText.Encode(warehouse)}\",\"statement\":\"{JsonEncodedText.Encode(sql)}\",\"wait_timeout\":\"30s\"}}";
        JsonElement? answer = null;
        await foreach (var first in api.QueryAsync(new Uri(server, "api/2.0/sql/statements"), body, (uri, text) =>
        {
            var request = CreateGetRequest(uri, auth);
            request.Method = HttpMethod.Post;
            request.Content = new StringContent(text, Encoding.UTF8, "application/json");
            return request;
        }, static root => [root], static _ => null, ct, CoverageScopes.Content)) answer = first;
        while (answer?.Object("status")?.Text("state") is "PENDING" or "RUNNING")
        {
            await Task.Delay(TimeSpan.FromSeconds(1), ct);
            answer = await api.GetAsync(new Uri(server, $"api/2.0/sql/statements/{answer.Value.Text("statement_id")}"), ct, CoverageScopes.Content);
        }

        if (answer?.Object("status")?.Text("state") != "SUCCEEDED") throw new HttpRequestException("Databricks did not return the rows of the table.");
        var columns = answer.Value.Object("manifest")?.Object("schema")?.Array("columns").Select(static c => c.Text("name") ?? string.Empty).ToList() ?? [];
        var result = answer.Value.Object("result");
        var text = new StringBuilder();
        var rows = 0;
        while (result is { } part)
        {
            foreach (var row in part.Array("data_array"))
            {
                if (++rows > context.SampleRows)
                {
                    asset.MarkSampled();
                    break;
                }

                SqlText.AppendRow(text, columns, row.EnumerateArray());
            }

            if (rows > context.SampleRows || text.Length >= maxBytes || part.Whole("next_chunk_index") is not { } next) break;
            result = await api.GetAsync(new Uri(server, $"api/2.0/sql/statements/{answer.Value.Text("statement_id")}/result/chunks/{next}"), ct, CoverageScopes.Content);
        }

        return LiveInventory.Cut(Encoding.UTF8.GetBytes(text.ToString()), maxBytes);
    }

    private static string Escape(string path) => string.Join('/', path.Split('/').Select(Uri.EscapeDataString));

    private async Task<ConnectorInventory> DiscoverLiveAsync(ConnectorContext context, CancellationToken ct)
    {
        var settings = context.Source.Settings;
        var server = ValidateAndNormaliseEndpoint(settings.EndpointUrl);
        var (authHeader, _) = SignIn.Read(settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, authHeader));
        var found = new LiveInventory(context, api, "notebooks, files and tables");
        var next = NextPage.Token("page_token", static root => root.Text("next_page_token"));
        var everyone = new PrincipalRecord("dbx:group:users", "Everyone in the Databricks workspace", "group", BroadScope: true);
        var skippedTables = 0;
        var members = await ReadGroupsAsync();
        var source = $"dbx:{context.Source.Id}";

        var workspace = Repository("workspace", "workspace", server);
        var roots = (settings.IncludeSites ?? []).Select(static s => $"/{s.Trim().Trim('/')}").DefaultIfEmpty("/");
        foreach (var root in roots) await WalkWorkspaceAsync(root);
        await AddSettingsAsync("api/2.1/clusters/list?page_size=100", "clusters", "cluster_id", static c => c.Text("cluster_name"));
        await AddSettingsAsync("api/2.1/jobs/list?limit=100&expand_tasks=true", "jobs", "job_id", static j => j.Object("settings")?.Text("name"));

        // Everyone in the workspace can read this storage. It has no permissions, and can be switched off.
        if (await api.GetAsync(Dbfs("/"), ct, empty: HttpStatusCode.Forbidden) is { } top)
        {
            var storage = Repository("dbfs", "file storage", new Uri(server, "browse/data/dbfs"));
            await WalkStorageAsync(storage, top, [found.Grant(everyone, "databricks-shared-storage", storage.Id)]);
        }

        await foreach (var catalog in ListAsync("api/2.1/unity-catalog/catalogs?max_results=0", "catalogs"))
        {
            // Samples and records that Databricks provides itself.
            if (catalog.Text("name") is not { Length: > 0 } name || name is "system" or "samples" or "__databricks_internal" || found.IsFull()) continue;
            var repository = Repository($"catalog:{name}", name, new Uri(server, $"explore/data/{Uri.EscapeDataString(name)}"));
            await foreach (var schema in ListAsync($"api/2.1/unity-catalog/schemas?catalog_name={Uri.EscapeDataString(name)}&max_results=0", "schemas"))
            {
                if (schema.Text("name") is not { } schemaName || schemaName == "information_schema") continue;
                var where = $"catalog_name={Uri.EscapeDataString(name)}&schema_name={Uri.EscapeDataString(schemaName)}";
                await foreach (var table in ListAsync($"api/2.1/unity-catalog/tables?{where}&max_results=0&omit_columns=true", "tables")) await AddTableAsync(repository, name, schemaName, table);
                await foreach (var volume in ListAsync($"api/2.1/unity-catalog/volumes?{where}", "volumes"))
                {
                    if (volume.Text("name") is not { } volumeName) continue;
                    var id = $"{source}:volume:{name}.{schemaName}.{volumeName}";
                    await WalkVolumeAsync(repository, $"/Volumes/{name}/{schemaName}/{volumeName}", await CatalogReadersAsync("volume", $"{name}.{schemaName}.{volumeName}", "READ_VOLUME", volume.Text("owner"), id));
                }
            }
        }

        if (skippedTables > 0) api.Missed(CoverageScopes.Content, $"{skippedTables:N0} ORC {(skippedTables == 1 ? "file was" : "files were")} not read, because Riffle does not read that form");
        return found.Build();

        RepositoryRecord Repository(string key, string name, Uri address) => found.Repository(
            $"{source}:{key}", $"Databricks: {name}", address.AbsoluteUri, "databricks-workspace", [], encrypted: server.Scheme == Uri.UriSchemeHttps, tags: new() { ["host"] = server.Host });

        IAsyncEnumerable<JsonElement> ListAsync(string path, string property, string scope = CoverageScopes.Inventory) => api.ListAsync(new Uri(server, path), PagedApi.In(property), next, ct, scope);

        Uri Dbfs(string path) => new(server, $"api/2.0/dbfs/list?path={Uri.EscapeDataString(path)}");

        static string? Time(JsonElement item, string property) => item.Whole(property) is { } ms and > 0 ? DateTimeOffset.FromUnixTimeMilliseconds(ms).ToString("O") : null;

        async Task WalkWorkspaceAsync(string folder)
        {
            await foreach (var item in api.ListAsync(new Uri(server, $"api/2.0/workspace/list?path={Uri.EscapeDataString(folder)}"), PagedApi.In("objects"), NextPage.None, ct))
            {
                if (found.IsFull()) return;
                if (item.Text("path") is not { Length: > 0 } path) continue;
                var kind = item.Text("object_type")?.ToLowerInvariant();
                if (kind is "directory" or "repo") await WalkWorkspaceAsync(path);
                if (kind is not ("notebook" or "file" or "dashboard") || SkippedFiles.Contains(Path.GetExtension(path))) continue;
                var name = Path.GetFileName(path);
                var ending = kind == "notebook" ? item.Text("language") switch { "PYTHON" => ".py", "SQL" => ".sql", "SCALA" => ".scala", "R" => ".r", _ => ".txt" } : string.Empty;
                if (name.EndsWith(ending, StringComparison.OrdinalIgnoreCase)) ending = string.Empty;
                var id = $"{source}:workspace:{path}";
                found.Item(
                    workspace, id, name + ending, path, $"{server.AbsoluteUri}#workspace{path}", LocalFilesystemConnector.InferMimeType(Path.GetExtension(name + ending)), await ReadersAsync($"{kind}s", item.Whole("object_id"), id),
                    new() { ["kind"] = kind, ["path"] = path }, item.Whole("size") ?? 0, Time(item, "modified_at"), Time(item, "created_at"));
            }
        }

        async Task WalkStorageAsync(RepositoryRecord repository, JsonElement listing, List<AccessGrant> grants)
        {
            foreach (var item in listing.Array("files"))
            {
                if (found.IsFull()) return;

                // The first holds public examples. The second is listed with the catalogue it belongs to.
                if (item.Text("path") is not { Length: > 0 } path || path is "/databricks-datasets" or "/Volumes") continue;
                if (item.Flag("is_dir") == true)
                {
                    if (await api.GetAsync(Dbfs(path), ct) is { } inner) await WalkStorageAsync(repository, inner, grants);
                }
                else AddFile(repository, "dbfs", path, item, "modification_time", grants);
            }
        }

        async Task WalkVolumeAsync(RepositoryRecord repository, string folder, List<AccessGrant> grants)
        {
            await foreach (var item in ListAsync($"api/2.0/fs/directories{Escape(folder)}", "contents"))
            {
                if (found.IsFull()) return;
                if (item.Text("path") is not { Length: > 0 } path) continue;
                if (item.Flag("is_directory") == true) await WalkVolumeAsync(repository, path, grants);
                else AddFile(repository, "volume", path, item, "last_modified", grants);
            }
        }

        void AddFile(RepositoryRecord repository, string kind, string path, JsonElement item, string changed, List<AccessGrant> grants)
        {
            var ending = Path.GetExtension(path);
            var isUnread = ending.Equals(UnreadTable, StringComparison.OrdinalIgnoreCase);
            if (isUnread) skippedTables++;
            if (isUnread || SkippedFiles.Contains(ending)) return;
            found.Item(
                repository, $"{source}:{kind}:{path}", Path.GetFileName(path), path, $"{(kind == "dbfs" ? "dbfs:" : server.AbsoluteUri.TrimEnd('/'))}{path}", LocalFilesystemConnector.InferMimeType(ending), grants,
                new() { ["kind"] = kind, ["path"] = path }, item.Whole("file_size") ?? 0, Time(item, changed));
        }

        async Task AddTableAsync(RepositoryRecord repository, string catalog, string schema, JsonElement table)
        {
            if (table.Text("name") is not { Length: > 0 } name || found.IsFull()) return;
            if (SqlText.Name('`', catalog, schema, name) is not { } quoted)
            {
                SqlText.SkippedName(api, "Databricks");
                return;
            }

            var full = $"{catalog}.{schema}.{name}";
            var id = $"{source}:table:{full}";
            if (string.IsNullOrWhiteSpace(settings.ProjectId) && found.Warnings.Count == 0) found.Warnings.Add("Databricks tables are listed, with who can read them, but not opened. Name a SQL warehouse in the source to read their rows.");
            found.Item(
                repository, id, $"{full}.jsonl", $"/{catalog}/{schema}/{name}.jsonl", new Uri(server, $"explore/data/{Uri.EscapeDataString(catalog)}/{Uri.EscapeDataString(schema)}/{Uri.EscapeDataString(name)}").AbsoluteUri, "application/x-ndjson",
                await CatalogReadersAsync("table", full, "SELECT", table.Text("owner"), id), new() { ["kind"] = "table", ["path"] = quoted }, modified: Time(table, "updated_at"), created: Time(table, "created_at"));
        }

        // Settings of machines and jobs can have keys written into them.
        async Task AddSettingsAsync(string path, string kind, string key, Func<JsonElement, string?> nameOf)
        {
            await foreach (var item in ListAsync(path, kind))
            {
                if (found.IsFull()) return;
                if ((item.Text(key) ?? item.Whole(key)?.ToString()) is not { Length: > 0 } number) continue;
                var name = nameOf(item) ?? number;
                var id = $"{source}:{kind}:{number}";
                found.Text(workspace, id, $"{name}.{kind[..^1]}.json", $"/{kind}/{name}.json", new Uri(server, $"{(kind == "jobs" ? "jobs" : "compute/clusters")}/{number}").AbsoluteUri, "application/json", await ReadersAsync(kind, number, id), item.GetRawText());
            }
        }

        async Task<List<AccessGrant>> ReadersAsync(string kind, object? number, string target)
        {
            if (number is null || await api.GetAsync(new Uri(server, $"api/2.0/permissions/{kind}/{number}"), ct, CoverageScopes.Identity) is not { } answer) return [found.Grant(new PrincipalRecord("dbx:permitted", "People who Databricks lets open this", "group"), "databricks-permission", target)];
            var grants = new List<AccessGrant>();
            foreach (var entry in answer.Array("access_control_list"))
            {
                var levels = entry.Array("all_permissions").Select(static p => p.Text("permission_level")).ToList();
                var level = levels.Any(static l => l is "CAN_MANAGE" or "IS_OWNER") ? "admin" : levels.Contains("CAN_EDIT") ? "write" : "read";
                if (Named(entry.Text("user_name"), entry.Text("group_name"), entry.Text("service_principal_name"), entry.Text("display_name")) is { } who) grants.Add(found.Grant(who, "databricks-permission", target, level));
            }

            return grants;
        }

        async Task<List<AccessGrant>> CatalogReadersAsync(string kind, string name, string privilege, string? owner, string target)
        {
            var grants = new List<AccessGrant>();
            if (owner is not null) grants.Add(found.Grant(Unknown(owner), "databricks-owner", target, "admin"));
            await foreach (var entry in ListAsync($"api/2.1/unity-catalog/effective-permissions/{kind}/{Uri.EscapeDataString(name)}", "privilege_assignments", CoverageScopes.Identity))
            {
                if (entry.Text("principal") is not { } principal || principal == owner) continue;
                if (entry.Array("privileges").Any(p => p.Text("privilege") is { } held && (held == privilege || held == "ALL_PRIVILEGES"))) grants.Add(found.Grant(Unknown(principal), "databricks-grant", target));
            }

            return grants;
        }

        // The catalogue gives a name without saying whether it is a person, a group or an application.
        PrincipalRecord Unknown(string name) => name.Contains('@', StringComparison.Ordinal) ? Named(name, null, null, null)! : Guid.TryParse(name, out _) ? Named(null, null, name, null)! : Named(null, name, null, null)!;

        PrincipalRecord? Named(string? user, string? group, string? application, string? display) =>
            user is not null ? new PrincipalRecord($"dbx:user:{user}", display ?? user, "user", user)
            : application is not null ? new PrincipalRecord($"dbx:app:{application}", display ?? application, "service-principal")
            : group is null ? null
            : group is "users" or "account users" ? everyone
            : new PrincipalRecord($"dbx:group:{group}", group == "admins" ? "Databricks administrators" : group, "group", MemberIds: members.GetValueOrDefault(group), MemberCount: members.GetValueOrDefault(group)?.Count, BroadScope: PrincipalNaming.LooksOrganisationWide(group));

        async Task<Dictionary<string, List<string>>> ReadGroupsAsync()
        {
            var people = new Dictionary<string, string>(StringComparer.Ordinal);
            await foreach (var user in api.ListAsync(new Uri(server, "api/2.0/preview/scim/v2/Users?attributes=id,userName,displayName&startIndex=1&count=100"), PagedApi.In("Resources"), NextPage.Offset("startIndex"), ct, CoverageScopes.Identity))
            {
                if (user.Text("id") is { } id && user.Text("userName") is { } name) people[id] = found.Know(new PrincipalRecord($"dbx:user:{name}", user.Text("displayName") ?? name, "user", name)).Id;
            }

            var groups = new Dictionary<string, List<string>>(StringComparer.Ordinal);
            await foreach (var group in api.ListAsync(new Uri(server, "api/2.0/preview/scim/v2/Groups?startIndex=1&count=100"), PagedApi.In("Resources"), NextPage.Offset("startIndex"), ct, CoverageScopes.Identity))
            {
                if (group.Text("displayName") is { } name) groups[name] = [.. group.Array("members").Select(m => people.GetValueOrDefault(m.Text("value") ?? string.Empty)).OfType<string>()];
            }

            return groups;
        }
    }

    private static ConnectorInventory BuildFixtureInventory(string sourceId, string region)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");

        var allUsers = new PrincipalRecord("dbx:group:all-workspace-users", "Databricks Workspace Users (All Analysts & Engineers)", "group", BroadScope: true);
        var secOps = new PrincipalRecord("dbx:group:secops-analysts", "SecOps Lakehouse Administrators", "group", BroadScope: false);

        var dbfsRepoId = "dbx:dbfs:fixture:/FileStore";
        var sharedRepoId = "dbx:workspace:fixture:/Shared";
        var secRepoId = "dbx:workspace:fixture:/Users/secops";

        var dbfsGrants = new List<AccessGrant>
        {
            new("dbx-fix-dbfs-1", allUsers.Id, allUsers.DisplayName, allUsers.Type, "read", "dbx-dbfs-filestore-all-users", dbfsRepoId,
                "Legacy DBFS /FileStore/tables shadow CSV extract readable by all Databricks workspace users"),
        };

        var sharedGrants = new List<AccessGrant>
        {
            new("dbx-fix-sh-1", allUsers.Id, allUsers.DisplayName, allUsers.Type, "read", "dbx-shared-notebooks-all-users", sharedRepoId,
                "Databricks /Shared notebooks readable by all workspace users"),
        };

        var secGrants = new List<AccessGrant>
        {
            new("dbx-fix-sec-1", secOps.Id, secOps.DisplayName, secOps.Type, "read", "dbx-scoped-acl", secRepoId,
                "Restricted SecOps notebook folder"),
        };

        var repositories = new List<RepositoryRecord>
        {
            new(dbfsRepoId, sourceId, ConnectorTypes.DatabricksWs, "Databricks DBFS: adb-au-prod.azuredatabricks.net/FileStore", "https://adb-au-prod.azuredatabricks.net/dbfs/FileStore", "databricks-dbfs", true, false, true,
                new Dictionary<string, string> { ["path"] = "/FileStore", ["region"] = region }, dbfsGrants, Region: region),
            new(sharedRepoId, sourceId, ConnectorTypes.DatabricksWs, "Databricks Workspace: /Shared", "https://adb-au-prod.azuredatabricks.net/#workspace/Shared", "databricks-workspace", true, false, true,
                new Dictionary<string, string> { ["path"] = "/Shared", ["region"] = region }, sharedGrants, Region: region),
            new(secRepoId, sourceId, ConnectorTypes.DatabricksWs, "Databricks Workspace: /Users/secops", "https://adb-au-prod.azuredatabricks.net/#workspace/Users/secops", "databricks-workspace", true, false, true,
                new Dictionary<string, string> { ["path"] = "/Users/secops", ["region"] = region }, secGrants, Region: region),
        };

        var assets = new List<DiscoveredAsset>
        {
            new("dbx:fix:dbfs:payroll", "dbfs:/FileStore/tables/citizen_payroll_extract.csv", sourceId, ConnectorTypes.DatabricksWs, dbfsRepoId, "Databricks DBFS: adb-au-prod.azuredatabricks.net/FileStore", "citizen_payroll_extract.csv", "/FileStore/tables/citizen_payroll_extract.csv", "text/csv", FixtureContentMap["dbx:dbfs:payroll"].Length, now, dbfsGrants, Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "dbx:dbfs:payroll" }),
            new("dbx:fix:nb:etl", "https://adb-au-prod.azuredatabricks.net/#workspace/Shared/etl/Load_Grants_Warehouse", sourceId, ConnectorTypes.DatabricksWs, sharedRepoId, "Databricks Workspace: /Shared", "Load_Grants_Warehouse.py", "/Shared/etl/Load_Grants_Warehouse.py", "text/plain", FixtureContentMap["dbx:shared:etl"].Length, now, sharedGrants, Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "dbx:shared:etl" }),
            new("dbx:fix:nb:sql", "https://adb-au-prod.azuredatabricks.net/#workspace/Shared/notebooks/External_Vendor_Export", sourceId, ConnectorTypes.DatabricksWs, sharedRepoId, "Databricks Workspace: /Shared", "External_Vendor_Export.sql", "/Shared/notebooks/External_Vendor_Export.sql", "text/plain", FixtureContentMap["dbx:shared:sql"].Length, now, sharedGrants, Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "dbx:shared:sql" }),
            new("dbx:fix:nb:clean", "https://adb-au-prod.azuredatabricks.net/#workspace/Users/secops/Platform_Health_Metrics", sourceId, ConnectorTypes.DatabricksWs, secRepoId, "Databricks Workspace: /Users/secops", "Platform_Health_Metrics.py", "/Users/secops/Platform_Health_Metrics.py", "text/plain", FixtureContentMap["dbx:secops:clean"].Length, now, secGrants, Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "dbx:secops:clean" }),
        };

        return new ConnectorInventory(ConnectorTypes.DatabricksWs, sourceId, "fixture", now, [allUsers, secOps], repositories, assets, []);
    }

    private static HttpRequestMessage CreateGetRequest(Uri uri, AuthenticationHeaderValue? auth)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.UserAgent.ParseAdd("Riffle-DSPM-Scanner/1.0");
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        if (auth is not null) req.Headers.Authorization = auth;
        return req;
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
