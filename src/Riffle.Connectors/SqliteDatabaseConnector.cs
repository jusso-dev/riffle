using System.Globalization;
using System.Text;
using System.Text.Unicode;
using Microsoft.Data.Sqlite;
using Riffle.Core.Models;
using Riffle.Core.Security;

namespace Riffle.Connectors;

/// <summary>
/// Reads the tables in one SQLite file on this server. The file is opened so that it cannot be changed.
/// </summary>
public sealed class SqliteDatabaseConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.SqliteDb;

    /// <summary>A longer value is cut, and the table is then said to have been read in part.</summary>
    private const int LongestValue = 64 * 1024;

    private static readonly Dictionary<string, string> FixtureTableSamples = new(StringComparer.Ordinal)
    {
        ["hr_payroll_employees"] = FixturePayloads.PayrollTfnExportCsv,
        ["citizen_health_intake"] = FixturePayloads.CitizenIntakeHealthCsv,
        ["public_office_codes"] = "office_code,city,state\nSYD-01,Sydney,NSW\nCBR-02,Canberra,ACT\nMEL-03,Melbourne,VIC\n",
    };

    public Task<ConnectorTestResult> TestConnectionAsync(
        ConnectorContext context,
        CancellationToken cancellationToken = default)
    {
        if (IsFixtureMode(context.Source.Settings))
        {
            return Task.FromResult(ConnectionTest.Sample());
        }

        var rawPath = context.Source.Settings.RootPath;
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return Task.FromResult(ConnectionTest.NotConnected("Enter the path of the database file."));
        }

        var fullPath = Path.GetFullPath(rawPath);
        if (!File.Exists(fullPath))
        {
            return Task.FromResult(ConnectionTest.NotConnected($"There is no file at {fullPath}."));
        }

        try
        {
            using var conn = OpenReadOnly(fullPath);
            var tables = ListUserTables(conn).Count;

            return Task.FromResult(ConnectionTest.Connected($"{Path.GetFileName(fullPath)}, which has {tables:N0} {(tables == 1 ? "table" : "tables")}", Path.GetFileName(fullPath)));
        }
        catch (Exception ex) when (ex is SqliteException or IOException)
        {
            return Task.FromResult(ConnectionTest.NotConnected($"Riffle could not open the file: {ex.Message}"));
        }
    }

    public Task<ConnectorInventory> DiscoverAsync(
        ConnectorContext context,
        CancellationToken cancellationToken = default)
    {
        if (IsFixtureMode(context.Source.Settings))
        {
            return Task.FromResult(BuildFixtureInventory(context.Source.Id));
        }

        return Task.FromResult(DiscoverLive(context, cancellationToken));
    }

    public Task<byte[]> ReadAssetSampleAsync(
        ConnectorContext context,
        DiscoveredAsset asset,
        int maxBytes,
        CancellationToken cancellationToken = default)
    {
        if (IsFixtureMode(context.Source.Settings))
        {
            if (asset.Metadata is not null &&
                asset.Metadata.TryGetValue("table", out var fixTable) &&
                FixtureTableSamples.TryGetValue(fixTable, out var csv))
            {
                var bytes = Encoding.UTF8.GetBytes(csv);
                return Task.FromResult(bytes.Length > maxBytes ? bytes[..maxBytes] : bytes);
            }

            return Task.FromResult(Array.Empty<byte>());
        }

        var path = DatabasePath(context.Source.Settings);
        if (asset.Metadata?.TryGetValue("table", out var table) != true) return Task.FromResult(Array.Empty<byte>());
        using var connection = OpenReadOnly(path);
        using var command = connection.CreateCommand();

        // One more row than wanted is enough to know there are more.
        command.CommandText = $"SELECT * FROM {QuoteIdentifier(table!)} LIMIT $limit";
        command.Parameters.AddWithValue("$limit", context.SampleRows + 1);
        using var reader = command.ExecuteReader();
        var columns = Enumerable.Range(0, reader.FieldCount).Select(reader.GetName).ToArray();
        var rows = new List<IReadOnlyList<string?>>();
        var length = 0L;
        while (reader.Read())
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (rows.Count == context.SampleRows || length >= maxBytes)
            {
                asset.MarkSampled();
                break;
            }

            var row = new string?[columns.Length];
            for (var i = 0; i < row.Length; i++)
            {
                row[i] = Text(reader, i, asset);
                length += row[i]!.Length;
            }

            rows.Add(row);
        }

        reader.Close();
        if (asset.Metadata.ContainsKey(DiscoveredAsset.SampledKey) && rows.Count > 0) asset.CountRows(rows.Count, CountRows(connection, table!));
        return Task.FromResult(LiveInventory.Cut(Encoding.UTF8.GetBytes(SecurityHelpers.FormatCsv(columns, rows)), maxBytes));
    }

    /// <summary>Counts the rows of a table, up to a number that takes no time to reach.</summary>
    private static long CountRows(SqliteConnection connection, string table)
    {
        using var command = connection.CreateCommand();
        command.CommandText = $"SELECT count(*) FROM (SELECT 1 FROM {QuoteIdentifier(table)} LIMIT {MostRowsCounted})";
        return (long)command.ExecuteScalar()!;
    }

    private const int MostRowsCounted = 5_000_000;

    private static string Text(SqliteDataReader reader, int column, DiscoveredAsset asset)
    {
        if (reader.IsDBNull(column)) return string.Empty;
        string? text;
        if (reader.GetValue(column) is byte[] bytes)
        {
            // Programs often store text as bytes. Anything else, such as a picture, is not read.
            text = bytes.AsSpan().Contains((byte)0) || !Utf8.IsValid(bytes) ? null : Encoding.UTF8.GetString(bytes);
        }
        else
        {
            text = Convert.ToString(reader.GetValue(column), CultureInfo.InvariantCulture) ?? string.Empty;
        }

        if (text is not null && text.Length <= LongestValue) return text;
        asset.MarkSampled();
        return text is null ? "[not text]" : text[..LongestValue];
    }

    private static string DatabasePath(SourceSettings settings)
    {
        if (string.IsNullOrWhiteSpace(settings.RootPath)) throw new InvalidOperationException("Enter the path of the database file.");
        var path = Path.GetFullPath(settings.RootPath);
        return File.Exists(path) ? path : throw new FileNotFoundException($"There is no file at {path}.", path);
    }

    private static ConnectorInventory DiscoverLive(ConnectorContext context, CancellationToken ct)
    {
        var settings = context.Source.Settings;
        var path = DatabasePath(settings);
        using var client = context.CreateHttpClient();
        var found = new LiveInventory(context, new PagedApi(client, context, static uri => new HttpRequestMessage(HttpMethod.Get, uri)), "tables");
        var file = new FileInfo(path);
        var id = $"sqlite:db:{SecurityHelpers.Sha256Hex(path)[..12]}";

        // The same person or group as on a file share, because it is the same kind of access.
        List<AccessGrant> grants = [];
        if (LocalFilesystemConnector.HasMode(path, UnixFileMode.OtherRead) && LocalFilesystemConnector.HasMode(file.DirectoryName!, UnixFileMode.OtherExecute))
        {
            grants.Add(found.Grant(LocalFilesystemConnector.AnyLocalAccount, "filesystem-world-readable", id, summary: "The file permissions let any account on the file server read it"));
        }

        var repository = found.Repository(
            id, $"sqlite://{file.Name}", path, "sqlite-database", grants, encrypted: false, unverified: ["encryption"],
            encryptionDetails: "Riffle cannot tell whether the disk that holds this file is encrypted", tags: new() { ["file"] = file.Name });
        var only = (settings.TableAllowlist ?? []).Select(static t => t.Trim()).Where(static t => t.Length > 0).ToHashSet(StringComparer.OrdinalIgnoreCase);
        using var connection = OpenReadOnly(path);
        foreach (var table in ListUserTables(connection))
        {
            ct.ThrowIfCancellationRequested();
            if (only.Count > 0 && !only.Contains(table)) continue;
            if (found.IsFull()) break;
            found.Item(
                repository, $"sqlite:{context.Source.Id}:{SecurityHelpers.Sha256Hex($"{path}:{table}")[..16]}", table, $"tables/{table}", $"sqlite://{file.Name}/{table}", "text/csv", [],
                new() { ["table"] = table }, modified: file.LastWriteTimeUtc.ToString("O"), created: file.CreationTimeUtc.ToString("O"));
        }

        return found.Build();
    }

    private static ConnectorInventory BuildFixtureInventory(string sourceId)
    {
        var now = DateTimeOffset.UtcNow;
        var stale = now.AddDays(-205).ToString("O");
        const string repoId = "sqlite:fixture:shadow-hr-analytics";

        var principals = new List<PrincipalRecord>
        {
            new("sqlite:group:bi-analysts", "AD Group: AU-BI-All-Analysts", "group", MemberIds: ["sqlite:user:dev.contractor"], MemberCount: 85, BroadScope: true),
            new("sqlite:user:dev.contractor", "External BI Contractor", "external-guest", Email: "contractor@bi-partner.com.au", External: true),
        };

        var repoGrants = new List<AccessGrant>
        {
            new("sqlite-g1", "sqlite:group:bi-analysts", "AD Group: AU-BI-All-Analysts", "group", "read", "smb-share-group", repoId, "Unencrypted shadow SQLite file readable by broad BI analyst group"),
        };

        var repo = new RepositoryRecord(
            Id: repoId,
            SourceId: sourceId,
            ConnectorType: ConnectorTypes.SqliteDb,
            Name: "sqlite://shadow-hr-analytics.db",
            Location: "sqlite://shadow-hr-analytics.db",
            Kind: "sqlite-database",
            Encrypted: false,
            PublicAccessEnabled: false,
            Managed: false,
            Tags: new Dictionary<string, string> { ["engine"] = "sqlite3", ["env"] = "analytics-shadow" },
            Grants: repoGrants,
            Region: "local-onprem",
            EncryptionDetails: "Unencrypted local SQLite database dump");

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: "sqlite:fixture:tbl-payroll",
                CanonicalUri: "sqlite://shadow-hr-analytics.db/hr_payroll_employees",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.SqliteDb,
                RepositoryId: repoId,
                RepositoryName: repo.Name,
                Name: "hr_payroll_employees",
                Path: "tables/hr_payroll_employees",
                MimeType: "text/csv",
                SizeBytes: Encoding.UTF8.GetByteCount(FixturePayloads.PayrollTfnExportCsv),
                LastModifiedAt: stale,
                Grants: repoGrants.Select(g => g with { TargetResourceId = "sqlite:fixture:tbl-payroll" }).ToList(),
                Encrypted: false,
                Metadata: new Dictionary<string, string> { ["table"] = "hr_payroll_employees", ["rowCount"] = "3" }),
            new(
                Id: "sqlite:fixture:tbl-health",
                CanonicalUri: "sqlite://shadow-hr-analytics.db/citizen_health_intake",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.SqliteDb,
                RepositoryId: repoId,
                RepositoryName: repo.Name,
                Name: "citizen_health_intake",
                Path: "tables/citizen_health_intake",
                MimeType: "text/csv",
                SizeBytes: Encoding.UTF8.GetByteCount(FixturePayloads.CitizenIntakeHealthCsv),
                LastModifiedAt: stale,
                Grants: repoGrants.Select(g => g with { TargetResourceId = "sqlite:fixture:tbl-health" }).ToList(),
                Encrypted: false,
                Metadata: new Dictionary<string, string> { ["table"] = "citizen_health_intake", ["rowCount"] = "2" }),
            new(
                Id: "sqlite:fixture:tbl-codes",
                CanonicalUri: "sqlite://shadow-hr-analytics.db/public_office_codes",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.SqliteDb,
                RepositoryId: repoId,
                RepositoryName: repo.Name,
                Name: "public_office_codes",
                Path: "tables/public_office_codes",
                MimeType: "text/csv",
                SizeBytes: 96,
                LastModifiedAt: now.AddDays(-10).ToString("O"),
                Grants: repoGrants.Select(g => g with { TargetResourceId = "sqlite:fixture:tbl-codes" }).ToList(),
                Encrypted: false,
                Metadata: new Dictionary<string, string> { ["table"] = "public_office_codes", ["rowCount"] = "3" }),
        };

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.SqliteDb,
            SourceId: sourceId,
            Mode: "fixture",
            CollectedAt: now.ToString("O"),
            Principals: principals,
            Repositories: [repo],
            Assets: assets,
            Warnings: []);
    }

    private static SqliteConnection OpenReadOnly(string fullPath)
    {
        var csb = new SqliteConnectionStringBuilder
        {
            DataSource = fullPath,
            Mode = SqliteOpenMode.ReadOnly,
            Pooling = false,
        };
        var conn = new SqliteConnection(csb.ConnectionString);
        conn.Open();
        return conn;
    }

    private static List<string> ListUserTables(SqliteConnection conn)
    {
        var tables = new List<string>();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name";
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            var name = reader.GetString(0);
            if (!string.IsNullOrWhiteSpace(name)) tables.Add(name);
        }

        return tables;
    }

    private static string QuoteIdentifier(string identifier) =>
        $"\"{identifier.Replace("\"", "\"\"", StringComparison.Ordinal)}\"";

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
