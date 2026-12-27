using System.Net;
using System.Reflection;
using System.Text;
using Riffle.Classifiers;
using Riffle.Connectors;
using Riffle.Core;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

/// <summary>
/// A scanner that cannot see its data must never report that the data has been fixed.
/// These tests cover every way a scan can observe less than it did last time.
/// </summary>
public sealed class ScanIntegrityTests
{
    private const string TfnRecord = "Employee tax file number (TFN): 865 414 088";

    /// <summary>A connector whose inventory, contents, and failures are set by the test.</summary>
    private sealed class ScriptedConnector(string type) : IDataConnector
    {
        public string ConnectorType => type;
        public Dictionary<string, string> Files { get; } = new(StringComparer.Ordinal);
        public HashSet<string> Unreadable { get; } = new(StringComparer.Ordinal);

        /// <summary>What to send when a file is read, where that is not what is in it.</summary>
        public Dictionary<string, string> SendsInstead { get; } = new(StringComparer.Ordinal);

        /// <summary>What goes wrong each time a file is read, until there is nothing left to go wrong.</summary>
        public Dictionary<string, Queue<Exception>> Fails { get; } = new(StringComparer.Ordinal);
        public Exception? DiscoveryError { get; set; }
        public string? ProbeUrl { get; set; }
        public bool Public { get; set; }
        public bool SharesAccounts { get; set; }
        public Action? OnDiscover { get; set; }

        public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
            Task.FromResult(new ConnectorTestResult(true, "live", "ok"));

        public async Task<ConnectorInventory> DiscoverAsync(ConnectorContext context, CancellationToken cancellationToken = default)
        {
            OnDiscover?.Invoke();
            cancellationToken.ThrowIfCancellationRequested();
            if (DiscoveryError is not null) throw DiscoveryError;
            if (ProbeUrl is not null)
            {
                // The result is deliberately ignored, which is how a swallowed failure behaves.
                using var client = context.CreateHttpClient();
                using var _ = await RetryHelper.SendWithRetryAsync(client, () => new HttpRequestMessage(HttpMethod.Get, ProbeUrl), baseDelayMs: 1, cancellationToken: cancellationToken);
            }

            var repoId = $"{type}:repo";
            var sourceId = context.Source.Id;
            return new ConnectorInventory(
                type,
                sourceId,
                "live",
                DateTimeOffset.UtcNow.ToString("O"),
                [new PrincipalRecord("user:casey", "Casey", "user")],
                [new RepositoryRecord(repoId, sourceId, type, "Records", "test://records", "s3-bucket", true, Public, true, new() { ["note"] = "TAG-CONTENT" }, [new AccessGrant("g1", "user:casey", "Casey", "user", "read", "direct", repoId, "Direct grant")], Region: "ap-southeast-2")],
                Files.Select(f => new DiscoveredAsset(
                    $"{type}/{f.Key}", $"test://{type}/{f.Key}", sourceId, type, repoId, "Records", f.Key, f.Key, "text/plain", f.Value.Length,
                    DateTimeOffset.UtcNow.ToString("O"), [], Metadata: new() { ["inlineContent"] = f.Value })).ToList(),
                []);
        }

        public Task<byte[]> ReadAssetSampleAsync(ConnectorContext context, DiscoveredAsset asset, int maxBytes, CancellationToken cancellationToken = default) =>
            Fails.TryGetValue(asset.Name, out var problems) && problems.TryDequeue(out var problem)
                ? throw problem
                : Unreadable.Contains(asset.Name)
                ? throw new HttpRequestException("Response status code does not indicate success: 403 (Forbidden).", null, HttpStatusCode.Forbidden)
                : Task.FromResult(Encoding.UTF8.GetBytes(SendsInstead.GetValueOrDefault(asset.Name) ?? Files[asset.Name]).Take(maxBytes).ToArray());
    }

    private sealed class StatusHandler(Func<int, HttpStatusCode> status) : HttpMessageHandler
    {
        private int _calls;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(status(Interlocked.Increment(ref _calls))) { RequestMessage = request });
    }

    private sealed record Harness(RiffleEngine Engine, IRiffleStore Store, ScriptedConnector Primary, ScriptedConnector Secondary, string PrimaryId, string SecondaryId)
    {
        public FindingRecord Finding(string assetName) => Store.ListFindings().Single(f => f.AssetName == assetName);

        public ScanSourceOutcome Outcome(ScanRecord scan, string sourceId) => scan.SourceOutcomes!.Single(o => o.SourceId == sourceId);
    }

    private static Harness Create(IRiffleStore? store = null, HttpMessageHandler? http = null)
    {
        store ??= new InMemoryRiffleStore();
        var primary = new ScriptedConnector(ConnectorTypes.AwsS3) { Files = { ["payroll.txt"] = TfnRecord } };
        var secondary = new ScriptedConnector(ConnectorTypes.AzureBlob) { Files = { ["grants.txt"] = TfnRecord + " grants" } };
        var engine = new RiffleEngine(store, new ConnectorRegistry([primary, secondary]), http);
        var a = engine.CreateSource(new CreateSourceRequest("Primary", ConnectorTypes.AwsS3, true, new SourceSettings(Mode: "live")));
        var b = engine.CreateSource(new CreateSourceRequest("Secondary", ConnectorTypes.AzureBlob, true, new SourceSettings(Mode: "live")));
        return new Harness(engine, store, primary, secondary, a.Id, b.Id);
    }

    [Fact]
    public async Task Picture_IsListedAsNotInspectedAndNotDownloaded()
    {
        var h = Create();
        h.Primary.Files["licence scan.JPG"] = "anything";
        h.Primary.Files["PROTECTED-floor-plan.png"] = "anything";
        h.Primary.Unreadable.UnionWith(["licence scan.JPG", "PROTECTED-floor-plan.png"]); // Reading either would fail.

        var scan = await h.Engine.RunScanAsync();

        var photo = scan.Assets.Single(static a => a.Name == "licence scan.JPG");
        Assert.Equal((InspectionStatuses.NotInspected, false), (photo.InspectionStatus, photo.IsSensitive));
        Assert.Equal(["Riffle does not open pictures, so nothing in the file has been checked"], photo.Classification.Warnings);
        Assert.Equal(PspfLevels.Protected, scan.Assets.Single(static a => a.Name == "PROTECTED-floor-plan.png").Classification.Pspf.HighestLevel); // By its name.
        Assert.Equal(2, scan.Scan.AssetsNotInspected);
        Assert.Empty(scan.Scan.Warnings);
    }

    [Fact]
    public async Task SpreadsheetNamedAsAPicture_IsStillRead()
    {
        var root = Directory.CreateTempSubdirectory("riffle-named-");
        try
        {
            await File.WriteAllTextAsync(Path.Combine(root.FullName, "holiday.jpg"), "name,tfn\n" + string.Concat(Enumerable.Range(0, 400).Select(static i => $"Person {i},none\n")) + "Casey,123 456 782\n");
            await File.WriteAllBytesAsync(Path.Combine(root.FullName, "real.jpg"), [0xFF, 0xD8, 0xFF, 0xE0, .. System.Security.Cryptography.RandomNumberGenerator.GetBytes(9_000)]);
            var engine = new RiffleEngine(new InMemoryRiffleStore());
            engine.CreateSource(new CreateSourceRequest("Share", ConnectorTypes.LocalFs, true, new SourceSettings(Mode: "live", RootPath: root.FullName)));

            var scan = await engine.RunScanAsync();

            Assert.Equal(1, scan.Assets.Single(static a => a.Name == "holiday.jpg").Classification.CountsByRule[ClassifierRuleIds.AuTfn]);
            Assert.Equal(InspectionStatuses.NotInspected, scan.Assets.Single(static a => a.Name == "real.jpg").InspectionStatus);
        }
        finally
        {
            root.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task DownloadThatIsCutOff_IsTriedAgain()
    {
        static HttpIOException Lost() => new(HttpRequestError.ResponseEnded, "The response ended prematurely.");
        var h = Create();
        h.Primary.Fails["payroll.txt"] = new([Lost(), new IOException("Unable to read", Lost())]);
        h.Secondary.Fails["grants.txt"] = new([Lost(), Lost(), Lost()]);

        var scan = await h.Engine.RunScanAsync();

        Assert.Null(scan.Assets.Single(static a => a.Name == "payroll.txt").InspectionStatus);
        Assert.Equal([$"Could not read 'test://{ConnectorTypes.AzureBlob}/grants.txt': The connection was lost while it was being read, three times"], scan.Scan.Warnings.Where(static w => w.Contains("Could not read", StringComparison.Ordinal)));
    }

    public static TheoryData<Exception, string> Problems => new()
    {
        { new HttpRequestException("no", null, HttpStatusCode.Forbidden), "The source does not let Riffle read it (HTTP 403)" },
        { new HttpRequestException("no", null, HttpStatusCode.NotFound), "It was no longer there when Riffle went to read it (HTTP 404)" },
        { new HttpRequestException("no", null, HttpStatusCode.TooManyRequests), "The source was too busy to send it, although Riffle waited and asked again (HTTP 429)" },
        { new HttpRequestException("no", null, HttpStatusCode.BadGateway), "The source had a fault of its own (HTTP 502)" },
        { new HttpRequestException("An error occurred while sending the request."), "The source could not be reached" },
        { new TaskCanceledException("The request was canceled due to the configured HttpClient.Timeout"), "The source took too long to answer" },
        { new UnauthorizedAccessException("Access to the path '/srv/pay.csv' is denied."), "Riffle's account is not allowed to open it" },
        { new InvalidOperationException("The object is archived in GLACIER and would have to be restored first."), "The object is archived in GLACIER and would have to be restored first" },
    };

    [Theory]
    [MemberData(nameof(Problems))]
    public void ProblemReadingAnItem_IsGivenInPlainWords(Exception problem, string expected) => Assert.Equal(expected, ReadProblem.Describe(problem));

    [Theory]
    [InlineData("", "The source says that it holds 43 bytes, and sent none")]
    [InlineData("<!DOCTYPE html>\n<html><head><title>Sign in to your account</title></head><body>...</body></html>", "The source sent a sign-in page instead. Check that its credentials still work")]
    [InlineData("<html><form action=\"/session\"><input name=\"p\" type=\"password\"></form></html>", "The source sent a sign-in page instead. Check that its credentials still work")]
    public async Task SomethingElseInPlaceOfAFile_IsNotReportedAsClean(string sent, string why)
    {
        var h = Create();
        await h.Engine.RunScanAsync();
        h.Primary.SendsInstead["payroll.txt"] = sent;

        var second = await h.Engine.RunScanAsync();

        Assert.Equal(InspectionStatuses.Unreadable, second.Assets.Single(static a => a.Name == "payroll.txt").InspectionStatus);
        Assert.Contains($"Could not read 'test://{ConnectorTypes.AwsS3}/payroll.txt': {why}", second.Scan.Warnings);
        Assert.Equal(FindingStatuses.Open, h.Finding("payroll.txt").Status);
        Assert.False(second.Scan.CoverageComplete);
    }

    [Fact]
    public async Task FileThatCannotBeChecked_IsReportedAndDoesNotEndTheScan()
    {
        var fails = false;
        var connector = new ScriptedConnector(ConnectorTypes.AwsS3) { Files = { ["payroll.txt"] = TfnRecord, ["other.txt"] = TfnRecord + " other" } };
        var engine = new RiffleEngine(new InMemoryRiffleStore(), new ConnectorRegistry([connector]))
        {
            Classifier = (bytes, name, type, options) => fails && name == "payroll.txt"
                ? throw new System.Text.RegularExpressions.RegexMatchTimeoutException()
                : AustralianClassifierEngine.ClassifyBuffer(bytes, name, type, options),
        };
        engine.CreateSource(new CreateSourceRequest("Primary", ConnectorTypes.AwsS3, true, new SourceSettings(Mode: "live")));
        await engine.RunScanAsync();

        fails = true;
        connector.Files["payroll.txt"] += " changed";
        connector.Files["other.txt"] += " changed";
        var second = await engine.RunScanAsync();

        Assert.Equal(InspectionStatuses.Unreadable, second.Assets.Single(static a => a.Name == "payroll.txt").InspectionStatus);
        Assert.Null(second.Assets.Single(static a => a.Name == "other.txt").InspectionStatus);
        Assert.Contains(second.Scan.Warnings, static w => w.EndsWith("payroll.txt': it took too long to check", StringComparison.Ordinal));
        Assert.All(second.Findings, static f => Assert.Equal(FindingStatuses.Open, f.Status)); // What was known about it still stands.
        Assert.Equal(2, second.Findings.Count);
    }

    [Fact]
    public async Task ListOfPeople_IsAFindingOnlyWhereItShouldNotBe()
    {
        var h = Create();
        var people = "name,email\n" + string.Join('\n', Enumerable.Range(0, 30).Select(static i => $"Abbey {(char)('A' + (i % 26))}lder,person{i}@mail.net.au"));
        h.Primary.Files["members.csv"] = people;
        h.Primary.Files["staging/members-export.csv"] = people + "\nCasey Birch,casey@mail.net.au";

        var scan = await h.Engine.RunScanAsync();

        Assert.All(scan.Assets.Where(static a => a.Name.Contains("members", StringComparison.Ordinal)), static a => Assert.True(a.IsSensitive));
        Assert.DoesNotContain(scan.Findings, static f => f.AssetName == "members.csv");
        var finding = Assert.Single(scan.Findings, static f => f.AssetName.EndsWith("members-export.csv", StringComparison.Ordinal));
        Assert.Equal(31, finding.DataCounts![ClassifierRuleIds.ContactDetails]);
        Assert.StartsWith("Contact details", finding.Title, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ResultsAreFoundOnePageAtATimeAndEveryChangeShowsAtOnce()
    {
        var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"riffle-pages-{Guid.NewGuid():N}"));
        var database = Path.Combine(root.FullName, "..", $"riffle-pages-{Guid.NewGuid():N}.db");
        try
        {
            for (var i = 0; i < 25; i++) await File.WriteAllTextAsync(Path.Combine(root.FullName, $"payroll-{i:00}.csv"), "tfn\n123 456 782\n");
            for (var i = 0; i < 5; i++) await File.WriteAllTextAsync(Path.Combine(root.FullName, $"notes-{i}.txt"), "Nothing here.");
            await File.WriteAllBytesAsync(Path.Combine(root.FullName, "photo.png"), [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, .. new byte[64]]);

            using var store = new SqliteRiffleStore(database);
            var engine = new RiffleEngine(store);
            engine.CreateSource(new CreateSourceRequest("Share", ConnectorTypes.LocalFs, true, new SourceSettings(Mode: "live", RootPath: root.FullName)));
            await engine.RunScanAsync();

            // Every item is on one page and no more, even when they are equal in what they are sorted by.
            var seen = new List<string>();
            for (var offset = 0; offset < 31; offset += 10) seen.AddRange(engine.SearchAssets(new AssetQuery(Offset: offset, Limit: 10)).Assets.Select(static a => a.Id));
            Assert.Equal(31, seen.Distinct().Count());
            Assert.Equal((25, 31), (engine.SearchAssets(new AssetQuery(SensitiveOnly: true)).Total, engine.SearchAssets(new AssetQuery(SensitiveOnly: true)).All));
            Assert.Equal(26, engine.SearchAssets(new AssetQuery(SensitiveOnly: true, OrUnread: true)).Total);
            Assert.Equal("payroll-07.csv", Assert.Single(engine.SearchAssets(new AssetQuery("payroll-07 tax file")).Assets).Name); // Words can be in different places.
            Assert.Equal(["photo.png"], engine.SearchAssets(new AssetQuery(SortBy: "name", Offset: 30, Ascending: true)).Assets.Select(static a => a.Name));

            var page = engine.SearchFindings(new FindingQuery(Status: FindingQuery.Active, Limit: 10));
            Assert.Equal((10, 25, 25, 25), (page.Findings.Count, page.Total, page.All, page.Active));
            Assert.Equal([ConnectorTypes.LocalFs], page.ConnectorTypes);

            // All 25 files hold the same thing, and only the riskiest copies are listed.
            var copies = engine.SearchCopies(new CopiesQuery("payroll-24"));
            Assert.Equal((1, 1, 25), (copies.Total, copies.All, Assert.Single(copies.Clusters).CopyCount));
            Assert.Equal((0, 1), (engine.SearchCopies(new CopiesQuery("minutes")).Total, engine.SearchCopies(new CopiesQuery(Offset: 1)).Total));

            // The results are kept in memory, so a change has to replace them.
            engine.BulkTriageFindings(new BulkTriageRequest(page.Findings.Select(static f => f.Id).ToList(), FindingStatuses.FalsePositive));
            var left = engine.SearchFindings(new FindingQuery(Status: FindingQuery.Active));
            Assert.Equal((15, 25, 15), (left.Total, left.All, left.Active));
            Assert.Equal(10, engine.MatchingFindingIds(new FindingQuery(Status: FindingStatuses.FalsePositive, Limit: 1)).Ids.Count);
            Assert.Equal(0, engine.SearchFindings(new FindingQuery(DueOnly: true)).Total);

            File.Delete(Path.Combine(root.FullName, "payroll-00.csv"));
            await engine.RunScanAsync();
            Assert.Equal(30, engine.SearchAssets(new AssetQuery()).All);
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            root.Delete(recursive: true);
            foreach (var file in new[] { database, database + "-wal", database + "-shm" }.Where(File.Exists)) File.Delete(file);
        }
    }

    /// <summary>The console and the server share one list of names, so a new kind of anything only has to be named once.</summary>
    [Fact]
    public void EverythingHasAName()
    {
        static IEnumerable<string> Codes(Type type) => type.GetFields(BindingFlags.Public | BindingFlags.Static).Where(static f => f.IsLiteral && f.FieldType == typeof(string)).Select(static f => (string)f.GetRawConstantValue()!);
        Assert.Empty(Codes(typeof(ConnectorTypes)).Except(Names.Codes("connectors")));
        Assert.Empty(Codes(typeof(ClassifierRuleIds)).Except(Names.Codes("data")));
        Assert.Empty(Codes(typeof(FindingStatuses)).Except(Names.Codes("findingStatuses")));
        Assert.Empty(Codes(typeof(AssuranceStatuses)).Except([.. Names.Codes("assurance"), AssuranceStatuses.UnknownRegion]));

        var source = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "src"));
        var actions = Directory.EnumerateFiles(source, "*.cs", SearchOption.AllDirectories)
            .SelectMany(static file => System.Text.RegularExpressions.Regex.Matches(File.ReadAllText(file), "(?:RecordAuditEvent|AppendAudit[A-Za-z]*)\\(\\s*\"([a-z_.]+)\"").Select(static m => m.Groups[1].Value))
            .ToHashSet();
        Assert.True(actions.Count > 15);
        Assert.Empty(actions.Except(Names.Codes("audit")));

        Assert.Equal(("Amazon S3", "Something new", "my-rule"), (Names.Connector("aws-s3"), Names.Connector("something-new"), Names.Data("my-rule")));
    }

    /// <summary>These files go to people who have never seen Riffle, and some go to an auditor.</summary>
    [Fact]
    public async Task ASpreadsheetReadsLikeTheConsoleAndNeverCallsAnUnreadFileClean()
    {
        var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"riffle-sheet-{Guid.NewGuid():N}"));
        try
        {
            await File.WriteAllTextAsync(Path.Combine(root.FullName, "Zoë pay.csv"), "tfn\n123 456 782\n");
            await File.WriteAllTextAsync(Path.Combine(root.FullName, "notes.txt"), "Nothing here.");
            await File.WriteAllBytesAsync(Path.Combine(root.FullName, "photo.png"), [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, .. new byte[64]]);
            var engine = new RiffleEngine(new InMemoryRiffleStore());
            engine.CreateSource(new CreateSourceRequest("Share", ConnectorTypes.LocalFs, true, new SourceSettings(Mode: "live", RootPath: root.FullName)));
            var scan = await engine.RunScanAsync();

            var items = Read(Spreadsheets.Items(scan.Assets));
            Assert.Equal(("Yes", "Yes", "Tax file number", "Folder on this server"), (items["Zoë pay.csv"]["Sensitive"], items["Zoë pay.csv"]["Read"], items["Zoë pay.csv"]["Kinds of data"], items["Zoë pay.csv"]["Source"]));
            Assert.Equal(("No", "Yes", ""), (items["notes.txt"]["Sensitive"], items["notes.txt"]["Read"], items["notes.txt"]["Anyone can open it"]));
            Assert.Equal(("Not known", "Holds no text that can be read"), (items["photo.png"]["Sensitive"], items["photo.png"]["Read"]));
            Assert.All(items.Values, static i => Assert.Equal("Location not confirmed", i["Held in"]));

            var finding = Assert.Single(Read(Spreadsheets.Findings(scan.Findings, FindingSlaPolicy.Default()), "Item").Values);
            Assert.Equal(("Open", "Tax file number 12****82", "Tax file number 1"), (finding["Status"], finding["Examples, mostly hidden"], finding["How many of each"]));
            Assert.Matches("^20\\d\\d-\\d\\d-\\d\\d \\d\\d:\\d\\d$", finding["First seen (UTC)"]);

            // A list that was cut short says so in the file, because the file is all its reader has.
            var access = engine.GetEntitlementMatrix();
            Assert.DoesNotContain("This file stops at", Spreadsheets.Access(access), StringComparison.Ordinal);
            Assert.Contains("This file stops at 1 of 5,000 rows.", Spreadsheets.Access(access with { TotalEntitlements = 5_000, Truncated = true, Entitlements = [.. access.Entitlements.Take(1)] }), StringComparison.Ordinal);
        }
        finally
        {
            root.Delete(recursive: true);
        }

        static Dictionary<string, Dictionary<string, string>> Read(string csv, string key = "Item")
        {
            Assert.StartsWith("\uFEFF", csv, StringComparison.Ordinal); // Without it Excel shows "ZoÃ«".
            var lines = csv[1..].Split('\n').Select(static line => System.Text.RegularExpressions.Regex.Matches(line, "(?:^|,)(?:\"((?:[^\"]|\"\")*)\"|([^,]*))").Select(static m => (m.Groups[1].Value + m.Groups[2].Value).Replace("\"\"", "\"", StringComparison.Ordinal)).ToList()).ToList();
            return lines.Skip(1).Select(cells => lines[0].Zip(cells).ToDictionary(static c => c.First, static c => c.Second)).ToDictionary(row => row[key]);
        }
    }

    [Fact]
    public async Task AFolderScanGroupsWhatItCouldNotReachAndNeverWaitsOnAPipe()
    {
        if (OperatingSystem.IsWindows()) return;
        var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"riffle-walk-{Guid.NewGuid():N}"));
        var outside = Path.Combine(Path.GetTempPath(), $"riffle-outside-{Guid.NewGuid():N}.txt");
        try
        {
            await File.WriteAllTextAsync(outside, "tfn: 123 456 782");
            await File.WriteAllTextAsync(Path.Combine(root.FullName, "notes.txt"), "hello");
            for (var i = 0; i < 3; i++)
            {
                File.CreateSymbolicLink(Path.Combine(root.FullName, $"link{i}.txt"), outside);
                var locked = Directory.CreateDirectory(Path.Combine(root.FullName, $"locked{i}"));
                File.SetUnixFileMode(locked.FullName, UnixFileMode.None);
                await File.WriteAllTextAsync(Path.Combine(Directory.CreateDirectory(Path.Combine(root.FullName, $"deep{i}", "a", "b")).FullName, "x.txt"), "x");
            }

            using (var made = System.Diagnostics.Process.Start("mkfifo", Path.Combine(root.FullName, "pipe"))) await made.WaitForExitAsync();
            await File.WriteAllTextAsync(Path.Combine(root.FullName, ".riffle-access.json"), "{ \"managed\": secret");

            var connector = new LocalFilesystemConnector();
            ConnectorContext Context(bool follow) => new(new DataSourceConfig("src", "Share", ConnectorTypes.LocalFs, true, new SourceSettings(Mode: "live", RootPath: root.FullName, MaxDepth: 1, FollowSymlinks: follow), "", ""));
            var inventory = await connector.DiscoverAsync(Context(follow: false));

            Assert.Equal(["notes.txt", "pipe"], inventory.Assets.Select(static a => a.Name));
            Assert.Equal(["3 links to another place were not followed in " + root.Name + ", such as link0.txt."], inventory.Warnings);
            Assert.Collection(inventory.Gaps!,
                static g => Assert.Equal((CoverageScopes.Identity, ".riffle-access.json could not be read, so who can reach these files is not known. It stops making sense at line 1, character 14"), (g.Scope, g.Detail)),
                static g => Assert.Equal("3 folders are more than 1 level down and were not opened, such as deep0/a. Raise the limit on this source to include them", g.Detail),
                static g => Assert.Equal("3 folders could not be opened, such as locked0", g.Detail));
            Assert.Empty(await connector.ReadAssetSampleAsync(Context(follow: false), inventory.Assets[1], 1_000).WaitAsync(TimeSpan.FromSeconds(5)));

            // Even when links are followed, none leads out of the folder.
            var followed = await connector.DiscoverAsync(Context(follow: true));
            Assert.Equal(2, followed.Assets.Count);
            Assert.Equal([$"3 links lead out of {root.Name} and were not followed, such as link0.txt."], followed.Warnings);
        }
        finally
        {
            foreach (var folder in root.EnumerateDirectories("locked*")) File.SetUnixFileMode(folder.FullName, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            root.Delete(recursive: true);
            File.Delete(outside);
        }
    }

    [Fact]
    public async Task FailedSource_KeepsItsFindingsOpenAndDoesNotStopOtherSources()
    {
        var h = Create();
        var first = await h.Engine.RunScanAsync();

        h.Primary.DiscoveryError = new HttpRequestException("The security token included in the request is expired");
        h.Secondary.Files["new.txt"] = TfnRecord + " new";
        var second = await h.Engine.RunScanAsync();

        Assert.Equal(ScanStatuses.Completed, second.Scan.Status);
        Assert.False(second.Scan.CoverageComplete);
        Assert.Equal(FindingStatuses.Open, h.Finding("payroll.txt").Status);
        Assert.Equal(0, second.Scan.ResolvedFindingsCount);
        Assert.True(second.Scan.PostureScore <= first.Scan.PostureScore, "Losing access must not improve posture.");
        Assert.Contains(second.Assets, static a => a.Name == "new.txt");

        var outcome = h.Outcome(second.Scan, h.PrimaryId);
        Assert.Equal(SourceCoverageStatuses.Failed, outcome.Status);
        Assert.Equal(1, outcome.AssetsCarriedForward);
        Assert.Contains("expired", outcome.ErrorMessage, StringComparison.Ordinal);

        // The unobserved item stays visible, is labelled, and still appears in the access graph.
        var carried = second.Assets.Single(static a => a.Name == "payroll.txt");
        Assert.Equal(InspectionStatuses.CarriedForward, carried.InspectionStatus);
        Assert.Equal(first.Assets.Single(static a => a.Name == "payroll.txt").LastObservedAt, carried.LastObservedAt);
        Assert.Equal(1, carried.ReachablePrincipalCount);
    }

    [Theory]
    [InlineData(HttpStatusCode.Forbidden)]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.InternalServerError)]
    public async Task HttpFailureSwallowedByConnector_IsDetectedAndHoldsFindings(HttpStatusCode status)
    {
        var h = Create(http: new StatusHandler(_ => status));
        h.Primary.Files["second.txt"] = TfnRecord + " second";
        await h.Engine.RunScanAsync();

        h.Primary.ProbeUrl = "https://storage.example.test/list?token=do-not-log";
        h.Primary.Files.Remove("payroll.txt");
        var scan = (await h.Engine.RunScanAsync()).Scan;

        Assert.Equal(FindingStatuses.Open, h.Finding("payroll.txt").Status);
        var outcome = h.Outcome(scan, h.PrimaryId);
        Assert.Equal(SourceCoverageStatuses.Partial, outcome.Status);
        var gap = Assert.Single(outcome.Gaps);
        Assert.Equal((int)status, gap.HttpStatus);
        Assert.Contains("storage.example.test", gap.Detail, StringComparison.Ordinal);
        Assert.DoesNotContain("do-not-log", gap.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RequestThatSucceedsOnRetry_IsNotReportedAsAGap()
    {
        var h = Create(http: new StatusHandler(static call => call == 1 ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.OK));
        h.Primary.ProbeUrl = "https://storage.example.test/list";

        var scan = (await h.Engine.RunScanAsync()).Scan;

        Assert.True(scan.CoverageComplete);
        Assert.Empty(h.Outcome(scan, h.PrimaryId).Gaps);
    }

    [Fact]
    public async Task MissingOptionalSetting_IsNotReportedAsAGap()
    {
        var h = Create(http: new StatusHandler(static _ => HttpStatusCode.NotFound));
        h.Primary.ProbeUrl = "https://storage.example.test/bucket?policy";

        Assert.True((await h.Engine.RunScanAsync()).Scan.CoverageComplete);
    }

    [Fact]
    public async Task UnreadableItem_KeepsItsLastKnownClassification()
    {
        var h = Create();
        await h.Engine.RunScanAsync();

        h.Primary.Unreadable.Add("payroll.txt");
        var result = await h.Engine.RunScanAsync(new TriggerScanRequest(Incremental: false));

        var asset = result.Assets.Single(static a => a.Name == "payroll.txt");
        Assert.Equal(InspectionStatuses.Unreadable, asset.InspectionStatus);
        Assert.Contains(ClassifierRuleIds.AuTfn, asset.Classification.UniqueRuleIds);
        Assert.Equal(FindingStatuses.Open, h.Finding("payroll.txt").Status);
        Assert.Equal(1, result.Scan.AssetsUnreadable);
        Assert.Equal(SourceCoverageStatuses.Partial, h.Outcome(result.Scan, h.PrimaryId).Status);

        // Once access returns, the item is classified again even though its content never changed.
        h.Primary.Unreadable.Clear();
        h.Primary.Files["payroll.txt"] = "Tax file numbers have been removed.";
        var recovered = await h.Engine.RunScanAsync();
        Assert.True(recovered.Scan.CoverageComplete);
        Assert.Equal(FindingStatuses.Remediated, h.Finding("payroll.txt").Status);
    }

    [Fact]
    public async Task ItemRemovedFromFullyObservedSource_IsRemediated()
    {
        var h = Create();
        h.Primary.Files["second.txt"] = TfnRecord + " second";
        await h.Engine.RunScanAsync();

        h.Primary.Files.Remove("payroll.txt");
        var scan = (await h.Engine.RunScanAsync()).Scan;

        var finding = h.Finding("payroll.txt");
        Assert.Equal(FindingStatuses.Remediated, finding.Status);
        Assert.Contains("the item is no longer in the source", finding.Notes, StringComparison.Ordinal);
        Assert.Equal(1, scan.ResolvedFindingsCount);
    }

    [Fact]
    public async Task SourceThatSuddenlyLooksEmpty_NeedsASecondScanToConfirm()
    {
        var h = Create();
        await h.Engine.RunScanAsync();

        // For example a network share that is no longer mounted: no error, just nothing there.
        h.Primary.Files.Clear();
        var held = (await h.Engine.RunScanAsync()).Scan;
        Assert.Equal(FindingStatuses.Open, h.Finding("payroll.txt").Status);
        Assert.Equal(SourceCoverageStatuses.Partial, h.Outcome(held, h.PrimaryId).Status);

        var confirmed = (await h.Engine.RunScanAsync()).Scan;
        Assert.Equal(FindingStatuses.Remediated, h.Finding("payroll.txt").Status);
        Assert.True(confirmed.CoverageComplete);
    }

    [Fact]
    public async Task ItemsThatCouldNotBeInspected_AreCountedAndLabelled()
    {
        var h = Create();
        h.Primary.Files["photo.raw"] = new string('\0', 400);
        h.Primary.Files["export.txt"] = new string('x', DocumentExtractor.DefaultMaxBytes + 10);

        var result = await h.Engine.RunScanAsync(new TriggerScanRequest(MaxSampleBytes: 4096));

        string? StatusOf(string name) => result.Assets.Single(a => a.Name == name).InspectionStatus;
        Assert.Equal(InspectionStatuses.PartlyInspected, StatusOf("export.txt"));
        Assert.Equal(InspectionStatuses.NotInspected, StatusOf("photo.raw"));
        Assert.Null(StatusOf("payroll.txt"));
        Assert.Equal(1, result.Scan.AssetsNotInspected);
        Assert.Equal(1, result.Scan.AssetsPartlyInspected);
        Assert.True(result.Scan.CoverageComplete, "The source itself was fully observed.");
    }

    [Fact]
    public async Task LocalFolderThatCannotBeListedOrIsTooDeep_IsReportedAsAGap()
    {
        if (OperatingSystem.IsWindows()) return;
        var root = Directory.CreateTempSubdirectory("riffle-gaps-");
        var locked = root.CreateSubdirectory("locked");
        try
        {
            root.CreateSubdirectory("a/b/c");
            await File.WriteAllTextAsync(Path.Combine(root.FullName, "a", "b", "c", "deep.txt"), TfnRecord);
            await File.WriteAllTextAsync(Path.Combine(root.FullName, "top.txt"), TfnRecord);
            File.SetUnixFileMode(locked.FullName, UnixFileMode.None);
            var engine = new RiffleEngine(new InMemoryRiffleStore());
            engine.CreateSource(new CreateSourceRequest("Share", ConnectorTypes.LocalFs, true, new SourceSettings(Mode: "local", RootPath: root.FullName, MaxDepth: 2)));

            var result = await engine.RunScanAsync();

            var gaps = result.Scan.SourceOutcomes!.Single().Gaps.Select(static g => g.Detail).ToList();
            Assert.Contains(gaps, static g => g.Contains("more than 2 levels down", StringComparison.Ordinal));
            if (Environment.UserName != "root") Assert.Contains(gaps, static g => g.Contains("locked", StringComparison.Ordinal));

            // Riffle cannot see whether the volume is encrypted, so it does not say that it is not.
            Assert.DoesNotContain(Assert.Single(result.Assets).Exposures, static e => e.Type == "unencrypted-storage");
        }
        finally
        {
            File.SetUnixFileMode(locked.FullName, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            root.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task ScopedScan_KeepsTheRestOfTheWorkspaceInView()
    {
        var h = Create();
        await h.Engine.RunScanAsync();

        var scoped = await h.Engine.RunScanAsync(new TriggerScanRequest(SourceIds: [h.PrimaryId]));

        Assert.Equal(1, scoped.Scan.AssetsScanned);
        Assert.Equal(2, h.Store.ListAssets().Count);
        Assert.Equal(SourceCoverageStatuses.NotTargeted, h.Outcome(scoped.Scan, h.SecondaryId).Status);
        Assert.Contains(scoped.Graph.Nodes, static n => n.Label == "grants.txt");
        Assert.Equal(1, h.Finding("grants.txt").OccurrenceCount);
        Assert.Equal(2, h.Finding("payroll.txt").OccurrenceCount);
    }

    [Fact]
    public async Task ScanningOneSource_DoesNotHideAFaultInAnother()
    {
        var h = Create();
        await h.Engine.RunScanAsync();
        h.Primary.DiscoveryError = new IOException("Host is down");
        await h.Engine.RunScanAsync();

        var scoped = await h.Engine.RunScanAsync(new TriggerScanRequest(SourceIds: [h.SecondaryId]));

        var outcome = h.Outcome(scoped.Scan, h.PrimaryId);
        Assert.Equal(SourceCoverageStatuses.Failed, outcome.Status);
        Assert.False(outcome.Targeted);
        Assert.Contains("Host is down", outcome.ErrorMessage, StringComparison.Ordinal);
        Assert.Contains("Primary", h.Engine.GetComplianceSummary().Limitation, StringComparison.Ordinal);

        h.Primary.DiscoveryError = null;
        var recovered = await h.Engine.RunScanAsync(new TriggerScanRequest(SourceIds: [h.PrimaryId]));
        Assert.Equal(SourceCoverageStatuses.Complete, h.Outcome(recovered.Scan, h.PrimaryId).Status);
        Assert.Null(h.Engine.GetComplianceSummary().Limitation);
    }

    [Fact]
    public async Task SourceThatFailedOnItsOwn_IsStillReportedAfterOthersAreScanned()
    {
        var h = Create();
        await h.Engine.RunScanAsync();
        h.Primary.DiscoveryError = new IOException("Host is down");
        await Assert.ThrowsAsync<ScanSourcesUnavailableException>(() => h.Engine.RunScanAsync(new TriggerScanRequest(SourceIds: [h.PrimaryId])));

        var other = await h.Engine.RunScanAsync(new TriggerScanRequest(SourceIds: [h.SecondaryId]));

        Assert.Equal(SourceCoverageStatuses.Failed, h.Outcome(other.Scan, h.PrimaryId).Status);
    }

    [Fact]
    public async Task SourceThatHasNeverBeenScanned_IsReportedAsUnverified()
    {
        var h = Create();
        await h.Engine.RunScanAsync(new TriggerScanRequest(SourceIds: [h.PrimaryId]));
        Assert.Contains("Secondary", h.Engine.GetComplianceSummary().Limitation, StringComparison.Ordinal);

        await h.Engine.RunScanAsync();
        Assert.Null(h.Engine.GetComplianceSummary().Limitation);
        h.Engine.CreateSource(new CreateSourceRequest("Added later", ConnectorTypes.AwsS3, true, new SourceSettings(Mode: "live")));

        var added = h.Engine.GetLatestScan()!.SourceOutcomes!.Single(static o => o.SourceName == "Added later");
        Assert.Equal(SourceCoverageStatuses.NeverObserved, added.Status);
        Assert.Contains("Added later", h.Engine.GetComplianceSummary().Limitation, StringComparison.Ordinal);
        Assert.Contains("Added later", h.Engine.GetNdbTriageReport().AssessmentSummary, StringComparison.Ordinal);
    }

    /// <summary>The demonstration's folder is read like any other, but nobody should take its files for real ones.</summary>
    [Fact]
    public void DemonstrationFolder_IsSampleDataUntilItIsPointedSomewhereElse()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);
        var demo = new SourceSettings(Mode: "local", RootPath: "/demo", FixtureScenario: "demonstration");
        var source = engine.CreateSource(new CreateSourceRequest("Shared network drive", ConnectorTypes.LocalFs, true, demo));

        bool Sample(SourceSettings settings) => SourceModes.HoldsSampleData(engine.UpdateSource(source.Id, new UpdateSourceRequest(null, null, settings))!.Settings);

        Assert.True(Sample(demo with { Mode = "live" }));
        Assert.False(Sample(demo with { Mode = "live", RootPath = "/srv/finance" }));
        Assert.True(SourceModes.HoldsSampleData(new SourceSettings(Mode: "fixture")));
        Assert.False(SourceModes.HoldsSampleData(new SourceSettings(Mode: "live")));
    }

    [Fact]
    public async Task SwitchingFromSampleDataToTheRealSource_NeverShowsSampleItemsAsLastSeen()
    {
        var engine = new RiffleEngine(new InMemoryRiffleStore(), httpHandler: new StatusHandler(static _ => HttpStatusCode.Forbidden));
        var source = engine.CreateSource(new CreateSourceRequest("Wiki", ConnectorTypes.ConfluenceDc, true, new SourceSettings(Mode: SourceModes.Sample)));
        var sample = await engine.RunScanAsync();
        Assert.NotEmpty(sample.Assets);
        Assert.True(sample.Scan.SourceOutcomes!.Single().SampleData);
        Assert.Contains("made-up sample data", ExecutiveReport.Build("Agency", sample.Scan, sample.Assets, sample.Findings, sample.Compliance, sample.Graph), StringComparison.Ordinal);

        engine.UpdateSource(source.Id, new UpdateSourceRequest(null, null, new SourceSettings(EndpointUrl: "https://wiki.example.gov.au/", DelegatedTokenEnvVar: "RIFFLE_NOT_SET")));
        try
        {
            var live = await engine.RunScanAsync();
            Assert.Empty(live.Assets);
        }
        catch (ScanSourcesUnavailableException ex)
        {
            Assert.Equal(0, ex.Outcomes.Single().AssetsCarriedForward);
        }
    }

    [Theory]
    [InlineData("ghp_abcdefghijklmnopqrstuvwxyz0123456789")]
    [InlineData("s3cr3t-value")]
    [InlineData("Bearer abc")]
    public void SecretInPlaceOfAVariableName_IsRejectedAndNotRepeated(string pasted)
    {
        var engine = new RiffleEngine(new InMemoryRiffleStore());

        var ex = Assert.Throws<ArgumentException>(() => engine.CreateSource(new CreateSourceRequest("Repo", ConnectorTypes.GitLabRepo, true, new SourceSettings(DelegatedTokenEnvVar: pasted))));

        Assert.DoesNotContain(pasted, ex.Message, StringComparison.Ordinal);
        Assert.Empty(engine.ListSources());
    }

    [Fact]
    public async Task FileThatCouldNotBeRead_IsNotReportedAsCorrectlyLabelled()
    {
        var h = Create();
        Assert.Equal("Not assessed", h.Engine.GetLabellingAudit().AlignmentText);
        h.Primary.Unreadable.Add("payroll.txt");
        h.Secondary.Unreadable.Add("grants.txt");
        h.Secondary.Files["notes.txt"] = "Agenda for the staff picnic";
        var scan = await h.Engine.RunScanAsync();

        var audit = h.Engine.GetLabellingAudit();
        Assert.Equal((2, 1, 100), (audit.NotInspectedCount, audit.CompliantCount, audit.AlignmentPercent));
        var recommendation = h.Engine.GetAssetLabelRecommendation(scan.Assets.Single(static a => a.Name == "payroll.txt").Id)!;
        Assert.Equal("not-inspected", recommendation.AlignmentStatus);
        Assert.False(recommendation.ActionRequired);
    }

    [Fact]
    public async Task IgnoringOneFile_LeavesTheSamePathElsewhereOpenAndComesBackWhenItEnds()
    {
        var h = Create();
        h.Secondary.Files["payroll.txt"] = TfnRecord + " a public copy";
        await h.Engine.RunScanAsync();
        FindingRecord Find(string sourceId) => h.Store.ListFindings().Single(f => f.SourceId == sourceId && f.AssetName == "payroll.txt");
        var mine = Find(h.PrimaryId);

        var ignored = h.Engine.SuppressFinding(mine.Id, new SuppressFindingRequest("Approved archive", DateTimeOffset.UtcNow.AddDays(30).ToString("O")))!;
        var scan = await h.Engine.RunScanAsync();

        Assert.Equal(FindingStatuses.Ignored, Find(h.PrimaryId).Status);
        Assert.Equal(FindingStatuses.Open, Find(h.SecondaryId).Status);
        Assert.Equal(0, scan.Scan.ResolvedFindingsCount);

        // The rule ends: the problem is still there, so the finding returns.
        h.Engine.SavePolicy(h.Engine.GetPolicy() with { Suppressions = [ignored.Rule with { ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(-1).ToString("O") }] });
        await h.Engine.RunScanAsync();
        var back = Find(h.PrimaryId);
        Assert.Equal(FindingStatuses.Open, back.Status);
        Assert.Contains("no longer hides it", back.Notes, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("pattern")]
    [InlineData("data type")]
    [InlineData("lowest risk")]
    public async Task FindingHiddenByPolicy_IsNeverRecordedAsFixed(string how)
    {
        var h = Create();
        await h.Engine.RunScanAsync();
        var before = h.Finding("payroll.txt");
        var policy = h.Engine.GetPolicy();
        h.Engine.SavePolicy(how switch
        {
            "pattern" => policy with { Suppressions = [new SuppressionRule("r1", "*payroll*", null, "Approved")] },
            "data type" => policy with { DisabledRuleIds = before.DataClasses },
            _ => policy with { MinFindingRiskScore = 100 },
        });

        var hidden = await h.Engine.RunScanAsync();

        Assert.Equal(FindingStatuses.Ignored, h.Finding("payroll.txt").Status);
        Assert.Equal(0, hidden.Scan.ResolvedFindingsCount);
        Assert.Contains(new AlignrEmbeddingAdapter(h.Engine).BuildChecks().Checks, c => c.ResourceName.EndsWith("payroll.txt", StringComparison.Ordinal) && c.Status == "WARNING");

        h.Engine.SavePolicy(policy);
        await h.Engine.RunScanAsync();
        Assert.Equal(FindingStatuses.Open, h.Finding("payroll.txt").Status);
    }

    [Fact]
    public async Task IgnoringOneKindOfData_KeepsTheFindingOpenForTheRest()
    {
        var h = Create();
        h.Primary.Files["payroll.txt"] = TfnRecord + "\nMedicare Card Number: 2428 77910 1\n";
        await h.Engine.RunScanAsync();
        var finding = h.Finding("payroll.txt");
        Assert.True(finding.DataClasses.Count > 1);

        var result = h.Engine.SuppressFinding(finding.Id, new SuppressFindingRequest("Known", DateTimeOffset.UtcNow.AddDays(5).ToString("O"), ClassifierRuleIds.AuTfn))!;

        Assert.Equal(FindingStatuses.Open, result.Finding.Status);
    }

    [Fact]
    public async Task ControlWithNoFindings_IsNotVerifiedWhileASourceCannotBeRead()
    {
        var h = Create();
        await h.Engine.RunScanAsync();
        Assert.Contains(h.Engine.GetComplianceSummary().Controls, static c => c.Status == AssuranceStatuses.Compliant);

        h.Primary.DiscoveryError = new IOException("Host is down");
        await h.Engine.RunScanAsync();

        Assert.DoesNotContain(h.Engine.GetComplianceSummary().Controls, static c => c.Status == AssuranceStatuses.Compliant);
        Assert.Contains(h.Engine.GetComplianceSummary().Controls, static c => c.Status == AssuranceStatuses.Unverified);
        Assert.NotEqual(AssuranceStatuses.Compliant, h.Engine.GetDataResidencyAudit().ComplianceStatus);
        h.Engine.CreateSource(new CreateSourceRequest("Later", ConnectorTypes.AwsS3, true, new SourceSettings(Mode: "live")));
        Assert.Contains(h.Engine.GetDashboardSummary().LatestScan!.SourceOutcomes!, static o => o.Status == SourceCoverageStatuses.NeverObserved);
    }

    [Fact]
    public void AuditLog_StatesItsRealSizeAndCanShowOneKind()
    {
        var path = Path.Combine(Path.GetTempPath(), $"riffle-audit-{Guid.NewGuid():N}.db");
        try
        {
            using var sqlite = new SqliteRiffleStore(path);
            foreach (IRiffleStore store in new IRiffleStore[] { sqlite, new InMemoryRiffleStore() })
            {
                var engine = new RiffleEngine(store);
                engine.RecordAuditEvent("policy.updated", "first");
                for (var i = 0; i < 600; i++) engine.RecordAuditEvent("scan.completed", $"scan {i}");

                var page = engine.GetAuditLog(limit: 100);
                Assert.Equal((601, 100, "scan 599"), (page.TotalEvents, page.Events.Count, page.Events[0].Summary));
                var policy = engine.GetAuditLog(limit: 100, kind: "policy");
                Assert.Equal((601, 1, "first"), (policy.TotalEvents, policy.MatchingEvents, Assert.Single(policy.Events).Summary));
                Assert.Equal(601, engine.GetAuditLog(limit: int.MaxValue).Events.Count);
            }
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task ExecutiveReport_DisclosesWhatWasNotObserved()
    {
        var h = Create();
        await h.Engine.RunScanAsync();
        string Report(ScanExecutionResult r) => ExecutiveReport.Build("Agency", r.Scan, r.Assets, r.Findings, r.Compliance, r.Graph);
        Assert.Contains("Every source was fully checked the last time it was scanned.", Report(await h.Engine.RunScanAsync()), StringComparison.Ordinal);

        h.Primary.DiscoveryError = new IOException("<token expired>");
        var html = Report(await h.Engine.RunScanAsync());

        Assert.Contains("1 of 2 sources could not be fully checked.", html, StringComparison.Ordinal);
        Assert.Contains("&lt;token expired&gt;", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ScanWithNoObservableSource_FailsAndLeavesTheLastSnapshotInPlace()
    {
        var h = Create();
        var good = await h.Engine.RunScanAsync();
        h.Primary.DiscoveryError = new IOException("Name or service not known");
        h.Secondary.DiscoveryError = new IOException("Name or service not known");

        var ex = await Assert.ThrowsAsync<ScanSourcesUnavailableException>(() => h.Engine.RunScanAsync());

        Assert.Contains("Primary", ex.Message, StringComparison.Ordinal);
        Assert.Equal(good.Scan.Id, h.Store.GetLatestScan()!.Id);
        Assert.Equal(2, h.Store.ListAssets().Count);
        var failed = h.Store.ListScans()[0];
        Assert.Equal(ScanStatuses.Failed, failed.Status);
        Assert.Equal(2, failed.SourceOutcomes!.Count);
        Assert.False(h.Engine.IsScanRunning());
    }

    [Fact]
    public async Task CancelledScan_IsRecordedAsCancelled()
    {
        var h = Create();
        using var cts = new CancellationTokenSource();
        h.Primary.OnDiscover = cts.Cancel;

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => h.Engine.RunScanAsync(cancellationToken: cts.Token));

        Assert.Equal(ScanStatuses.Cancelled, Assert.Single(h.Store.ListScans()).Status);
        Assert.Null(h.Store.GetLatestScan());
    }

    [Fact]
    public async Task RunningScan_ReportsProgressAndCanBeCancelled()
    {
        var h = Create();
        Assert.False(h.Engine.GetScanProgress().Running);
        Assert.False(h.Engine.CancelScan());

        ScanProgressResponse? during = null;
        h.Primary.OnDiscover = () =>
        {
            during = h.Engine.GetScanProgress();
            Assert.True(h.Engine.CancelScan());
        };
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => h.Engine.RunScanAsync());

        Assert.True(during!.Running);
        Assert.Equal("listing", during.Phase);
        Assert.Equal(2, during.SourcesTotal);
        Assert.Equal(h.Store.ListScans().Single().Id, during.ScanId);
        Assert.Equal(ScanStatuses.Cancelled, h.Store.ListScans().Single().Status);
        Assert.False(h.Engine.GetScanProgress().Running);
    }

    [Fact]
    public async Task WorkspaceStaysVisibleWhileAScanIsRunning()
    {
        var h = Create();
        await h.Engine.RunScanAsync();

        var assetsDuringScan = 0;
        h.Primary.OnDiscover = () => assetsDuringScan = h.Store.ListAssets().Count;
        await h.Engine.RunScanAsync();

        Assert.Equal(2, assetsDuringScan);
    }

    [Fact]
    public async Task ExcludedItem_IsClosedWithoutClaimingItWasFixed()
    {
        var h = Create();
        await h.Engine.RunScanAsync();

        h.Engine.SavePolicy(h.Engine.GetPolicy() with { ExcludePathPatterns = ["payroll*"] });
        var scan = (await h.Engine.RunScanAsync()).Scan;

        Assert.Equal(0, scan.ResolvedFindingsCount);
        Assert.Contains("in a path the policy skips", h.Finding("payroll.txt").Notes, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AcceptedRisk_ReopensWhenTheItemBecomesPublic()
    {
        var h = Create();
        await h.Engine.RunScanAsync();
        h.Engine.UpdateFinding(h.Finding("payroll.txt").Id, new UpdateFindingRequest(FindingStatuses.AcceptedRisk, Notes: "Agreed with the owner", AcceptedUntil: DateTimeOffset.UtcNow.AddDays(30).ToString("O")));

        await h.Engine.RunScanAsync();
        Assert.Equal(FindingStatuses.AcceptedRisk, h.Finding("payroll.txt").Status);

        h.Primary.Public = true;
        await h.Engine.RunScanAsync();

        var finding = h.Finding("payroll.txt");
        Assert.Equal(FindingStatuses.Open, finding.Status);
        Assert.Contains("more exposed than when the risk was accepted (public bucket)", finding.Notes, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(null, "2099-01-01")]
    [InlineData("Agreed with the owner", null)]
    [InlineData("  ", "2099-01-01")]
    [InlineData("Agreed with the owner", "2020-01-01")]
    [InlineData("Agreed with the owner", "soon")]
    public async Task AcceptingARisk_NeedsAReasonAndAFutureDate(string? reason, string? until)
    {
        var h = Create();
        await h.Engine.RunScanAsync();
        var id = h.Finding("payroll.txt").Id;

        Assert.Throws<ArgumentException>(() => h.Engine.UpdateFinding(id, new UpdateFindingRequest(FindingStatuses.AcceptedRisk, null, reason, until)));
        Assert.Throws<ArgumentException>(() => h.Engine.BulkTriageFindings(new BulkTriageRequest([id], FindingStatuses.AcceptedRisk, null, reason, until)));
        Assert.Equal(FindingStatuses.Open, h.Finding("payroll.txt").Status);
    }

    [Fact]
    public async Task ChangingAFinding_RecordsWhoDidItAndTouchesNothingElse()
    {
        var h = Create();
        await h.Engine.RunScanAsync();
        var before = h.Finding("payroll.txt");

        h.Engine.UpdateFinding(before.Id, new UpdateFindingRequest(FindingStatuses.InReview, "owner@agency.gov.au", "Ticket 12"), actor: "analyst@agency.gov.au");
        var after = h.Finding("payroll.txt");
        Assert.Equal(before with { Status = FindingStatuses.InReview, Assignee = "owner@agency.gov.au", Notes = "Ticket 12" }, after);

        // Null keeps a value and an empty string clears it.
        h.Engine.UpdateFinding(before.Id, new UpdateFindingRequest(Assignee: ""), actor: "analyst@agency.gov.au");
        Assert.Null(h.Finding("payroll.txt").Assignee);
        Assert.Equal("Ticket 12", h.Finding("payroll.txt").Notes);

        h.Engine.BulkTriageFindings(new BulkTriageRequest([before.Id], FindingStatuses.FalsePositive, null, "Test data"), actor: "lead@agency.gov.au");
        Assert.Equal("Ticket 12\nTest data", h.Finding("payroll.txt").Notes);

        for (var i = 0; i < 600; i++) h.Engine.RecordAuditEvent("report.exported", "Noise");
        var history = h.Engine.GetFindingHistory(before.Id)!.Events;
        Assert.Equal(["lead@agency.gov.au", "analyst@agency.gov.au", "analyst@agency.gov.au"], history.Select(static e => e.Actor));
    }

    public static TheoryData<string> PolicyChanges => new(PolicyVariants.Keys);

    private static readonly Dictionary<string, Func<WorkspaceScanPolicy, ScannedAssetRecord, WorkspaceScanPolicy>> PolicyVariants = new(StringComparer.Ordinal)
    {
        ["skip a path"] = static (p, _) => p with { ExcludePathPatterns = ["*.csv"] },
        ["turn off a kind of data"] = static (p, _) => p with { DisabledRuleIds = [ClassifierRuleIds.AuTfn, ClassifierRuleIds.AuAbn, ClassifierRuleIds.AuBsbAccount] },
        ["ignore one item"] = static (p, a) => p with { Suppressions = [new SuppressionRule("sup-1", a.Path, null, "Approved", "tester", "2099-01-01T00:00:00Z", a.Id)] },
        ["ignore a path everywhere"] = static (p, a) => p with { Suppressions = [new SuppressionRule("sup-1", $"*{a.Name}", null, "Approved", "tester", "2099-01-01T00:00:00Z")] },
        ["ignore one kind of data"] = static (p, _) => p with { Suppressions = [new SuppressionRule("sup-1", "*", ClassifierRuleIds.AuTfn, "Approved", "tester", "2099-01-01T00:00:00Z")] },
        ["an ignore rule that has ended"] = static (p, _) => p with { Suppressions = [new SuppressionRule("sup-1", "*", null, "Approved", "tester", "2020-01-01T00:00:00Z")] },
        ["raise the lowest risk"] = static (p, _) => p with { MinFindingRiskScore = 95 },
        ["approve fewer regions"] = static (p, _) => p with { AllowedRegions = ["australiacentral"] },
        ["approve more regions"] = static (p, _) => p with { AllowedRegions = ["*", "us-east-1", "ap-southeast-2", "australiaeast", "AUS", "local-onprem"] },
        ["call data old sooner"] = static (p, _) => p with { StaleThresholdDays = 14 },
    };

    [Theory]
    [MemberData(nameof(PolicyChanges))]
    public async Task PolicyPreview_SaysWhatTheNextScanReports(string change)
    {
        var engine = new RiffleEngine(new InMemoryRiffleStore());
        await engine.BootstrapDemoTenancyAsync();
        var sensitive = engine.Store.ListAssets().Where(static a => a.IsSensitive).OrderByDescending(static a => a.RiskScore).ThenBy(static a => a.Id, StringComparer.Ordinal).First();
        var candidate = PolicyVariants[change](engine.GetPolicy(), sensitive);

        var preview = engine.SimulatePolicyDryRun(candidate);
        Assert.False(preview.NeedsScan);

        engine.SavePolicy(candidate);
        await engine.RunScanAsync();
        var open = engine.Store.ListFindings().Where(static f => f.Status is FindingStatuses.Open or FindingStatuses.InReview).ToList();

        Assert.Equal(open.Count, preview.ProjectedOpenFindings);
        Assert.Equal(open.Count(static f => f.Exposures.Contains("offshore-region")), preview.ProjectedOffshoreRegionFindings);
        Assert.Equal(
            preview.CurrentOpenFindings + preview.NewFindings - preview.SuppressedByPathExclusions - preview.SuppressedByTimeBoundRules - preview.SuppressedByDisabledRules - preview.FilteredByMinRiskScore,
            preview.ProjectedOpenFindings);

        // Undoing it brings back things that were hidden, which only a scan can count.
        if (preview.ProjectedOpenFindings < preview.CurrentOpenFindings && change != "raise the lowest risk")
        {
            Assert.True(engine.SimulatePolicyDryRun(WorkspaceScanPolicy.Default()).NeedsScan);
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("claire")]
    [InlineData("payroll")]
    [InlineData("TAX FILE")]
    [InlineData("agency-syd")]
    [InlineData("nobody at all")]
    public async Task AccessSearch_CountsExactlyWhatMatches(string text)
    {
        var engine = new RiffleEngine(new InMemoryRiffleStore());
        await engine.BootstrapDemoTenancyAsync();
        var index = engine.GetAccessIndex()!;
        var broad = index.SummariseIdentities(int.MaxValue, 0).Where(static i => i.BroadScope).Select(static i => i.IdentityId).ToHashSet();
        bool Has(string value) => value.Contains(text, StringComparison.OrdinalIgnoreCase);

        foreach (var scope in new[] { null, "anonymous", "external", "broad" })
        {
            var expected = index.AllPaths()
                .Where(p => Has(p.IdentityName) || Has(p.IdentityId) || Has(p.AssetName) || Has(p.RepositoryName) || p.DataClasses.Any(c => Has(ClassifierRuleIds.Label(c))))
                .Where(p => scope switch { "anonymous" => p.Anonymous, "external" => p.External && !p.Anonymous, "broad" => broad.Contains(p.IdentityId), _ => true })
                .ToList();

            var found = engine.SearchAccess(text, scope, 1_000);
            Assert.Equal(expected.Count, found.TotalPaths);
            Assert.Equal(expected.Select(static p => (p.IdentityId, p.AssetId)), found.Paths.Select(static p => (p.IdentityId, p.AssetId)));
            Assert.Equal(expected.Select(static p => p.IdentityId).ToHashSet(), found.Identities.Select(static i => i.IdentityId).ToHashSet());

            var first = engine.SearchAccess(text, scope, 1);
            Assert.Equal((found.TotalPaths, found.TotalIdentities, Math.Min(1, expected.Count)), (first.TotalPaths, first.TotalIdentities, first.Paths.Count));
        }
    }

    [Fact]
    public void ImportedSettings_KeepEverySourceAndSayWhoBroughtThem()
    {
        var from = new RiffleEngine(new InMemoryRiffleStore());
        for (var i = 0; i < 130; i++) from.CreateSource(new CreateSourceRequest($"Share {i}", ConnectorTypes.LocalFs, true, new SourceSettings(Mode: "live", RootPath: $"/srv/{i}")));
        var bundle = from.ExportWorkspaceConfigBundle();
        var to = new RiffleEngine(new InMemoryRiffleStore());

        var result = to.ImportWorkspaceConfigBundle(bundle with { Sources = [.. bundle.Sources, bundle.Sources[0] with { Name = "Old", ConnectorType = "gone" }] }, actor: "casey@agency.gov.au");

        Assert.Equal((130, 130), (result.SourcesAdded, to.ListSources().Count));
        Assert.Equal("'Old' was left out. This version of Riffle has no connector 'gone'.", Assert.Single(result.Warnings));
        Assert.All(to.GetAuditLog(limit: 500).Events, static e => Assert.Equal("casey@agency.gov.au", e.Actor));
    }

    [Fact]
    public void Policy_IsRefusedRatherThanQuietlyChanged()
    {
        var engine = new RiffleEngine(new InMemoryRiffleStore());
        var policy = engine.GetPolicy();
        WorkspaceScanPolicy[] refused =
        [
            policy with { StaleThresholdDays = 5 },
            policy with { MinFindingRiskScore = 101 },
            policy with { RetainLastNScans = 0 },
            policy with { AlertMinSeverity = "urgent" },
            policy with { DisabledRuleIds = ["AU-TNF"] },
            policy with { CustomRules = [new CustomClassifierRule("ref", "Reference", "[unclosed(")] },
            policy with { CustomRules = [new CustomClassifierRule("ref", "One", "a"), new CustomClassifierRule("ref", "Two", "b")] },
            policy with { SlaPolicy = new FindingSlaPolicy(CriticalDays: 0) },
            policy with { ExcludePathPatterns = Enumerable.Range(0, 101).Select(static i => $"*{i}").ToList() },
        ];
        foreach (var bad in refused)
        {
            Assert.Throws<ArgumentException>(() => engine.SavePolicy(bad));
            Assert.Throws<ArgumentException>(() => engine.SimulatePolicyDryRun(bad));
        }
    }

    [Fact]
    public async Task SqliteStore_RecoversInterruptedScansAndNeverPersistsRawContent()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"riffle-integrity-{Guid.NewGuid():N}.db");
        try
        {
            using (var store = new SqliteRiffleStore(dbPath))
            {
                var h = Create(store);
                var good = await h.Engine.RunScanAsync();
                store.UpsertScan(good.Scan with { Id = "scan-interrupted", Status = ScanStatuses.Running, StartedAt = DateTimeOffset.UtcNow.AddMinutes(1).ToString("O") });

                // An unfinished scan never hides the last good snapshot, before or after recovery.
                Assert.Equal(good.Scan.Id, store.GetLatestScan()!.Id);
                Assert.Equal(1, h.Engine.RecoverInterruptedScans());
                Assert.Equal(0, h.Engine.RecoverInterruptedScans());
                Assert.Equal(good.Scan.Id, store.GetLatestScan()!.Id);

                h.Primary.DiscoveryError = new IOException("offline");
                var carried = await h.Engine.RunScanAsync();
                Assert.Contains(carried.Assets, static a => a.Name == "payroll.txt" && a.IsSensitive);
            }

            var disk = new StringBuilder();
            foreach (var file in new[] { dbPath, dbPath + "-wal" }.Where(File.Exists))
            {
                disk.Append(Encoding.UTF8.GetString(await File.ReadAllBytesAsync(file)));
            }

            var text = disk.ToString();
            Assert.Contains("payroll.txt", text, StringComparison.Ordinal);
            Assert.DoesNotContain("865 414 088", text, StringComparison.Ordinal);
            Assert.DoesNotContain("inlineContent", text, StringComparison.Ordinal);
            Assert.DoesNotContain("TAG-CONTENT", text, StringComparison.Ordinal);
        }
        finally
        {
            foreach (var file in new[] { dbPath, dbPath + "-wal", dbPath + "-shm" }) File.Delete(file);
        }
    }

    /// <summary>The same name on two servers can be two people. In one cloud directory it is one.</summary>
    [Theory]
    [InlineData(false, new[] { "user:casey@git.one.example:8443", "user:casey@git.two.example" })]
    [InlineData(true, new[] { "user:casey" })]
    public async Task AccountsOnDifferentServers_AreKeptApart(bool sharesAccounts, string[] expected)
    {
        var primary = new ScriptedConnector(ConnectorTypes.GitLabRepo) { Files = { ["payroll.txt"] = TfnRecord }, SharesAccounts = sharesAccounts };
        var secondary = new ScriptedConnector(ConnectorTypes.GiteaRepo) { Files = { ["grants.txt"] = TfnRecord }, SharesAccounts = sharesAccounts };
        var engine = new RiffleEngine(new InMemoryRiffleStore(), new ConnectorRegistry([primary, secondary]));
        engine.CreateSource(new CreateSourceRequest("One", ConnectorTypes.GitLabRepo, true, new SourceSettings(Mode: "live", EndpointUrl: "https://git.one.example:8443/")));
        engine.CreateSource(new CreateSourceRequest("Two", ConnectorTypes.GiteaRepo, true, new SourceSettings(Mode: "live", EndpointUrl: "https://git.two.example/")));

        await engine.RunScanAsync();

        var found = engine.SearchAccess("casey", null, 10);
        Assert.Equal(expected, found.Identities.Select(static i => i.IdentityId).Order());
        Assert.Equal(2, found.TotalPaths);
    }

    [Fact]
    public async Task ClassifierUpgrade_InvalidatesCachedClassifications()
    {
        var h = Create();
        var first = await h.Engine.RunScanAsync();
        Assert.Equal(ClassifierRuleset.Version, first.Scan.ClassifierRulesetVersion);
        Assert.Equal(2, (await h.Engine.RunScanAsync()).Scan.CacheHits);

        var latest = h.Store.GetLatestScan()!;
        h.Store.UpsertScan(latest with { ClassifierRulesetVersion = "an-older-ruleset" });

        var upgraded = await h.Engine.RunScanAsync();
        Assert.Equal(0, upgraded.Scan.CacheHits);
        Assert.Equal(2, upgraded.Scan.FreshlyClassified);
    }
}
