using System.Diagnostics;
using System.Text;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

/// <summary>"Who can reach what" has to be complete, however large the tenant is.</summary>
public sealed class ScanIntegrityAccessTests
{
    private const int Files = 1_500;
    private const int Staff = 2_000;

    /// <summary>Thirty libraries that all staff can read, plus one file that is also open to a guest.</summary>
    private sealed class LargeTenant : IDataConnector
    {
        public string ConnectorType => ConnectorTypes.M365SharePoint;

        public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) => Task.FromResult(new ConnectorTestResult(true, "live", "ok"));

        public Task<ConnectorInventory> DiscoverAsync(ConnectorContext context, CancellationToken cancellationToken = default)
        {
            var source = context.Source.Id;
            var now = DateTimeOffset.UtcNow.ToString("O");
            static AccessGrant Grant(string principal, string type) => new($"g:{principal}", principal, principal, type, "read", "direct", "r", "Grant");
            var principals = new List<PrincipalRecord>
            {
                new("group:all", "Agency Staff", "group", MemberIds: ["group:nested", .. Enumerable.Range(0, Staff).Select(static i => $"user:{i}")], MemberCount: Staff + 1),
                new("group:nested", "Contractors", "group", MemberIds: ["user:contractor", "group:all"], MemberCount: 2),
                new("user:contractor", "Outside Contractor", "external-guest", External: true),
                new("user:zoe", "Zoe Guest", "external-guest", External: true),
            };
            principals.AddRange(Enumerable.Range(0, Staff).Select(static i => new PrincipalRecord($"user:{i}", $"Person {i:D4}", "user")));
            return Task.FromResult(new ConnectorInventory(
                ConnectorType, source, "live", now, principals,
                Enumerable.Range(0, 30).Select(i => new RepositoryRecord($"r{i}", source, ConnectorType, $"Library {i}", "loc", "sharepoint-site", true, false, true, [], [Grant("group:all", "group")], "AUS")).ToList(),
                Enumerable.Range(0, Files).Select(i => new DiscoveredAsset($"f{i}", $"uri:{i}", source, ConnectorType, $"r{i % 30}", $"Library {i % 30}", $"file{i:D4}.txt", $"/file{i:D4}.txt", "text/plain", 50, now, i == Files - 1 ? [Grant("user:zoe", "external-guest")] : [])).ToList(),
                []));
        }

        public Task<byte[]> ReadAssetSampleAsync(ConnectorContext context, DiscoveredAsset asset, int maxBytes, CancellationToken cancellationToken = default) =>
            Task.FromResult(Encoding.UTF8.GetBytes($"Tax file number (TFN): 865 414 088 for {asset.Name}"));
    }

    [Fact]
    public async Task LargeTenant_IsAnsweredInFullAndQuickly()
    {
        var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store, new ConnectorRegistry([new LargeTenant()]));
        engine.CreateSource(new CreateSourceRequest("M365", ConnectorTypes.M365SharePoint, true, new SourceSettings(Mode: "live", Region: "AUS")));

        var clock = Stopwatch.StartNew();
        var scan = await engine.RunScanAsync();
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(30), $"The scan took {clock.Elapsed}.");

        // Two groups, every person, the contractor, and one guest with access to a single file.
        const long expected = (long)Files * (Staff + 3) + 1;
        Assert.Equal(expected, scan.Graph.TotalPaths);
        Assert.Equal(Staff + 4, scan.Graph.TotalIdentities);
        Assert.True(scan.Graph.Truncated);
        Assert.InRange(scan.Graph.Nodes.Count, 1, 3_000);

        // After a restart the answers come from the stored inventories.
        foreach (var current in new[] { engine, new RiffleEngine(store, new ConnectorRegistry([new LargeTenant()])) })
        {
            // Someone nowhere near the top of the list still gets a complete answer.
            var person = current.GetIdentityDetail("user:1234")!;
            Assert.Equal(Files, person.TotalReachablePaths);
            Assert.Equal(Files, person.Identity.ReachableSensitiveAssetCount);

            var matrix = current.GetEntitlementMatrix();
            Assert.Equal(expected, matrix.TotalEntitlements);
            Assert.True(matrix.Truncated);
            Assert.Equal(RiffleEngine.MaxEntitlementRows, matrix.Entitlements.Count);
            Assert.All(matrix.Entitlements.Take(Files + 1), static row => Assert.True(row.External));

            var external = current.GetEntitlementMatrix(scope: "external");
            Assert.Equal(Files + 1, external.TotalEntitlements);
            Assert.False(external.Truncated);
            Assert.Equal("Outside Contractor -> Contractors -> Agency Staff -> direct (read)", external.Entitlements.First(static e => e.IdentityId == "user:contractor").AccessPath[..^" -> file0000.txt".Length]);
            Assert.Equal(Staff + 4, current.GetAssetDetail($"f{Files - 1}")!.AccessPaths.Count);
        }
    }

    private static ScannedAssetRecord Item(string id, string repository, int risk) => new(
        id, "scan-1", "src-1", ConnectorTypes.M365SharePoint, repository, repository, $"uri:{id}", $"{id}.csv", $"/{id}.csv", "text/csv", 100, null, null, "2026-01-01T00:00:00Z", null, null, null,
        new ClassificationResult("csv", 100, 100, false, [], [ClassifierRuleIds.AuTfn], [], Severities.Critical, new(null, 0, [], [], []), []),
        [], [], true, false, risk, Severities.High, 0, false, false);

    private static DiscoveredAsset Found(string id, string repository, List<AccessGrant> grants) =>
        new(id, $"uri:{id}", "src-1", ConnectorTypes.M365SharePoint, repository, repository, $"{id}.csv", $"/{id}.csv", "text/csv", 100, "2026-01-01T00:00:00Z", grants);

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public void Access_IsTheSameAsFollowingEveryGroupByHand(int seed)
    {
        // Groups inside groups, some of them in a circle, with guests, public links and people nobody listed.
        var random = new Random(seed);
        string Any(string kind, int count) => $"{kind}:{random.Next(count)}";
        List<PrincipalRecord> people =
        [
            .. Enumerable.Range(0, 90).Select(i => new PrincipalRecord($"user:{i}", $"Person {random.Next(1_000):D3}", i % 11 == 0 ? "external-guest" : "user", External: i % 11 == 0)),
            .. Enumerable.Range(0, 14).Select(i => new PrincipalRecord($"group:{i}", $"Group {i:D2}", "group", MemberCount: i == 0 ? 80 : null, MemberIds:
                [.. Enumerable.Range(0, i == 0 ? 80 : random.Next(9)).Select(_ => Any("user", 95)), .. Enumerable.Range(0, random.Next(3)).Select(_ => Any("group", 14))])),
            new("anyone", "Anyone", "anonymous"),
        ];
        AccessGrant Grant(int i) => random.Next(12) switch
        {
            0 => new($"g{i}", "anyone", "Anyone", "anonymous", "read", "link", "x", "", External: true, Anonymous: true),
            1 => new($"g{i}", Any("partner", 4), "Partner", "group", "read", "share", "x", "", External: true),
            < 6 => new($"g{i}", Any("group", 14), "Group", "group", random.Next(2) == 0 ? "read" : "write", "membership", "x", ""),
            _ => new($"g{i}", Any("user", 90), "Person", "user", "read", "direct", "x", ""),
        };
        var repositories = Enumerable.Range(0, 5).Select(i => new RepositoryRecord($"r{i}", "src-1", ConnectorTypes.M365SharePoint, $"Site {i}", "", "site", true, false, true, [], [.. Enumerable.Range(0, random.Next(3)).Select(Grant)])).ToList();
        var found = Enumerable.Range(0, 50).Select(i => Found($"a{i:D2}", $"r{i % 5}", [.. Enumerable.Range(0, random.Next(4)).Select(Grant)])).ToList();
        var index = new AccessIndex(people, repositories, found, [.. found.Select(a => Item(a.Id, a.RepositoryId, random.Next(100)))]);

        var known = people.ToDictionary(static p => p.Id);
        var expected = new List<(string Person, string Item, int Steps, bool Anonymous, bool External)>();
        foreach (var asset in found)
        {
            var shortest = new Dictionary<string, (int Steps, bool Anonymous, bool External)>();
            foreach (var grant in asset.Grants.Concat(repositories.Single(r => r.Id == asset.RepositoryId).Grants))
            {
                var steps = new Dictionary<string, int> { [grant.PrincipalId] = 0 };
                var next = new Queue<string>(steps.Keys);
                while (next.TryDequeue(out var id))
                {
                    var who = known.GetValueOrDefault(id);
                    var way = (steps[id], grant.Anonymous || who?.Type == "anonymous", grant.External || who?.External == true);
                    if (!shortest.TryGetValue(id, out var before) || steps[id] < before.Steps) shortest[id] = way;
                    foreach (var member in who?.MemberIds ?? [])
                    {
                        if (known.ContainsKey(member) && steps.TryAdd(member, steps[id] + 1)) next.Enqueue(member);
                    }
                }
            }

            expected.AddRange(shortest.Select(s => (s.Key, asset.Id, s.Value.Steps, s.Value.Anonymous, s.Value.External)));
        }

        static (string, string, int, bool, bool) Same(BlastRadiusPath p) => (p.IdentityId, p.AssetId, p.Hops.Count - 3, p.Anonymous, p.External);
        var all = index.AllPaths().ToList();
        Assert.Equal(expected.Order(), all.Select(Same).Order());
        Assert.Equal(all.Select(static p => p.Anonymous ? 0 : p.External ? 1 : 2).Order(), all.Select(static p => p.Anonymous ? 0 : p.External ? 1 : 2));
        Assert.Equal((expected.Count, expected.Select(static e => e.Person).Distinct().Count()), (index.TotalPaths, index.TotalIdentities));
        Assert.Equal(expected.Where(static e => e.Anonymous || e.External).Select(static e => e.Person).Distinct().Count(), index.ExternalOrAnonymousIdentities);
        Assert.All(new[] { null, "anonymous", "external", "broad" }, scope => Assert.Equal(index.AllPaths(scope: scope).LongCount(), index.CountPaths(scope: scope)));
        Assert.All(found, a => Assert.Equal(expected.Where(e => e.Item == a.Id).Order(), index.PathsToAsset(a.Id).Select(Same).Order()));
        Assert.All(found, a => Assert.Equal(expected.Count(e => e.Item == a.Id), index.ReachabilityOf(a.Id)!.ReachablePrincipalCount));
        Assert.All(expected.GroupBy(static e => e.Person), g =>
        {
            Assert.Equal(g.Order(), index.PathsFromIdentity(g.Key).Select(Same).Order());
            var summary = index.Summarise(g.Key, samplePaths: 0)!;
            Assert.Equal((g.Count(), g.Any(static e => e.Anonymous), g.Any(static e => e.External)), (summary.ReachableSensitiveAssetCount, summary.Anonymous, summary.External));
        });
    }

    [Fact]
    public void ThousandsOfSitesThatEveryoneCanOpen_FitInMemory()
    {
        const int Everyone = 30_000, Sites = 3_000;
        List<PrincipalRecord> people =
        [
            .. Enumerable.Range(0, Everyone).Select(static i => new PrincipalRecord($"user:{i}", $"Person {i:D5}", "user")),
            new("group:all", "All Staff", "group", MemberIds: [.. Enumerable.Range(0, Everyone).Select(static i => $"user:{i}")], MemberCount: Everyone),
        ];
        // Each site also has an owner of its own, so no two have the same permissions.
        var found = Enumerable.Range(0, Sites).Select(static i => Found($"a{i:D4}", $"r{i}",
        [
            new("g1", "group:all", "All Staff", "group", "read", "membership", "x", ""),
            new("g2", $"user:{i}", $"Person {i:D5}", "user", "write", "direct", "x", ""),
        ])).ToList();
        var items = found.Select(static a => Item(a.Id, a.RepositoryId, 50)).ToList();

        var before = GC.GetAllocatedBytesForCurrentThread();
        var index = new AccessIndex(people, [], found, items);
        var used = (GC.GetAllocatedBytesForCurrentThread() - before) / (1024 * 1024);

        Assert.Equal(((long)Sites * (Everyone + 1), Everyone + 1), (index.TotalPaths, index.TotalIdentities));
        Assert.True(used < 150, $"The index used {used} MB."); // One record for each person and site would be several GB.
        Assert.Equal(Sites, index.Summarise("user:29999", samplePaths: 0)!.ReachableSensitiveAssetCount);
        Assert.Equal((Sites, 5), (index.Search("Person 00007", "all", 5).TotalPaths, index.Search("Person 00007", "all", 5).Paths.Count));
        Assert.Equal((long)Sites * (Everyone + 1), index.CountPaths());
    }
}
