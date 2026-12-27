using System.Numerics;
using Riffle.Core.Models;

namespace Riffle.Engine;

/// <summary>
/// Answers "who can reach what" for every sensitive item. Items that share the same permissions are
/// grouped, group membership is expanded once per group, and who can reach something is a set of
/// numbered people that is worked out when it is asked for. A tenant with tens of thousands of people
/// and thousands of sites, where nearly everyone can reach nearly everything, still fits in memory.
/// </summary>
public sealed class AccessIndex
{
    private const int MaxDirectReachListed = 12;

    /// <summary>One identity inside an expanded grant, and the position of whoever led to it.</summary>
    private readonly record struct Step(int Person, int Parent, int Depth);

    /// <summary>An identity that holds a permission and everyone inside it, nearest first.</summary>
    private sealed class Expansion
    {
        private const int Small = 64;
        private readonly ulong[]? _people;
        private Dictionary<int, int>? _positions;

        public Expansion(Step[] steps, int everyone)
        {
            Steps = steps;
            if (steps.Length <= Small) return; // Most permissions are for one person, and there can be very many of them.
            _people = PersonSet.Empty(everyone);
            foreach (var step in steps) PersonSet.Add(_people, step.Person);
        }

        public Step[] Steps { get; }

        public void AddTo(ulong[] people)
        {
            if (_people is not null) PersonSet.Add(people, _people);
            else foreach (var step in Steps) PersonSet.Add(people, step.Person);
        }

        /// <summary>Where someone is in the steps, or -1 if this does not include them.</summary>
        public int PositionOf(int person)
        {
            if (_people is null) return Array.FindIndex(Steps, s => s.Person == person);
            if (!PersonSet.Has(_people, person)) return -1;
            _positions ??= Enumerable.Range(0, Steps.Length).ToDictionary(i => Steps[i].Person);
            return _positions[person];
        }
    }

    /// <summary>The shortest way someone reaches an item.</summary>
    private readonly record struct Reach(int Person, AccessGrant Grant, Expansion Expansion, int Position, bool Anonymous, bool External);

    /// <summary>Someone who counts as anyone, or as outside the organisation, for one set of permissions.</summary>
    private readonly record struct Outsider(int Person, bool Anonymous, bool External);

    /// <summary>Sensitive items that exactly the same grants apply to.</summary>
    private sealed class AssetGroup(List<AccessGrant> grants, Expansion[] expansions)
    {
        public List<AccessGrant> Grants { get; } = grants;
        public Expansion[] Expansions { get; } = expansions;
        public List<ScannedAssetRecord> Assets { get; } = [];
        public AssetReachabilityInfo Info { get; set; } = new(0, false, false, []);

        /// <summary>Anyone first, then people outside, each by name.</summary>
        public Outsider[] Outsiders { get; set; } = [];
    }

    private readonly Dictionary<string, PrincipalRecord> _principals;

    /// <summary>Everyone, by name. A person's number is their place here, so going through a set goes by name too.</summary>
    private readonly PrincipalRecord[] _people;
    private readonly Dictionary<string, int> _numbers;
    private readonly ulong[] _anonymous;
    private readonly ulong[] _outside;
    private readonly ulong[] _broad;

    private readonly Dictionary<int, Expansion> _expansions = [];
    private readonly Dictionary<string, AssetGroup> _groupByAsset = new(StringComparer.Ordinal);
    private readonly List<AssetGroup> _groups = [];
    private readonly List<ScannedAssetRecord> _assets;

    public AccessIndex(
        IReadOnlyList<PrincipalRecord> principals,
        IReadOnlyList<RepositoryRecord> repositories,
        IReadOnlyList<DiscoveredAsset> discoveredAssets,
        IReadOnlyList<ScannedAssetRecord> scannedAssets)
    {
        _principals = principals.GroupBy(static p => p.Id, StringComparer.Ordinal).ToDictionary(static g => g.Key, static g => g.First(), StringComparer.Ordinal);
        var repositoriesById = repositories.GroupBy(static r => r.Id, StringComparer.Ordinal).ToDictionary(static g => g.Key, static g => g.First(), StringComparer.Ordinal);
        var discoveredById = discoveredAssets.GroupBy(static a => a.Id, StringComparer.Ordinal).ToDictionary(static g => g.Key, static g => g.First(), StringComparer.Ordinal);
        _assets = scannedAssets
            .Where(static a => a.IsSensitive)
            .OrderByDescending(static a => a.RiskScore)
            .ThenBy(static a => a.Name, StringComparer.Ordinal)
            .ThenBy(static a => a.Id, StringComparer.Ordinal)
            .ToList();

        var grantsByKey = new Dictionary<string, (List<AccessGrant> Grants, List<ScannedAssetRecord> Assets)>(StringComparer.Ordinal);
        foreach (var asset in _assets)
        {
            var grants = (discoveredById.GetValueOrDefault(asset.Id)?.Grants ?? [])
                .Concat(repositoriesById.GetValueOrDefault(asset.RepositoryId)?.Grants ?? [])
                .GroupBy(static g => (g.PrincipalId, g.Mechanism))
                .Select(static g => g.First())
                .ToList();
            var key = string.Join('\n', grants.Select(static g => $"{g.PrincipalId}\t{g.Mechanism}\t{g.Permission}\t{g.Anonymous}\t{g.External}").Order(StringComparer.Ordinal));
            if (!grantsByKey.TryGetValue(key, out var same)) grantsByKey[key] = same = (grants, []);
            same.Assets.Add(asset);
        }

        // Permissions can name someone the source did not list.
        foreach (var grant in grantsByKey.Values.SelectMany(static g => g.Grants))
        {
            _principals.TryAdd(grant.PrincipalId, new PrincipalRecord(grant.PrincipalId, grant.PrincipalName, grant.PrincipalType, External: grant.External, BroadScope: grant.Anonymous));
        }

        _people = [.. _principals.Values.OrderBy(static p => p.DisplayName, StringComparer.Ordinal).ThenBy(static p => p.Id, StringComparer.Ordinal)];
        _numbers = new Dictionary<string, int>(_people.Length, StringComparer.Ordinal);
        for (var i = 0; i < _people.Length; i++) _numbers[_people[i].Id] = i;
        _anonymous = PeopleWho(IsAnonymous);
        _outside = PeopleWho(IsOutside);
        _broad = PeopleWho(static p => p.BroadScope || p.MemberCount is >= 50);

        var reached = PersonSet.Empty(_people.Length);
        var people = PersonSet.Empty(_people.Length);
        foreach (var (grants, assets) in grantsByKey.Values)
        {
            var group = new AssetGroup(grants, [.. grants.Select(g => Expand(_numbers[g.PrincipalId]))]);
            group.Assets.AddRange(assets);
            foreach (var asset in assets) _groupByAsset[asset.Id] = group;
            _groups.Add(group);

            FillWith(group, people);
            PersonSet.Add(reached, people);
            Describe(group, people);
            TotalPaths += (long)assets.Count * group.Info.ReachablePrincipalCount;
        }

        TotalIdentities = PersonSet.Count(reached);
    }

    public long TotalPaths { get; }

    public int TotalIdentities { get; }

    /// <summary>Identities outside the organisation, or unknown, that can reach something sensitive.</summary>
    public int ExternalOrAnonymousIdentities => _groups.SelectMany(static g => g.Outsiders).Select(static o => o.Person).Distinct().Count();

    /// <summary>Sensitive items, highest risk first.</summary>
    public IReadOnlyList<ScannedAssetRecord> Assets => _assets;

    public AssetReachabilityInfo? ReachabilityOf(string assetId) => _groupByAsset.GetValueOrDefault(assetId)?.Info;

    public IReadOnlyList<AccessGrant> GrantsOn(string assetId) => _groupByAsset.GetValueOrDefault(assetId)?.Grants ?? [];

    public PrincipalRecord PrincipalFor(AccessGrant grant) => _principals[grant.PrincipalId];

    private static bool IsAnonymous(PrincipalRecord identity) => identity.Type == "anonymous";

    private static bool IsGuest(PrincipalRecord identity) => identity.Type is "external-guest" or "aws-account";

    private static bool IsOutside(PrincipalRecord identity) => identity.External || IsGuest(identity);

    private ulong[] PeopleWho(Func<PrincipalRecord, bool> isWanted)
    {
        var people = PersonSet.Empty(_people.Length);
        for (var i = 0; i < _people.Length; i++)
        {
            if (isWanted(_people[i])) PersonSet.Add(people, i);
        }

        return people;
    }

    private static void FillWith(AssetGroup group, ulong[] people)
    {
        Array.Clear(people);
        foreach (var expansion in group.Expansions) expansion.AddTo(people);
    }

    private ulong[] PeopleIn(AssetGroup group)
    {
        var people = PersonSet.Empty(_people.Length);
        FillWith(group, people);
        return people;
    }

    /// <summary>Works out what is said about a set of permissions, given everyone it lets in.</summary>
    private void Describe(AssetGroup group, ulong[] people)
    {
        var doubtful = PersonSet.Empty(_people.Length);
        for (var i = 0; i < group.Grants.Count; i++)
        {
            if (group.Grants[i].Anonymous || group.Grants[i].External) group.Expansions[i].AddTo(doubtful);
        }

        for (var i = 0; i < people.Length; i++) doubtful[i] |= people[i] & (_anonymous[i] | _outside[i]);
        group.Outsiders = [.. PersonSet.In(doubtful)
            .Select(p => ReachOf(group, p)!.Value)
            .Where(static r => r.Anonymous || r.External)
            .Select(static r => new Outsider(r.Person, r.Anonymous, r.External))
            .OrderByDescending(static o => o.Anonymous).ThenByDescending(static o => o.External).ThenBy(static o => o.Person)];

        var sample = group.Assets[0].Name;
        var listed = PersonSet.In(people, _anonymous)
            .Concat(PersonSet.In(people, _outside).Where(p => IsGuest(_people[p])))
            .Concat(PersonSet.In(people).Where(p => !IsAnonymous(_people[p]) && !IsGuest(_people[p])))
            .Take(MaxDirectReachListed)
            .Select(p => new ReachablePrincipalRef(_people[p].Id, _people[p].DisplayName, _people[p].Type, string.Join(" -> ", Hops(ReachOf(group, p)!.Value, sample)[..^1])))
            .ToList();
        group.Info = new AssetReachabilityInfo(
            PersonSet.Count(people),
            group.Grants.Any(static g => g.Anonymous) || PersonSet.In(people, _anonymous).Any(),
            group.Grants.Any(static g => g.External) || PersonSet.In(people, _outside).Any(),
            listed);
    }

    /// <summary>The shortest way someone gets in, or null if they do not.</summary>
    private Reach? ReachOf(AssetGroup group, int person)
    {
        int via = -1, position = -1, depth = int.MaxValue;
        for (var i = 0; i < group.Expansions.Length; i++)
        {
            var at = group.Expansions[i].PositionOf(person);
            if (at < 0 || group.Expansions[i].Steps[at].Depth >= depth) continue;
            (via, position, depth) = (i, at, group.Expansions[i].Steps[at].Depth);
        }

        if (via < 0) return null;
        var (grant, identity) = (group.Grants[via], _people[person]);
        return new Reach(person, grant, group.Expansions[via], position, grant.Anonymous || IsAnonymous(identity), grant.External || IsOutside(identity));
    }

    /// <summary>From the identity, through each group or role, to the permission.</summary>
    private List<string> Hops(Reach reach, string assetName)
    {
        var hops = new List<string>();
        for (var at = reach.Position; at >= 0; at = reach.Expansion.Steps[at].Parent) hops.Add(_people[reach.Expansion.Steps[at].Person].DisplayName);
        hops.Add($"{reach.Grant.Mechanism} ({reach.Grant.Permission})");
        hops.Add(assetName);
        return hops;
    }

    /// <summary>The identity holding a grant and everyone inside it, following nested groups once each.</summary>
    private Expansion Expand(int holder)
    {
        if (_expansions.TryGetValue(holder, out var known)) return known;
        var steps = new List<Step> { new(holder, -1, 0) };
        var visited = new HashSet<int> { holder };
        for (var at = 0; at < steps.Count; at++)
        {
            foreach (var memberId in _people[steps[at].Person].MemberIds ?? [])
            {
                if (_numbers.TryGetValue(memberId, out var member) && visited.Add(member)) steps.Add(new Step(member, at, steps[at].Depth + 1));
            }
        }

        return _expansions[holder] = new Expansion([.. steps], _people.Length);
    }

    private BlastRadiusPath ToPath(ScannedAssetRecord asset, Reach reach) => new(
        IdentityId: _people[reach.Person].Id,
        IdentityName: _people[reach.Person].DisplayName,
        IdentityType: _people[reach.Person].Type,
        AssetId: asset.Id,
        AssetName: asset.Name,
        RepositoryName: asset.RepositoryName,
        ConnectorType: asset.ConnectorType,
        RiskScore: asset.RiskScore,
        Severity: asset.RiskSeverity,
        DataClasses: asset.Classification.UniqueRuleIds,
        PspfLevel: asset.Classification.Pspf.HighestLevel,
        Hops: Hops(reach, asset.Name),
        AccessMechanism: reach.Grant.Mechanism,
        Anonymous: reach.Anonymous,
        External: reach.External);

    /// <summary>Every identity that can reach an item, by its shortest route.</summary>
    public IEnumerable<BlastRadiusPath> PathsToAsset(string assetId)
    {
        if (!_groupByAsset.TryGetValue(assetId, out var group)) return [];
        var asset = group.Assets.First(a => a.Id == assetId);
        return group.Outsiders.Select(static o => o.Person).Concat(PersonSet.In(Insiders(group))).Select(p => ToPath(asset, ReachOf(group, p)!.Value));
    }

    /// <summary>Everything one identity can reach, highest risk first.</summary>
    public IEnumerable<BlastRadiusPath> PathsFromIdentity(string identityId)
    {
        if (!_numbers.TryGetValue(identityId, out var person)) return [];
        var reaches = _groups
            .Select(g => (Group: g, Reach: ReachOf(g, person)))
            .Where(static x => x.Reach is not null)
            .ToDictionary(static x => x.Group, static x => x.Reach!.Value);
        return _assets.Where(a => reaches.ContainsKey(_groupByAsset[a.Id])).Select(a => ToPath(a, reaches[_groupByAsset[a.Id]]));
    }

    /// <summary>How many sensitive items one identity can reach.</summary>
    public int CountFromIdentity(string identityId) =>
        _numbers.TryGetValue(identityId, out var person) ? _groups.Where(g => g.Expansions.Any(e => e.PositionOf(person) >= 0)).Sum(static g => g.Assets.Count) : 0;

    private ulong[] Insiders(AssetGroup group)
    {
        var people = PeopleIn(group);
        foreach (var outsider in group.Outsiders) PersonSet.Remove(people, outsider.Person);
        return people;
    }

    /// <summary>The scope is "anonymous", "external" or "broad", and anything else means everyone.</summary>
    private bool InScope(Outsider outsider, string? scope) => scope switch
    {
        "anonymous" => outsider.Anonymous,
        "external" => outsider.External && !outsider.Anonymous,
        "broad" => PersonSet.Has(_broad, outsider.Person),
        _ => true,
    };

    private ulong[] PeopleIn(AssetGroup group, string? scope)
    {
        if (scope is "anonymous" or "external")
        {
            var outsiders = PersonSet.Empty(_people.Length);
            foreach (var outsider in group.Outsiders.Where(o => InScope(o, scope))) PersonSet.Add(outsiders, outsider.Person);
            return outsiders;
        }

        var people = PeopleIn(group);
        if (scope == "broad") PersonSet.Keep(people, _broad);
        return people;
    }

    /// <summary>
    /// Finds access by the name of a person, group, item, repository or kind of data. The scope is
    /// "anonymous", "external" or "broad", and anything else means everyone.
    /// </summary>
    public AccessSearchResponse Search(string? text, string? scope, int limit)
    {
        text = text?.Trim() ?? string.Empty;
        bool Has(string value) => value.Contains(text, StringComparison.OrdinalIgnoreCase);

        var assets = _assets
            .Where(a => text.Length == 0 || Has(a.Name) || Has(a.RepositoryName) || a.Classification.UniqueRuleIds.Any(rule => Has(ClassifierRuleIds.Label(rule))))
            .Select(static a => a.Id)
            .ToHashSet(StringComparer.Ordinal);
        var named = PeopleWho(i => text.Length == 0 || Has(i.DisplayName) || Has(i.Id) || Has(i.Email ?? string.Empty));

        // Someone who is named has everything they reach counted. Anyone else has only the items that match.
        var identities = PersonSet.Empty(_people.Length);
        long total = 0;
        foreach (var group in _groups)
        {
            var found = group.Assets.Count(a => assets.Contains(a.Id));
            var people = PeopleIn(group, scope);
            total += (long)found * PersonSet.Count(people);
            if (found > 0) PersonSet.Add(identities, people);
            PersonSet.Keep(people, named);
            total += (long)(group.Assets.Count - found) * PersonSet.Count(people);
            PersonSet.Add(identities, people);
        }

        return new AccessSearchResponse(
            SummariseIdentities(limit, samplePaths: 0, identities),
            PersonSet.Count(identities),
            Paths(scope, a => assets.Contains(a.Id), named).Take(limit).ToList(),
            total);
    }

    /// <summary>All access, with public and external access first and then by risk. Produced lazily.</summary>
    public IEnumerable<BlastRadiusPath> AllPaths(Func<ScannedAssetRecord, bool>? assets = null, string? scope = null) => Paths(scope, assets ?? (static _ => true), named: null);

    /// <summary>How many rows <see cref="AllPaths"/> would give, without producing them.</summary>
    public long CountPaths(Func<ScannedAssetRecord, bool>? assets = null, string? scope = null) =>
        _groups.Sum(g => (assets is null ? g.Assets.Count : g.Assets.Count(assets)) is > 0 and var count ? (long)count * PersonSet.Count(PeopleIn(g, scope)) : 0L);

    /// <param name="assets">Items that everyone's access to is wanted.</param>
    /// <param name="named">People whose access to every item is wanted.</param>
    private IEnumerable<BlastRadiusPath> Paths(string? scope, Func<ScannedAssetRecord, bool> assets, ulong[]? named)
    {
        foreach (var isAnonymous in new[] { true, false })
        {
            foreach (var asset in _assets)
            {
                var group = _groupByAsset[asset.Id];
                if (group.Outsiders.Length == 0) continue;
                var isWanted = assets(asset);
                foreach (var outsider in group.Outsiders)
                {
                    if (outsider.Anonymous != isAnonymous || !InScope(outsider, scope) || !(isWanted || (named is not null && PersonSet.Has(named, outsider.Person)))) continue;
                    yield return ToPath(asset, ReachOf(group, outsider.Person)!.Value);
                }
            }
        }

        if (scope is "anonymous" or "external") yield break;
        foreach (var asset in _assets)
        {
            var isWanted = assets(asset);
            if (!isWanted && named is null) continue;
            var group = _groupByAsset[asset.Id];
            var people = Insiders(group);
            if (scope == "broad") PersonSet.Keep(people, _broad);
            if (!isWanted) PersonSet.Keep(people, named!);
            foreach (var person in PersonSet.In(people)) yield return ToPath(asset, ReachOf(group, person)!.Value);
        }
    }

    /// <summary>What one identity can reach, or null if that is nothing.</summary>
    public IdentityReachSummary? Summarise(string identityId, int samplePaths)
    {
        if (!_numbers.TryGetValue(identityId, out var person)) return null;
        var only = PersonSet.Empty(_people.Length);
        PersonSet.Add(only, person);
        return SummariseIdentities(1, samplePaths, only).FirstOrDefault();
    }

    /// <summary>How much each identity can reach, widest and riskiest first.</summary>
    public List<IdentityReachSummary> SummariseIdentities(int limit, int samplePaths) => SummariseIdentities(limit, samplePaths, only: null);

    private List<IdentityReachSummary> SummariseIdentities(int limit, int samplePaths, ulong[]? only)
    {
        int[] assets = new int[_people.Length], critical = new int[_people.Length], risk = new int[_people.Length];
        bool[] anonymous = new bool[_people.Length], external = new bool[_people.Length];
        var people = PersonSet.Empty(_people.Length);
        foreach (var group in _groups)
        {
            var groupCritical = group.Assets.Count(static a => a.RiskSeverity == Severities.Critical);
            var groupRisk = group.Assets.Max(static a => a.RiskScore);
            FillWith(group, people);
            if (only is not null) PersonSet.Keep(people, only);
            foreach (var person in PersonSet.In(people))
            {
                assets[person] += group.Assets.Count;
                critical[person] += groupCritical;
                risk[person] = Math.Max(risk[person], groupRisk);
            }

            foreach (var outsider in group.Outsiders)
            {
                anonymous[outsider.Person] |= outsider.Anonymous;
                external[outsider.Person] |= outsider.External;
            }
        }

        return Enumerable.Range(0, _people.Length)
            .Where(p => assets[p] > 0)
            .OrderByDescending(p => anonymous[p])
            .ThenByDescending(p => external[p])
            .ThenByDescending(p => critical[p])
            .ThenByDescending(p => assets[p])
            .ThenByDescending(p => risk[p])
            .ThenBy(static p => p)
            .Take(limit)
            .Select(p =>
            {
                var reached = _groups.Where(g => g.Expansions.Any(e => e.PositionOf(p) >= 0)).SelectMany(static g => g.Assets).Select(static a => a.Classification).ToList();
                return new IdentityReachSummary(
                    IdentityId: _people[p].Id,
                    DisplayName: _people[p].DisplayName,
                    Type: _people[p].Type,
                    External: external[p],
                    Anonymous: anonymous[p],
                    BroadScope: PersonSet.Has(_broad, p),
                    ReachableSensitiveAssetCount: assets[p],
                    CriticalAssetCount: critical[p],
                    HighestRiskScore: risk[p],
                    HighestPspfLevel: reached.Select(static c => c.Pspf.HighestLevel).MaxBy(PspfLevels.Rank),
                    DataClassesReachable: reached.SelectMany(static c => c.UniqueRuleIds).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList(),
                    SamplePaths: samplePaths == 0 ? [] : PathsFromIdentity(_people[p].Id).Take(samplePaths).ToList());
            })
            .ToList();
    }

    /// <summary>A set of people by number, one bit each. For 30,000 people that is 4 KB.</summary>
    private static class PersonSet
    {
        public static ulong[] Empty(int everyone) => new ulong[(everyone + 63) / 64];

        public static void Add(ulong[] people, int person) => people[person >> 6] |= 1UL << person;

        public static void Remove(ulong[] people, int person) => people[person >> 6] &= ~(1UL << person);

        public static bool Has(ulong[] people, int person) => (people[person >> 6] & (1UL << person)) != 0;

        public static void Add(ulong[] people, ulong[] others)
        {
            for (var i = 0; i < people.Length; i++) people[i] |= others[i];
        }

        public static void Keep(ulong[] people, ulong[] wanted)
        {
            for (var i = 0; i < people.Length; i++) people[i] &= wanted[i];
        }

        public static int Count(ulong[] people) => people.Sum(BitOperations.PopCount);

        /// <summary>Everyone in a set, or in both sets, by number.</summary>
        public static IEnumerable<int> In(ulong[] people, ulong[]? alsoIn = null)
        {
            for (var i = 0; i < people.Length; i++)
            {
                for (var left = alsoIn is null ? people[i] : people[i] & alsoIn[i]; left != 0; left &= left - 1) yield return (i << 6) + BitOperations.TrailingZeroCount(left);
            }
        }
    }
}
