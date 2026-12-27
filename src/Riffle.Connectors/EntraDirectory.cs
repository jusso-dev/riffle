using System.Collections.Concurrent;
using System.Text.Json;
using Riffle.Core.Concurrency;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// People, groups, and applications from Microsoft Entra ID. Every Microsoft connector uses the same
/// identifiers, so what one person can reach adds up across SharePoint, Teams, and Azure.
/// </summary>
internal sealed class EntraDirectory
{
    private const int LookupBatch = 1_000;
    private const int LargeGroup = 50;
    private const int GroupConcurrency = 8;

    private readonly ConcurrentDictionary<string, byte> _groupsToExpand = new(StringComparer.Ordinal);

    public ConcurrentDictionary<string, PrincipalRecord> Principals { get; } = new(StringComparer.Ordinal);

    public static string UserId(string id) => $"entra:user:{id}";

    public static string GroupId(string id) => $"entra:group:{id}";

    public static string ApplicationId(string id) => $"entra:app:{id}";

    /// <summary>For someone Azure names by number only, without saying whether it is a person, a group or an application.</summary>
    public static string UnknownId(string id) => $"entra:object:{id}";

    public PrincipalRecord AddGroup(string id, string name, bool nameUnresolved = false)
    {
        _groupsToExpand.TryAdd(id, 0);
        return Principals.GetOrAdd(GroupId(id), key => new PrincipalRecord(
            key, name, "group", BroadScope: !nameUnresolved && PrincipalNaming.LooksOrganisationWide(name), NameUnresolved: nameUnresolved));
    }

    /// <summary>Adds a directory object returned by Graph and returns its principal identifier.</summary>
    public string? Add(JsonElement entry)
    {
        if (entry.Text("id") is not { } id) return null;
        var name = entry.Text("displayName") ?? id;
        PrincipalRecord principal;
        switch (entry.Text("@odata.type"))
        {
            case "#microsoft.graph.group":
                return AddGroup(id, name).Id;
            case "#microsoft.graph.servicePrincipal":
                principal = new PrincipalRecord(ApplicationId(id), name, "service-principal");
                break;
            case null or "#microsoft.graph.user":
                var upn = entry.Text("userPrincipalName");
                var guest = string.Equals(entry.Text("userType"), "Guest", StringComparison.OrdinalIgnoreCase) || IsGuestName(upn);
                principal = new PrincipalRecord(UserId(id), name, guest ? "external-guest" : "user", entry.Text("mail") ?? upn, External: guest);
                break;
            default:
                return null;
        }

        // The same text is used each time someone turns up, because one person can be in hundreds of groups.
        return Principals.AddOrUpdate(principal.Id, principal, (_, known) => principal with { Id = known.Id }).Id;
    }

    public static bool IsGuestName(string? name) => name?.Contains("#ext#", StringComparison.OrdinalIgnoreCase) == true;

    /// <summary>Replaces placeholder names for identities that are only known by their object identifier.</summary>
    public async Task ResolveNamesAsync(EntraRestClient graph, IReadOnlyCollection<string> objectIds, CancellationToken cancellationToken)
    {
        foreach (var batch in objectIds.Distinct(StringComparer.OrdinalIgnoreCase).Chunk(LookupBatch))
        {
            var body = $$"""{"ids":[{{string.Join(',', batch.Select(static id => $"\"{JsonEncodedText.Encode(id)}\""))}}],"types":["user","group","servicePrincipal"]}""";
            if (await graph.QueryAsync("/directoryObjects/getByIds", body, CoverageScopes.Identity, cancellationToken) is not { } found) return;
            foreach (var entry in found.Array("value"))
            {
                if (entry.Text("@odata.type") == "#microsoft.graph.group" && entry.Text("id") is { } groupId)
                {
                    // Replace the placeholder so the group is judged by its real name.
                    Principals.TryRemove(GroupId(groupId), out _);
                }

                Add(entry);
            }
        }
    }

    /// <summary>
    /// Looks up the members of groups that hold access to something, following nested groups. Asking
    /// only about those groups keeps large directories affordable.
    /// </summary>
    public async Task ExpandGroupsAsync(EntraRestClient graph, CancellationToken cancellationToken)
    {
        var expanded = new HashSet<string>(StringComparer.Ordinal);
        while (true)
        {
            var pending = _groupsToExpand.Keys.Where(expanded.Add).ToList();
            if (pending.Count == 0) return;
            await BoundedConcurrency.MapAsync(
                pending,
                GroupConcurrency,
                async (groupId, _, token) =>
                {
                    var members = new List<string>();
                    var count = 0; // Includes devices and contacts, which are not kept.
                    await foreach (var member in graph.ListAsync(
                        $"/groups/{Uri.EscapeDataString(groupId)}/members?$top=999&$select=id,displayName,userPrincipalName,mail,userType", CoverageScopes.Identity, token))
                    {
                        count++;
                        if (Add(member) is { } memberId) members.Add(memberId);
                    }

                    if (count > 0 && Principals.TryGetValue(GroupId(groupId), out var group))
                    {
                        Principals[group.Id] = group with { MemberIds = members, MemberCount = count, BroadScope = group.BroadScope || count >= LargeGroup };
                    }

                    return count;
                },
                cancellationToken);
        }
    }

    /// <summary>
    /// Adds everyone found here to an inventory, with the names and kinds that were looked up after
    /// the access was read.
    /// </summary>
    public ConnectorInventory Complete(ConnectorInventory inventory)
    {
        var unknown = UnknownId(string.Empty);
        PrincipalRecord? Find(string id)
        {
            if (id.StartsWith(unknown, StringComparison.Ordinal))
            {
                var number = id[unknown.Length..];
                foreach (var known in new[] { UserId(number), GroupId(number), ApplicationId(number) })
                {
                    if (Principals.TryGetValue(known, out var found)) return found;
                }
            }

            return Principals.GetValueOrDefault(id);
        }

        List<AccessGrant> Name(IReadOnlyList<AccessGrant> grants) =>
            [.. grants.Select(g => Find(g.PrincipalId) is { } who ? g with { PrincipalId = who.Id, PrincipalName = who.DisplayName, PrincipalType = who.Type, External = g.External || who.External } : g)];

        return inventory with
        {
            Principals = [.. inventory.Principals, .. Principals.Values.Where(p => Find(p.Id)?.Id == p.Id)],
            Repositories = [.. inventory.Repositories.Select(r => r with { Grants = Name(r.Grants) })],
            Assets = [.. inventory.Assets.Select(a => a.Grants.Count == 0 ? a : a with { Grants = Name(a.Grants) })],
        };
    }
}
