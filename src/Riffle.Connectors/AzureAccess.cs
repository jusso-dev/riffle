using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// One permission that opens something, and what it gives whoever holds it. <paramref name="Meaning"/>
/// finishes the sentence "Azure role X ...".
/// </summary>
internal sealed record AzureWay(string Action, bool OnData, string Permission, string Mechanism, string Meaning);

/// <summary>What an Azure role allows.</summary>
internal sealed record AzureRole(string Name, IReadOnlyList<AzureRole.Rule> Rules)
{
    internal sealed record Rule(IReadOnlyList<string> Actions, IReadOnlyList<string> NotActions, IReadOnlyList<string> DataActions, IReadOnlyList<string> NotDataActions);

    /// <summary>Microsoft's own roles, used only when the definitions cannot be read.</summary>
    public static readonly IReadOnlyDictionary<string, AzureRole> BuiltIn = new Dictionary<string, AzureRole>(StringComparer.OrdinalIgnoreCase)
    {
        ["8e3af657-a8ff-443c-a75c-2fe8c4bcb635"] = Manages("Owner", "*"),
        ["b24988ac-6180-42a0-ab88-20f7382dd24c"] = new("Contributor", [new(["*"], ["Microsoft.Authorization/*/Write"], [], [])]),
        ["17d1049b-9a84-46fb-8f53-869881c3d3ab"] = Manages("Storage Account Contributor", "Microsoft.Storage/storageAccounts/*"),
        ["81a9662b-bebf-436f-a333-f67b29880f12"] = Manages("Storage Account Key Operator Service Role", "Microsoft.Storage/storageAccounts/listkeys/action"),
        ["2a2b9908-6ea1-4ae2-8e65-a410df84e7d1"] = Uses("Storage Blob Data Reader", "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"),
        ["ba92f5b4-2d11-453d-a403-e96b0029c9fe"] = Uses("Storage Blob Data Contributor", "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read", "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write"),
        ["b7e6dc6d-f1e8-4753-8033-0f276bb0955b"] = Uses("Storage Blob Data Owner", "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/*"),
        ["f25e0fa2-a7c8-4377-a976-54943a77a395"] = Manages("Key Vault Contributor", "Microsoft.KeyVault/*"),
        ["00482a5a-887f-4fb3-b363-3b7fe8e74483"] = Uses("Key Vault Administrator", "Microsoft.KeyVault/vaults/*"),
        ["b86a8fe4-44ce-4948-aee5-eccb2c155cd7"] = Uses("Key Vault Secrets Officer", "Microsoft.KeyVault/vaults/secrets/*"),
        ["4633458b-17de-408a-b874-0445c86b69e6"] = Uses("Key Vault Secrets User", "Microsoft.KeyVault/vaults/secrets/getSecret/action"),
        ["db79e9a7-68ee-4b58-9aeb-b90e7c24fcba"] = Uses("Key Vault Certificate User", "Microsoft.KeyVault/vaults/secrets/getSecret/action"),
        ["5bd9cd88-fe45-4216-938b-f97437e15450"] = Manages("DocumentDB Account Contributor", "Microsoft.DocumentDb/databaseAccounts/*"),
        ["fbdf93bf-df7d-467e-a4d2-9458aa1360c8"] = Manages("Cosmos DB Account Reader Role", "Microsoft.DocumentDB/databaseAccounts/readonlykeys/action"),
        ["fe86443c-f201-4fc4-9d2a-ac61149fbda0"] = Manages("App Configuration Contributor", "Microsoft.AppConfiguration/*"),
        ["5ae67dd6-50cb-40e7-96ff-dc2bfa4b606b"] = Uses("App Configuration Data Owner", "Microsoft.AppConfiguration/configurationStores/*/read", "Microsoft.AppConfiguration/configurationStores/*/write"),
        ["516239f1-63e1-4d78-a4de-a74fb236a071"] = Uses("App Configuration Data Reader", "Microsoft.AppConfiguration/configurationStores/*/read"),
    };

    public static AzureRole Parse(JsonElement properties) => new(
        properties.Text("roleName") ?? "Custom role",
        [.. properties.Array("permissions").Select(static p => new Rule(p.Strings("actions"), p.Strings("notActions"), p.Strings("dataActions"), p.Strings("notDataActions")))]);

    public bool Allows(string action, bool onData) => Rules.Any(rule =>
        Matches(onData ? rule.DataActions : rule.Actions, action) && !Matches(onData ? rule.NotDataActions : rule.NotActions, action));

    private static bool Matches(IReadOnlyList<string> patterns, string action) =>
        patterns.Any(pattern => WildcardPattern.Matches(pattern, action, ignoreCase: true, singleCharacter: false));

    private static AzureRole Manages(string name, params string[] actions) => new(name, [new(actions, [], [], [])]);

    private static AzureRole Uses(string name, params string[] dataActions) => new(name, [new([], [], dataActions, [])]);
}

/// <summary>Access to one Azure resource, some of which may cover only a part of it.</summary>
internal sealed class AzureResourceAccess(string resourceId)
{
    private readonly List<(string Scope, AccessGrant Grant)> _given = [];

    public void Add(string? scope, AccessGrant grant) => _given.Add((scope ?? resourceId, grant));

    /// <summary>Access to everything in the resource, whether given on it or on something above it.</summary>
    public IEnumerable<AccessGrant> OnAll(string targetId) =>
        _given.Where(g => !g.Scope.StartsWith($"{resourceId}/", StringComparison.OrdinalIgnoreCase)).Select(g => For(g.Grant, targetId));

    /// <summary>Access given only on a part of the resource, such as "secrets/payroll", or on what holds that part.</summary>
    public IEnumerable<AccessGrant> OnlyOn(string part, string targetId) =>
        _given.Where(g => g.Scope.StartsWith($"{resourceId}/", StringComparison.OrdinalIgnoreCase) && $"{resourceId}/{part}/".StartsWith($"{g.Scope}/", StringComparison.OrdinalIgnoreCase)).Select(g => For(g.Grant, targetId));

    private static AccessGrant For(AccessGrant grant, string targetId) => grant with { Id = $"{grant.Id}:{targetId}", TargetResourceId = targetId };
}

/// <summary>Works out from role assignments who can open the contents of an Azure resource.</summary>
/// <param name="list">Lists every item at an Azure Resource Manager path, recording a refusal in the scope given.</param>
internal sealed class AzureAccess(EntraDirectory directory, Func<string, string, IAsyncEnumerable<JsonElement>> list)
{
    private Dictionary<string, AzureRole>? _roles;

    /// <summary>Object identifiers that appear in assignments and still need a name.</summary>
    public HashSet<string> ObjectIds { get; } = new(StringComparer.OrdinalIgnoreCase);

    public async Task LoadRolesAsync(string subscriptionId)
    {
        var roles = new Dictionary<string, AzureRole>(StringComparer.OrdinalIgnoreCase);
        await foreach (var role in list($"/subscriptions/{Uri.EscapeDataString(subscriptionId)}/providers/Microsoft.Authorization/roleDefinitions?api-version=2022-04-01", CoverageScopes.Identity))
        {
            if (role.Text("name") is { } id && role.Object("properties") is { } properties) roles[id] = AzureRole.Parse(properties);
        }

        _roles = roles.Count > 0 ? roles : null;
    }

    /// <summary>Reads who holds a role that opens the resource. The first of <paramref name="ways"/> that a role allows is the one stated.</summary>
    public async Task<AzureResourceAccess> ReadAsync(string resourceId, IReadOnlyList<AzureWay> ways)
    {
        var access = new AzureResourceAccess(resourceId);
        await foreach (var assignment in list($"{resourceId}/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01", CoverageScopes.Posture))
        {
            if (assignment.Object("properties") is not { } properties ||
                properties.Text("principalId") is not { } objectId ||
                properties.Text("roleDefinitionId") is not { } definition)
            {
                continue;
            }

            // Many roles, such as Reader, show settings but open nothing.
            var role = (_roles ?? AzureRole.BuiltIn).GetValueOrDefault(definition[(definition.LastIndexOf('/') + 1)..]);
            if (role is null || ways.FirstOrDefault(w => role.Allows(w.Action, w.OnData)) is not { } way) continue;
            var condition = properties.Has("condition") ? ", subject to a condition" : string.Empty;
            access.Add(properties.Text("scope"), Grant(
                $"azure-rbac:{assignment.Text("name") ?? $"{objectId}:{role.Name}"}", Principal(objectId, properties.Text("principalType")), way.Permission, way.Mechanism, $"Azure role '{role.Name}' {way.Meaning}{condition}"));
        }

        return access;
    }

    public static AccessGrant Grant(string id, PrincipalRecord who, string permission, string mechanism, string summary) =>
        new(id, who.Id, who.DisplayName, who.Type, permission, mechanism, string.Empty, summary, External: who.External);

    /// <summary>Someone known only by an object identifier. Leave out the kind when Azure does not state it.</summary>
    public PrincipalRecord Principal(string objectId, string? kind = null, string? name = null)
    {
        lock (ObjectIds) ObjectIds.Add(objectId);
        var shortId = objectId[..Math.Min(8, objectId.Length)];
        PrincipalRecord Known(string id, string word, string type) =>
            directory.Principals.GetOrAdd(id, key => new PrincipalRecord(key, name ?? $"Entra {word} {shortId}", type, NameUnresolved: name is null));
        return kind?.ToLowerInvariant() switch
        {
            "group" or "foreigngroup" => directory.AddGroup(objectId, name ?? $"Entra group {shortId}", nameUnresolved: name is null),
            "serviceprincipal" or "msi" or "application" => Known(EntraDirectory.ApplicationId(objectId), "application", "service-principal"),
            null => Known(EntraDirectory.UnknownId(objectId), "identity", "user"),
            _ => Known(EntraDirectory.UserId(objectId), "user", "user"),
        };
    }
}
