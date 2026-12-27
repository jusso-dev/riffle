using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>Works out from a cluster's own rules who can read each kind of object in each namespace.</summary>
internal sealed class KubernetesRbac
{
    private const string Rules = "apis/rbac.authorization.k8s.io/v1";
    private readonly Dictionary<string, List<JsonElement>> _roles = new(StringComparer.Ordinal);
    private readonly List<(string? Namespace, string Role, List<PrincipalRecord> Subjects)> _bindings = [];

    /// <summary>Reads every role and who holds it, or returns null when the cluster will not say.</summary>
    public static async Task<KubernetesRbac?> ReadAsync(PagedApi api, Uri server, CancellationToken cancellationToken)
    {
        if (await api.GetAsync(new Uri(server, $"{Rules}/clusterrolebindings?limit=1"), cancellationToken, CoverageScopes.Identity) is null) return null;
        var rbac = new KubernetesRbac();
        foreach (var kind in new[] { "clusterroles", "roles" })
        {
            await foreach (var role in ListAsync(kind)) rbac._roles[Key(kind == "roles" ? NamespaceOf(role) : null, NameOf(role))] = [.. role.Array("rules")];
        }

        foreach (var kind in new[] { "clusterrolebindings", "rolebindings" })
        {
            await foreach (var binding in ListAsync(kind))
            {
                // A binding in a namespace gives a role there only, even one defined for the whole cluster.
                var place = kind == "rolebindings" ? NamespaceOf(binding) : null;
                var role = binding.Object("roleRef");
                rbac._bindings.Add((place, Key(role?.Text("kind") == "Role" ? place : null, role?.Text("name")), [.. binding.Array("subjects").Select(s => Subject(s, place)).OfType<PrincipalRecord>()]));
            }
        }

        return rbac;

        IAsyncEnumerable<JsonElement> ListAsync(string kind) =>
            api.ListAsync(new Uri(server, $"{Rules}/{kind}?limit=500"), PagedApi.In("items"), NextPage.Token("continue", static root => root.Object("metadata")?.Text("continue")), cancellationToken, CoverageScopes.Identity);
    }

    /// <summary>
    /// Everyone who can read a kind of object in a namespace. Some rules cover only the objects they
    /// name, which are then given in <c>Only</c>.
    /// </summary>
    public IEnumerable<(PrincipalRecord Who, IReadOnlyList<string>? Only)> ReadersOf(string place, string apiGroup, string resource) =>
        from binding in _bindings
        where binding.Namespace is null || binding.Namespace == place
        from rule in _roles.GetValueOrDefault(binding.Role) ?? []
        where Allows(rule, "apiGroups", apiGroup) && Allows(rule, "resources", resource) && (Allows(rule, "verbs", "get") || Allows(rule, "verbs", "list") || Allows(rule, "verbs", "watch"))
        let names = rule.Strings("resourceNames")
        from who in binding.Subjects
        select (who, names.Count == 0 ? null : (IReadOnlyList<string>)names);

    private static bool Allows(JsonElement rule, string property, string value) => rule.Strings(property).Any(v => v == "*" || v == value);

    private static PrincipalRecord? Subject(JsonElement subject, string? bindingNamespace)
    {
        if (subject.Text("name") is not { Length: > 0 } name) return null;
        return subject.Text("kind") switch
        {
            "ServiceAccount" => new PrincipalRecord($"k8s:workload:{subject.Text("namespace") ?? bindingNamespace}/{name}", $"{subject.Text("namespace") ?? bindingNamespace}/{name} (service account)", "service-principal"),

            // These two mean a visitor. Whether the cluster answers visitors at all is tested instead.
            "User" when name == "system:anonymous" => null,
            "Group" when name == "system:unauthenticated" => null,
            "Group" when name == "system:authenticated" => new PrincipalRecord("k8s:group:system:authenticated", "Every account and workload in the cluster", "group", BroadScope: true),
            "Group" when name == "system:serviceaccounts" => new PrincipalRecord("k8s:group:system:serviceaccounts", "Every workload in the cluster", "group", BroadScope: true),
            "Group" when name.StartsWith("system:serviceaccounts:", StringComparison.Ordinal) => new PrincipalRecord($"k8s:group:{name}", $"Every workload in the namespace {name["system:serviceaccounts:".Length..]}", "group"),
            "Group" when name == "system:masters" => new PrincipalRecord("k8s:group:system:masters", "Cluster administrators", "group"),
            "Group" => new PrincipalRecord($"k8s:group:{name}", name, "group", BroadScope: PrincipalNaming.LooksOrganisationWide(name)),
            _ => new PrincipalRecord($"k8s:user:{name}", name, "user"),
        };
    }

    private static string Key(string? place, string? name) => $"{place}/{name}";

    private static string? NameOf(JsonElement item) => item.Object("metadata")?.Text("name");

    private static string? NamespaceOf(JsonElement item) => item.Object("metadata")?.Text("namespace");
}
