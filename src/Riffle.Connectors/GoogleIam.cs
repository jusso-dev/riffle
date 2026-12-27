using System.Collections.Concurrent;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>Sends one request that only reads, with a body if the question needs one.</summary>
internal delegate Task<HttpResponseMessage> GoogleRequest(HttpMethod method, string url, string scope, string? json, CancellationToken cancellationToken);

/// <summary>One role, and who holds it.</summary>
internal sealed record GoogleBinding(string Role, IReadOnlyList<string> Members, bool Conditional);

/// <summary>
/// Reads who holds which roles in a Google Cloud project, and what those roles allow. A role held on
/// the whole project reaches every bucket in it, although no bucket's own policy says so.
/// </summary>
internal sealed class GoogleIam(string projectId, GoogleRequest send)
{
    public static string RequireProject(SourceSettings settings) =>
        settings.ProjectId?.Trim() is { Length: > 0 } project ? project : throw new InvalidOperationException("Enter the Google Cloud project ID.");

    private readonly ConcurrentDictionary<string, Lazy<Task<IReadOnlySet<string>?>>> _roles = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, PrincipalRecord> _principals = new(StringComparer.Ordinal);

    public IEnumerable<PrincipalRecord> Principals => _principals.Values;

    /// <summary>Roles held on the project itself. Empty if they could not be read, which is recorded as a gap.</summary>
    public IReadOnlyList<GoogleBinding> ProjectBindings { get; private set; } = [];

    public async Task LoadProjectAsync(CancellationToken cancellationToken)
    {
        using var response = await send(
            HttpMethod.Post,
            $"https://cloudresourcemanager.googleapis.com/v3/projects/{Uri.EscapeDataString(projectId)}:getIamPolicy",
            CoverageScopes.Identity,
            """{"options":{"requestedPolicyVersion":3}}""",
            cancellationToken);
        if (!response.IsSuccessStatusCode) return;
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
        ProjectBindings = ReadBindings(doc.RootElement);
    }

    public static IReadOnlyList<GoogleBinding> ReadBindings(JsonElement policy)
    {
        if (!policy.TryGetProperty("bindings", out var bindings) || bindings.ValueKind != JsonValueKind.Array) return [];
        return bindings.EnumerateArray()
            .Where(static b => b.TryGetProperty("role", out var role) && role.ValueKind == JsonValueKind.String &&
                               b.TryGetProperty("members", out var members) && members.ValueKind == JsonValueKind.Array)
            .Select(static b => new GoogleBinding(
                b.GetProperty("role").GetString()!,
                b.GetProperty("members").EnumerateArray().Select(static m => m.GetString()).OfType<string>().ToList(),
                b.TryGetProperty("condition", out _)))
            .ToList();
    }

    /// <summary>Everything a role allows, or null when Google would not say.</summary>
    public Task<IReadOnlySet<string>?> PermissionsOfAsync(string role, CancellationToken cancellationToken) =>
        _roles.GetOrAdd(role, name => new Lazy<Task<IReadOnlySet<string>?>>(() => ReadRoleAsync(name, cancellationToken))).Value;

    private async Task<IReadOnlySet<string>?> ReadRoleAsync(string role, CancellationToken cancellationToken)
    {
        var path = string.Join('/', role.Split('/').Select(Uri.EscapeDataString));
        using var response = await send(HttpMethod.Get, $"https://iam.googleapis.com/v1/{path}", CoverageRecorder.NotCounted, null, cancellationToken);
        if (!response.IsSuccessStatusCode) return null;
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
        return doc.RootElement.TryGetProperty("includedPermissions", out var included) && included.ValueKind == JsonValueKind.Array
            ? included.EnumerateArray().Select(static p => p.GetString()).OfType<string>().ToHashSet(StringComparer.Ordinal)
            : new HashSet<string>();
    }

    /// <summary>
    /// Finds who may do one thing under these bindings. Pass the roles known to allow it, for when
    /// Google will not say what a role contains. Roles that cannot be judged are recorded as a gap.
    /// </summary>
    public async Task<List<(PrincipalRecord Who, string Role)>> HoldersAsync(
        IReadOnlyList<GoogleBinding> bindings, string permission, IReadOnlySet<string> knownRoles, PagedApi api, CancellationToken cancellationToken)
    {
        var holders = new List<(PrincipalRecord, string)>();
        foreach (var binding in bindings)
        {
            var allowed = await PermissionsOfAsync(binding.Role, cancellationToken);
            if (allowed is null && !knownRoles.Contains(binding.Role))
            {
                if (!binding.Role.StartsWith("roles/", StringComparison.Ordinal))
                {
                    api.Missed(CoverageScopes.Identity, $"What the role {binding.Role} allows could not be read, so some people with access may be missing. Riffle's Google identity needs the iam.roles.get permission");
                }

                continue;
            }

            if (allowed?.Contains(permission) == false) continue;
            holders.AddRange(binding.Members.Select(PrincipalFor).OfType<PrincipalRecord>().Select(who => (who, binding.Role)));
        }

        return holders;
    }

    /// <summary>The identity a policy names, or null if it has been deleted.</summary>
    public PrincipalRecord? PrincipalFor(string member) =>
        member.StartsWith("deleted:", StringComparison.Ordinal) ? null : _principals.GetOrAdd(IdOf(member), _ => Describe(member));

    private static string IdOf(string member) =>
        member is "allUsers" or "allAuthenticatedUsers" ? $"gcp:principal:{member}" : $"gcp:{member}";

    private PrincipalRecord Describe(string member)
    {
        var id = IdOf(member);
        var colon = member.IndexOf(':');
        var (kind, name) = colon > 0 ? (member[..colon], member[(colon + 1)..]) : (member, member);
        return kind switch
        {
            "allUsers" => new PrincipalRecord(id, "Anyone on the internet", "anonymous", External: true, BroadScope: true),
            "allAuthenticatedUsers" => new PrincipalRecord(id, "Anyone with a Google account", "anonymous", External: true, BroadScope: true),
            "user" => new PrincipalRecord(
                id, name, PrincipalNaming.IsConsumer(name) ? "external-guest" : "user", Email: name, External: PrincipalNaming.IsConsumer(name), BroadScope: false),
            "serviceAccount" => new PrincipalRecord(id, name, "service-principal", External: false, BroadScope: false),
            "group" => new PrincipalRecord(
                id, name, "group", Email: name, External: PrincipalNaming.IsConsumer(name),
                BroadScope: name.Contains("all-staff", StringComparison.OrdinalIgnoreCase) || name.Contains("everyone", StringComparison.OrdinalIgnoreCase)),
            "domain" => new PrincipalRecord(id, $"Everyone at {name}", "group", External: false, BroadScope: true),
            "projectOwner" => ProjectRole(id, "Owners", "roles/owner", name),
            "projectEditor" => ProjectRole(id, "Editors", "roles/editor", name),
            "projectViewer" => ProjectRole(id, "Viewers", "roles/viewer", name),
            _ => new PrincipalRecord(id, member, "role", External: false, BroadScope: false),
        };
    }

    private PrincipalRecord ProjectRole(string id, string who, string role, string project)
    {
        var members = project == projectId
            ? ProjectBindings.Where(b => b.Role == role).SelectMany(static b => b.Members).Select(PrincipalFor).OfType<PrincipalRecord>().Select(static p => p.Id).Distinct(StringComparer.Ordinal).ToList()
            : null;
        return new PrincipalRecord(id, $"{who} of the project {project}", "group", External: false, BroadScope: false, MemberIds: members);
    }
}
