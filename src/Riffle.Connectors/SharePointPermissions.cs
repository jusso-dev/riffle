using System.Text.Json;
using System.Text.RegularExpressions;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Turns Microsoft Graph permissions into access grants. SharePoint describes the same person or
/// group in several ways, and the widest audiences appear only as login claims, so identities are
/// resolved here in one place.
/// </summary>
internal sealed partial class SharePointPermissions(EntraDirectory directory, IReadOnlySet<string> tenantDomains)
{
    private const string AnyoneId = "m365:anonymous:anyone";
    private const string OrganisationId = "m365:org:everyone";
    private const string EveryoneId = "m365:org:everyone-including-guests";

    public List<AccessGrant> Read(IEnumerable<JsonElement> permissions, string siteKey, string targetId, DateTimeOffset now)
    {
        var grants = new List<AccessGrant>();
        foreach (var permission in permissions)
        {
            var expiry = ReadExpiry(permission.Text("expirationDateTime"));
            if (expiry is not null && expiry < now) continue;

            var id = permission.Text("id") ?? $"{grants.Count}";
            var access = ReadRole(permission);
            var identities = permission.Array("grantedToIdentitiesV2").ToList();
            if (identities.Count == 0) identities = permission.Array("grantedToIdentities").ToList();

            if (permission.Object("link") is { } link)
            {
                var scope = link.Text("scope")?.ToLowerInvariant() ?? (identities.Count > 0 ? "users" : "organization");
                switch (scope)
                {
                    case "anonymous":
                        directory.Principals.TryAdd(AnyoneId, new PrincipalRecord(AnyoneId, "Anyone with the link (Anonymous)", "anonymous", External: true, BroadScope: true));
                        grants.Add(Grant(id, directory.Principals[AnyoneId], access, "sharing-link-anonymous", targetId, expiry,
                            $"Active anonymous SharePoint/OneDrive '{access}' link{(expiry is null ? " that never expires" : string.Empty)}", anonymous: true, linkScope: "anonymous"));
                        break;
                    case "organization":
                        grants.Add(Grant(id, Organisation(), access, "sharing-link-organisation", targetId, expiry, $"Organisation-wide sharing link ({access})", linkScope: "organization"));
                        break;
                    case "users":
                        for (var i = 0; i < identities.Count; i++)
                        {
                            if (Resolve(identities[i], siteKey, invited: false) is not { } principal) continue;
                            grants.Add(Grant($"{id}:{i}", principal, access, principal.External ? "sharing-link-external" : "sharing-link-users", targetId, expiry,
                                $"Sharing link for {principal.DisplayName} ({access})", linkScope: "users"));
                        }

                        break;
                }

                continue;
            }

            var holder = permission.Object("grantedToV2") ?? permission.Object("grantedTo");
            if (holder is not { } identity || Resolve(identity, siteKey, permission.Object("invitation") is not null) is not { } granted) continue;
            var mechanism = granted.External && granted.Type == "external-guest" ? "sharing-link-external"
                : granted.Type == "group" ? "sharepoint-group"
                : "direct";
            grants.Add(Grant(id, granted, access, mechanism, targetId, expiry, granted.Type switch
            {
                "external-guest" => $"External guest direct access ({access})",
                "group" => $"SharePoint/Entra group access '{granted.DisplayName}' ({access})",
                _ => $"Direct access for {granted.DisplayName} ({access})",
            }));
        }

        return grants;
    }

    private PrincipalRecord? Resolve(JsonElement identity, string siteKey, bool invited)
    {
        var siteUser = identity.Object("siteUser");
        var login = siteUser?.Text("loginName") ?? string.Empty;
        var user = identity.Object("user");
        var label = user?.Text("displayName") ?? siteUser?.Text("displayName");

        // Audiences that cover the whole tenant are only visible in the login claim or display name.
        if (login.Contains("spo-grid-all-users", StringComparison.OrdinalIgnoreCase) ||
            IsNamed(identity, "Everyone except external users", "group", "siteGroup", "siteUser", "user"))
        {
            return Organisation();
        }

        if (login.StartsWith("c:0(.s|true", StringComparison.OrdinalIgnoreCase) || IsNamed(identity, "Everyone", "siteUser", "user"))
        {
            return directory.Principals.GetOrAdd(EveryoneId, static id => new PrincipalRecord(id, "Everyone, including guests", "group", External: true, BroadScope: true));
        }

        var group = identity.Object("group");
        var claim = GroupClaim().Match(login);
        var groupId = group?.Text("id") ?? (claim.Success ? claim.Groups["id"].Value : null);
        if (!string.IsNullOrEmpty(groupId))
        {
            return directory.AddGroup(groupId, group?.Text("displayName") ?? label ?? groupId);
        }

        // Site group numbers repeat on every site, so the site is part of the identity.
        if ((identity.Object("sharePointGroup") ?? identity.Object("siteGroup")) is { } siteGroup && siteGroup.Text("id") is { } siteGroupId)
        {
            var name = siteGroup.Text("displayName") ?? siteGroup.Text("title") ?? siteGroupId;
            return directory.Principals.GetOrAdd($"sharepoint:{siteKey}:group:{siteGroupId}", id => new PrincipalRecord(id, name, "group", BroadScope: PrincipalNaming.LooksOrganisationWide(name)));
        }

        if (user is not null || siteUser is not null)
        {
            var email = user?.Text("email") ?? siteUser?.Text("email") ?? user?.Text("userPrincipalName");
            var key = user?.Text("id") ?? email ?? (login.Length > 0 ? login : null);
            if (key is null) return null;
            var external = EntraDirectory.IsGuestName(login) || EntraDirectory.IsGuestName(email) || EntraDirectory.IsGuestName(user?.Text("userPrincipalName")) || IsForeignAddress(email) || (invited && tenantDomains.Count == 0);
            return directory.Principals.GetOrAdd(EntraDirectory.UserId(key), id => new PrincipalRecord(id, label ?? email ?? key, external ? "external-guest" : "user", email, External: external));
        }

        if (identity.Object("application") is { } app && app.Text("id") is { } appId)
        {
            return directory.Principals.GetOrAdd(EntraDirectory.ApplicationId(appId), id => new PrincipalRecord(id, app.Text("displayName") ?? appId, "service-principal"));
        }

        return null;
    }

    private PrincipalRecord Organisation() =>
        directory.Principals.GetOrAdd(OrganisationId, static id => new PrincipalRecord(id, "All Authenticated Organisation Users", "group", BroadScope: true));

    private static bool IsNamed(JsonElement identity, string name, params string[] kinds) =>
        kinds.Any(kind => string.Equals(identity.Object(kind)?.Text("displayName"), name, StringComparison.OrdinalIgnoreCase));


    private bool IsForeignAddress(string? email)
    {
        var at = email?.LastIndexOf('@') ?? -1;
        return tenantDomains.Count > 0 && at > 0 && !tenantDomains.Contains(email![(at + 1)..]);
    }

    /// <summary>Graph uses the minimum date to say that a permission has no expiry.</summary>
    private static DateTimeOffset? ReadExpiry(string? value) =>
        DateTimeOffset.TryParse(value, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal, out var expiry) && expiry.Year > 1
            ? expiry
            : null;

    private static string ReadRole(JsonElement permission)
    {
        var roles = permission.Array("roles").Select(static r => r.GetString()?.ToLowerInvariant() ?? string.Empty).ToList();
        return roles.Any(static r => r is "owner" or "sp.full control" or "fullcontrol" or "manage") ? "admin"
            : roles.Any(static r => r is "write" or "sp.edit" or "sp.contribute" or "sp.design") ? "write"
            : "read";
    }

    private static AccessGrant Grant(
        string id, PrincipalRecord principal, string access, string mechanism, string targetId, DateTimeOffset? expiry, string summary, bool anonymous = false, string? linkScope = null) =>
        new(
            Id: $"m365-perm:{id}",
            PrincipalId: principal.Id,
            PrincipalName: principal.DisplayName,
            PrincipalType: principal.Type,
            Permission: access,
            Mechanism: mechanism,
            TargetResourceId: targetId,
            Summary: summary,
            External: principal.External,
            Anonymous: anonymous,
            LinkScope: linkScope,
            ExpiresAt: expiry?.ToString("O"));

    [GeneratedRegex(@"\|(?:tenant|federateddirectoryclaimprovider)\|(?<id>[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})", RegexOptions.IgnoreCase)]
    private static partial Regex GroupClaim();
}
