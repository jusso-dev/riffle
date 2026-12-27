using System.Xml.Linq;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// IAM users, groups, and roles with the policies that apply to them, used to work out who can
/// reach data. Permission boundaries, session policies, and organisation control policies are
/// not evaluated, so results describe the widest access an identity policy allows.
/// </summary>
internal sealed class AwsIamDirectory
{
    private const string Endpoint = "https://iam.amazonaws.com/";
    private const string ApiVersion = "2010-05-08";
    private const int LargeGroup = 25;

    private readonly Dictionary<string, AwsPolicySet> _policies = new(StringComparer.Ordinal);
    private readonly Dictionary<string, List<KeyValuePair<string, AwsPolicySet>>> _ableTo = new(StringComparer.Ordinal);

    public Dictionary<string, PrincipalRecord> Principals { get; } = new(StringComparer.Ordinal);

    /// <summary>
    /// Reads the directory in one paged call. If that is not permitted, falls back to listing groups
    /// and role trust, which shows membership but not what each identity can reach.
    /// </summary>
    public static async Task<AwsIamDirectory> LoadAsync(
        Func<string, Task<HttpResponseMessage>> send, List<string> warnings, CancellationToken cancellationToken)
    {
        var directory = new AwsIamDirectory();
        try
        {
            if (!await directory.LoadAuthorisationDetailsAsync(send, cancellationToken))
            {
                warnings.Add("IAM policies could not be read, so access through identity policies is not mapped. Grant iam:GetAccountAuthorizationDetails, which the AWS managed SecurityAudit policy includes.");
                await directory.LoadGroupsAsync(send, cancellationToken);
                await directory.LoadRolesAsync(send, cancellationToken);
            }
        }
        catch (Exception ex) when (ex is System.Xml.XmlException or HttpRequestException)
        {
            warnings.Add($"IAM directory could not be read in full: {ex.Message}");
        }

        return directory;
    }

    public static string Url(string action, string? parameters = null) =>
        $"{Endpoint}?Action={action}{(parameters is null ? string.Empty : $"&{parameters}")}&Version={ApiVersion}";

    /// <summary>Everyone whose own policies allow one of these actions on a resource, and the policy that does.</summary>
    public IEnumerable<(PrincipalRecord Who, string Policy)> Allowed(IReadOnlyList<string> actions, string resource)
    {
        // Few identities can take a given action at all, so the rest are ruled out once.
        var key = string.Join(' ', actions);
        if (!_ableTo.TryGetValue(key, out var able)) _ableTo[key] = able = [.. _policies.Where(p => actions.Any(p.Value.Mentions))];
        foreach (var (principalId, policies) in able)
        {
            if (actions.Select(action => policies.PolicyGranting(action, resource)).FirstOrDefault(static p => p is not null) is { } policy) yield return (Principals[principalId], policy);
        }
    }

    /// <summary>Access that applies to every object in a bucket.</summary>
    public IEnumerable<AccessGrant> GrantsOnBucket(string bucket, string repositoryId)
    {
        foreach (var (principalId, policies) in _policies)
        {
            if (policies.PolicyGrantingWholeBucket(AwsPolicy.ReadObject, bucket) is { } policy)
            {
                var permission =
                    policies.PolicyGrantingWholeBucket(AwsPolicy.ManageBucket, bucket) is not null ? "admin"
                    : policies.PolicyGrantingWholeBucket(AwsPolicy.WriteObject, bucket) is not null ? "write"
                    : "read";
                yield return MakeGrant(principalId, permission, policy, repositoryId, $"every object in s3://{bucket}");
            }
        }
    }

    /// <summary>Identities whose policies cover only part of a bucket and need checking per object.</summary>
    public IReadOnlyList<string> PrincipalsWithPartialAccess(string bucket) =>
        _policies
            .Where(p => p.Value.PolicyGrantingWholeBucket(AwsPolicy.ReadObject, bucket) is null &&
                        p.Value.MayGrantPartOfBucket(AwsPolicy.ReadObject, bucket))
            .Select(static p => p.Key)
            .ToList();

    public IEnumerable<AccessGrant> GrantsOnObject(IReadOnlyList<string> principalIds, string bucket, string key, string assetId)
    {
        var arn = $"arn:aws:s3:::{bucket}/{key}";
        foreach (var principalId in principalIds)
        {
            var policies = _policies[principalId];
            if (policies.PolicyGranting(AwsPolicy.ReadObject, arn) is not { } policy) continue;
            var permission = policies.PolicyGranting(AwsPolicy.WriteObject, arn) is not null ? "write" : "read";
            yield return MakeGrant(principalId, permission, policy, assetId, "this object");
        }
    }

    private AccessGrant MakeGrant(string principalId, string permission, string policy, string targetId, string scope)
    {
        var principal = Principals[principalId];
        return new AccessGrant(
            Id: $"iam:{principalId}:{targetId}",
            PrincipalId: principalId,
            PrincipalName: principal.DisplayName,
            PrincipalType: principal.Type,
            Permission: permission,
            Mechanism: "iam-policy",
            TargetResourceId: targetId,
            Summary: $"IAM policy '{policy}' grants {permission} access to {scope}",
            External: principal.External);
    }

    private async Task<bool> LoadAuthorisationDetailsAsync(Func<string, Task<HttpResponseMessage>> send, CancellationToken ct)
    {
        var managed = new Dictionary<string, (string Name, IReadOnlyList<AwsPolicyStatement> Statements)>(StringComparer.Ordinal);
        var users = new List<XElement>();
        var groups = new List<XElement>();
        var roles = new List<XElement>();
        string? marker = null;
        do
        {
            var parameters = "MaxItems=1000" + (marker is null ? string.Empty : $"&Marker={Uri.EscapeDataString(marker)}");
            using var response = await send(Url("GetAccountAuthorizationDetails", parameters));
            if (!response.IsSuccessStatusCode)
            {
                if (users.Count + groups.Count + roles.Count == 0) return false;
                break;
            }

            var root = XDocument.Parse(await response.Content.ReadAsStringAsync(ct)).Descendants()
                .FirstOrDefault(static e => e.Name.LocalName == "GetAccountAuthorizationDetailsResult");
            if (root is null) return false;

            users.AddRange(Members(root, "UserDetailList"));
            groups.AddRange(Members(root, "GroupDetailList"));
            roles.AddRange(Members(root, "RoleDetailList"));
            foreach (var policy in Members(root, "Policies"))
            {
                var current = Members(policy, "PolicyVersionList").FirstOrDefault(static v => Text(v, "IsDefaultVersion") == "true");
                if (Text(policy, "Arn") is { } arn && current is not null && Text(current, "Document") is { } document)
                {
                    managed[arn] = (Text(policy, "PolicyName") ?? arn, AwsPolicy.Parse(Uri.UnescapeDataString(document)));
                }
            }

            marker = Text(root, "IsTruncated") == "true" ? Text(root, "Marker") : null;
        }
        while (marker is not null);

        void Register(XElement element, string arn, string inlineList)
        {
            var inline = Members(element, inlineList)
                .Select(static p => (Text(p, "PolicyName") ?? "inline", AwsPolicy.Parse(Uri.UnescapeDataString(Text(p, "PolicyDocument") ?? string.Empty))));
            var attached = Members(element, "AttachedManagedPolicies")
                .Select(static p => Text(p, "PolicyArn"))
                .Where(a => a is not null && managed.ContainsKey(a))
                .Select(a => managed[a!]);
            var policies = new AwsPolicySet(inline.Concat(attached));
            if (!policies.IsEmpty) _policies[arn] = policies;
        }

        var membersByGroup = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (var user in users)
        {
            if (Text(user, "Arn") is not { } arn) continue;
            Principals[arn] = new PrincipalRecord(arn, $"IAM User: {Text(user, "UserName") ?? arn}", "user");
            Register(user, arn, "UserPolicyList");
            foreach (var groupName in Child(user, "GroupList")?.Elements().Select(static e => e.Value) ?? [])
            {
                if (!membersByGroup.TryGetValue(groupName, out var members)) membersByGroup[groupName] = members = [];
                members.Add(arn);
            }
        }

        foreach (var group in groups)
        {
            if (Text(group, "Arn") is not { } arn || Text(group, "GroupName") is not { } name) continue;
            AddGroup(arn, name, membersByGroup.GetValueOrDefault(name) ?? []);
            Register(group, arn, "GroupPolicyList");
        }

        foreach (var role in roles)
        {
            // Service-linked roles can only be used by the AWS service that owns them.
            if (Text(role, "Arn") is not { } arn || arn.Contains(":role/aws-service-role/", StringComparison.Ordinal)) continue;
            AddRole(arn, Text(role, "RoleName"), Text(role, "AssumeRolePolicyDocument"));
            Register(role, arn, "RolePolicyList");
        }

        return true;
    }

    private async Task LoadGroupsAsync(Func<string, Task<HttpResponseMessage>> send, CancellationToken ct)
    {
        await foreach (var group in PageAsync(send, "ListGroups", "Groups", null, ct))
        {
            if (Text(group, "Arn") is not { } arn || Text(group, "GroupName") is not { } name) continue;
            var members = new List<string>();
            await foreach (var user in PageAsync(send, "GetGroup", "Users", $"GroupName={Uri.EscapeDataString(name)}", ct))
            {
                if (Text(user, "Arn") is not { } userArn) continue;
                members.Add(userArn);
                Principals.TryAdd(userArn, new PrincipalRecord(userArn, $"IAM User: {Text(user, "UserName") ?? userArn}", "user"));
            }

            AddGroup(arn, name, members);
        }
    }

    private async Task LoadRolesAsync(Func<string, Task<HttpResponseMessage>> send, CancellationToken ct)
    {
        await foreach (var role in PageAsync(send, "ListRoles", "Roles", null, ct))
        {
            if (Text(role, "Arn") is { } arn) AddRole(arn, Text(role, "RoleName"), Text(role, "AssumeRolePolicyDocument"));
        }
    }

    private static async IAsyncEnumerable<XElement> PageAsync(
        Func<string, Task<HttpResponseMessage>> send,
        string action,
        string list,
        string? parameters,
        [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct)
    {
        string? marker = null;
        do
        {
            var query = string.Join('&', new[] { parameters, marker is null ? null : $"Marker={Uri.EscapeDataString(marker)}" }.Where(static q => q is not null));
            using var response = await send(Url(action, query.Length == 0 ? null : query));
            if (!response.IsSuccessStatusCode) yield break;

            var root = XDocument.Parse(await response.Content.ReadAsStringAsync(ct)).Descendants()
                .FirstOrDefault(e => e.Name.LocalName == $"{action}Result");
            if (root is null) yield break;
            foreach (var item in Members(root, list)) yield return item;
            marker = Text(root, "IsTruncated") == "true" ? Text(root, "Marker") : null;
        }
        while (marker is not null);
    }

    private void AddGroup(string arn, string name, List<string> members) =>
        Principals[arn] = new PrincipalRecord(
            arn,
            $"IAM Group: {name}",
            "group",
            MemberIds: members,
            MemberCount: members.Count,
            BroadScope: members.Count >= LargeGroup || PrincipalNaming.LooksOrganisationWide(name));

    private void AddRole(string arn, string? name, string? encodedTrustPolicy)
    {
        var account = AwsPolicy.AccountOf(arn);
        var trusted = new List<string>();
        var externalTrust = false;
        foreach (var statement in AwsPolicy.Parse(Uri.UnescapeDataString(encodedTrustPolicy ?? string.Empty)).Where(static s => s.Allow))
        {
            if (statement.AnyPrincipal && !statement.ScopedByCondition)
            {
                Principals.TryAdd(AwsS3Connector.PublicPrincipalId, new PrincipalRecord(AwsS3Connector.PublicPrincipalId, "Public Internet (Principal: *)", "anonymous", External: true, BroadScope: true));
                trusted.Add(AwsS3Connector.PublicPrincipalId);
                externalTrust = true;
            }

            foreach (var principal in statement.AwsPrincipals)
            {
                var external = AwsPolicy.AccountOf(principal) is { } other && other != account;
                externalTrust |= external;

                // Trusting this account's own root only delegates the decision to IAM policies.
                if (!external && AwsPolicy.IsAccountRoot(principal)) continue;
                trusted.Add(principal);
                Principals.TryAdd(principal, external
                    ? new PrincipalRecord(principal, $"External AWS Account ({principal})", "aws-account", External: true)
                    : new PrincipalRecord(principal, principal, "role"));
            }
        }

        Principals[arn] = new PrincipalRecord(
            arn,
            $"IAM Role: {name ?? arn}",
            "role",
            External: externalTrust,
            MemberIds: trusted.Distinct(StringComparer.Ordinal).ToList(),
            BroadScope: externalTrust);
    }

    // IAM nests lists of <member> inside other <member> elements, so only direct children are read.
    private static XElement? Child(XElement element, string name) => element.Elements().FirstOrDefault(e => e.Name.LocalName == name);

    private static string? Text(XElement element, string name) => Child(element, name)?.Value;

    private static IEnumerable<XElement> Members(XElement element, string list) =>
        Child(element, list)?.Elements().Where(static e => e.Name.LocalName == "member") ?? [];
}
