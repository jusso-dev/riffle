using System.Text.Json;
using System.Text.RegularExpressions;

namespace Riffle.Connectors;

/// <summary>One statement of an AWS identity or resource policy.</summary>
internal sealed record AwsPolicyStatement(
    bool Allow,
    IReadOnlyList<string> Actions,
    bool ActionsExcluded,
    IReadOnlyList<string> Resources,
    bool ResourcesExcluded,
    bool AnyPrincipal,
    IReadOnlyList<string> AwsPrincipals,
    bool HasCondition,
    bool ScopedByCondition)
{
    public bool AppliesToAction(string action) =>
        Actions.Any(pattern => AwsPolicy.Matches(pattern, action, ignoreCase: true)) != ActionsExcluded;

    public bool AppliesToResource(string arn) =>
        Resources.Any(pattern => AwsPolicy.Matches(pattern, arn)) != ResourcesExcluded;

    /// <summary>True when the statement applies to every object in the bucket, not only some keys.</summary>
    public bool AppliesToWholeBucket(string bucket)
    {
        var root = $"arn:aws:s3:::{bucket}/";
        return ResourcesExcluded
            ? !Resources.Any(pattern => AwsPolicy.CouldMatchInsideBucket(pattern, bucket))
            : Resources.Any(pattern => pattern.EndsWith('*') && AwsPolicy.Matches(pattern, root));
    }

    public bool AppliesToSomeOfBucket(string bucket) =>
        ResourcesExcluded || Resources.Any(pattern => AwsPolicy.CouldMatchInsideBucket(pattern, bucket));
}

internal static partial class AwsPolicy
{
    public const string ReadObject = "s3:GetObject";
    public const string WriteObject = "s3:PutObject";
    public const string ManageBucket = "s3:PutBucketPolicy";

    // Conditions that limit who the caller is or where they connect from. Transport conditions such
    // as aws:SecureTransport are deliberately absent, because anyone can satisfy them.
    private static readonly HashSet<string> ScopingConditionKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "aws:PrincipalOrgID", "aws:PrincipalOrgPaths", "aws:PrincipalAccount", "aws:PrincipalArn",
        "aws:SourceAccount", "aws:SourceArn", "aws:SourceOrgID", "aws:SourceVpc", "aws:SourceVpce",
        "aws:SourceIp", "aws:VpcSourceIp", "s3:DataAccessPointAccount",
    };

    public static IReadOnlyList<AwsPolicyStatement> Parse(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Object || !doc.RootElement.TryGetProperty("Statement", out var statements)) return [];
            return statements.ValueKind == JsonValueKind.Array
                ? statements.EnumerateArray().Where(static s => s.ValueKind == JsonValueKind.Object).Select(ParseStatement).ToList()
                : statements.ValueKind == JsonValueKind.Object ? [ParseStatement(statements)] : [];
        }
        catch (JsonException)
        {
            return [];
        }
    }

    private static AwsPolicyStatement ParseStatement(JsonElement statement)
    {
        var actionsExcluded = statement.TryGetProperty("NotAction", out var notAction);
        var resourcesExcluded = statement.TryGetProperty("NotResource", out var notResource);
        var (anyPrincipal, principals) = ParsePrincipals(statement);
        var (hasCondition, scoped) = ParseCondition(statement);

        return new AwsPolicyStatement(
            Allow: statement.TryGetProperty("Effect", out var effect) && string.Equals(effect.GetString(), "Allow", StringComparison.OrdinalIgnoreCase),
            Actions: actionsExcluded ? Strings(notAction) : statement.TryGetProperty("Action", out var action) ? Strings(action) : [],
            ActionsExcluded: actionsExcluded,
            Resources: resourcesExcluded ? Strings(notResource) : statement.TryGetProperty("Resource", out var resource) ? Strings(resource) : [],
            ResourcesExcluded: resourcesExcluded,
            AnyPrincipal: anyPrincipal,
            AwsPrincipals: principals,
            HasCondition: hasCondition,
            ScopedByCondition: scoped);
    }

    private static (bool Any, IReadOnlyList<string> Principals) ParsePrincipals(JsonElement statement)
    {
        // Allow with NotPrincipal grants access to everyone except those listed.
        if (statement.TryGetProperty("NotPrincipal", out _)) return (true, []);
        if (!statement.TryGetProperty("Principal", out var principal)) return (false, []);
        if (principal.ValueKind == JsonValueKind.String) return (principal.GetString() == "*", []);
        if (principal.ValueKind != JsonValueKind.Object || !principal.TryGetProperty("AWS", out var aws)) return (false, []);

        var values = Strings(aws);
        return (values.Contains("*"), values.Where(static v => v != "*").ToList());
    }

    private static (bool Present, bool Scoped) ParseCondition(JsonElement statement)
    {
        if (!statement.TryGetProperty("Condition", out var condition) || condition.ValueKind != JsonValueKind.Object) return (false, false);
        var scoped = condition.EnumerateObject()
            .Where(static op => op.Value.ValueKind == JsonValueKind.Object && !IsNegated(op.Name))
            .SelectMany(static op => op.Value.EnumerateObject())
            .Any(static key => ScopingConditionKeys.Contains(key.Name) && !Strings(key.Value).Any(static v => v is "*" or "0.0.0.0/0" or "::/0"));
        return (true, scoped);
    }

    // StringNotEquals, NotIpAddress and similar exclude some callers but still admit everyone else.
    private static bool IsNegated(string conditionOperator) =>
        conditionOperator.Contains("Not", StringComparison.OrdinalIgnoreCase);

    private static List<string> Strings(JsonElement element) => element.ValueKind switch
    {
        JsonValueKind.String => [element.GetString()!],
        JsonValueKind.Array => element.EnumerateArray().Where(static e => e.ValueKind == JsonValueKind.String).Select(static e => e.GetString()!).ToList(),
        _ => [],
    };

    [GeneratedRegex(@"\$\{[^}]*\}")]
    private static partial Regex PolicyVariable();

    /// <summary>Matches an AWS policy pattern. A policy variable can hold anything, so it acts as *.</summary>
    public static bool Matches(string pattern, string text, bool ignoreCase = false) =>
        WildcardPattern.Matches(pattern.Contains("${", StringComparison.Ordinal) ? PolicyVariable().Replace(pattern, "*") : pattern, text, ignoreCase);

    /// <summary>True when a resource pattern could match at least one object key in the bucket.</summary>
    public static bool CouldMatchInsideBucket(string pattern, string bucket)
    {
        if (pattern.Contains("${", StringComparison.Ordinal)) pattern = PolicyVariable().Replace(pattern, "*");

        // Track every pattern position still possible after consuming the bucket root. Anything left
        // over can match the start of a key.
        var positions = Advance(pattern, [0]);
        foreach (var character in $"arn:aws:s3:::{bucket}/")
        {
            positions = Advance(pattern, positions.SelectMany(p => p >= pattern.Length
                ? []
                : pattern[p] == '*' ? new[] { p } : pattern[p] == '?' || pattern[p] == character ? [p + 1] : []));
        }

        return positions.Any(p => p < pattern.Length);

        static HashSet<int> Advance(string pattern, IEnumerable<int> from)
        {
            var reached = new HashSet<int>();
            foreach (var start in from)
            {
                var p = start;
                while (reached.Add(p) && p < pattern.Length && pattern[p] == '*') p++;
            }

            return reached;
        }
    }

    /// <summary>The account in an ARN, or the value itself when a policy names a bare account number.</summary>
    public static string? AccountOf(string principal)
    {
        if (principal.Length == 12 && principal.All(char.IsAsciiDigit)) return principal;
        var parts = principal.Split(':');
        return parts.Length >= 5 && parts[4].Length == 12 && parts[4].All(char.IsAsciiDigit) ? parts[4] : null;
    }

    public static bool IsAccountRoot(string principal) =>
        principal.EndsWith(":root", StringComparison.Ordinal) || (principal.Length == 12 && AccountOf(principal) is not null);
}

/// <summary>The combined effect of several policies on one principal.</summary>
internal sealed class AwsPolicySet
{
    private readonly List<(string Name, AwsPolicyStatement Statement)> _allows = [];
    private readonly List<AwsPolicyStatement> _denies = [];

    public AwsPolicySet(IEnumerable<(string Name, IReadOnlyList<AwsPolicyStatement> Statements)> policies)
    {
        foreach (var (name, statements) in policies)
        {
            foreach (var statement in statements)
            {
                if (statement.Allow) _allows.Add((name, statement));

                // A conditional deny may not apply, so only unconditional denies remove access.
                else if (!statement.HasCondition) _denies.Add(statement);
            }
        }
    }

    public bool IsEmpty => _allows.Count == 0;

    /// <summary>True when some policy allows an action, on anything at all.</summary>
    public bool Mentions(string action) => _allows.Any(a => a.Statement.AppliesToAction(action));

    /// <summary>Names the policy that grants an action on every object in a bucket, if one does.</summary>
    public string? PolicyGrantingWholeBucket(string action, string bucket) =>
        _denies.Any(d => d.AppliesToAction(action) && d.AppliesToWholeBucket(bucket))
            ? null
            : _allows.FirstOrDefault(a => a.Statement.AppliesToAction(action) && a.Statement.AppliesToWholeBucket(bucket)).Name;

    public bool MayGrantPartOfBucket(string action, string bucket) =>
        _allows.Any(a => a.Statement.AppliesToAction(action) && a.Statement.AppliesToSomeOfBucket(bucket));

    /// <summary>Names the policy that grants an action on one object, if one does.</summary>
    public string? PolicyGranting(string action, string resource) =>
        _denies.Any(d => d.AppliesToAction(action) && d.AppliesToResource(resource))
            ? null
            : _allows.FirstOrDefault(a => a.Statement.AppliesToAction(action) && a.Statement.AppliesToResource(resource)).Name;
}
