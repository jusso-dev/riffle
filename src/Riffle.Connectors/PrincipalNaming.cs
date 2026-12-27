namespace Riffle.Connectors;

public static class PrincipalNaming
{
    /// <summary>Mail providers that anyone can join, so an address there belongs to no organisation.</summary>
    private static readonly HashSet<string> ConsumerDomains = new(StringComparer.OrdinalIgnoreCase)
    {
        "gmail.com", "googlemail.com", "googlegroups.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com", "yahoo.com.au", "icloud.com",
        "me.com", "proton.me", "protonmail.com", "bigpond.com", "bigpond.net.au", "optusnet.com.au", "iinet.net.au", "tpg.com.au",
    };

    public static string? DomainOf(string? address)
    {
        var at = address?.LastIndexOf('@') ?? -1;
        return at > 0 && at < address!.Length - 1 ? address[(at + 1)..].ToLowerInvariant() : null;
    }

    public static bool IsConsumer(string? address) => DomainOf(address) is { } domain && ConsumerDomains.Contains(domain);

    /// <summary>
    /// True when an address is outside the organisation. Without a known domain to compare with, only
    /// addresses at public mail providers can be told apart.
    /// </summary>
    public static bool IsOutside(string? address, string? homeDomain) =>
        IsConsumer(address) || (homeDomain is not null && DomainOf(address) is { } domain && domain != homeDomain && !domain.EndsWith($".{homeDomain}", StringComparison.Ordinal));

    private static readonly string[][] OrganisationWidePhrases =
    [
        ["everyone"], ["everybody"], ["authenticated", "users"], ["domain", "users"],
        ["all", "staff"], ["all", "users"], ["all", "employees"], ["all", "personnel"], ["all", "company"],
        ["all", "engineers"], ["all", "members"], ["whole", "organisation"], ["whole", "organization"],
    ];

    /// <summary>Groups that Atlassian products put every licensed user in.</summary>
    private static readonly HashSet<string> DefaultGroups = new(StringComparer.OrdinalIgnoreCase)
    {
        "confluence-users", "jira-users", "jira-software-users", "jira-servicedesk-users", "stash-users", "bitbucket-users",
    };

    /// <summary>
    /// True when a group is named for the whole organisation. Compares whole words, so "Wallet
    /// Support" and "Allocations" are not mistaken for all-staff groups.
    /// </summary>
    public static bool LooksOrganisationWide(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return false;
        if (DefaultGroups.Contains(name.Trim())) return true;
        var words = name.ToLowerInvariant().Split([' ', '-', '_', '.', '/', '\\', '(', ')', ',', ':'], StringSplitOptions.RemoveEmptyEntries);
        return OrganisationWidePhrases.Any(phrase =>
            Enumerable.Range(0, Math.Max(0, words.Length - phrase.Length + 1))
                .Any(start => phrase.Select((word, offset) => words[start + offset] == word).All(static match => match)));
    }
}
