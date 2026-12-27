namespace Riffle.Connectors;

/// <summary>Where a database server is, from an address such as "postgresql://db.example.gov.au:5432/hr".</summary>
/// <param name="Database">The one database to read, or null to read every one that the account can open.</param>
/// <param name="IsThisComputer">True when the server is on the same computer as Riffle, so nothing crosses a network.</param>
internal sealed record DatabaseAddress(string Host, int Port, string? Database, bool IsThisComputer)
{
    public string Authority => $"{Host}:{Port}";

    /// <param name="schemes">What the address can start with. The first is the one to suggest.</param>
    /// <exception cref="ArgumentException">The address is missing, or is not one that Riffle reads.</exception>
    public static DatabaseAddress Parse(string? address, int port, params string[] schemes)
    {
        var example = $"{schemes[0]}://db.example.gov.au:{port}/";
        if (string.IsNullOrWhiteSpace(address)) throw new ArgumentException("The server address is missing. Add it to the source.");
        if (!Uri.TryCreate(address.Trim(), UriKind.Absolute, out var uri) || !schemes.Contains(uri.Scheme, StringComparer.OrdinalIgnoreCase) || uri.Host.Length == 0)
        {
            throw new ArgumentException($"The server address must look like {example}");
        }

        if (uri.UserInfo.Length > 0) throw new ArgumentException("The server address must not hold a user name or password. Put them in environment variables.");
        if (uri.Query.Length > 0) throw new ArgumentException($"The server address must not hold settings after a question mark. It should look like {example}");
        if (uri.Host.StartsWith("169.254.", StringComparison.Ordinal) || uri.Host is "metadata.google.internal" or "metadata" or "0.0.0.0" || uri.Host.Contains("fd00:ec2::254", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException($"{uri.Host} is a cloud metadata address, which Riffle does not read.");
        }

        var database = Uri.UnescapeDataString(uri.AbsolutePath.Trim('/'));
        return new DatabaseAddress(uri.Host.Trim('[', ']'), uri.IsDefaultPort || uri.Port <= 0 ? port : uri.Port, database.Length == 0 ? null : database, uri.IsLoopback);
    }
}
