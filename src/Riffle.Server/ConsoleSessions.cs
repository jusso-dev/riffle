using System.Buffers.Text;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

namespace Riffle.Server;

/// <summary>
/// Sign-in sessions for the web console. The browser exchanges an API key for a cookie that scripts
/// cannot read, so the key is never kept in the page. Sessions live in memory and end on restart.
/// </summary>
internal sealed class ConsoleSessions(TimeProvider clock)
{
    public const string CookieName = "riffle_session";
    public const string AdminRole = "admin";
    public const string ReadOnlyRole = "read-only";
    public static readonly TimeSpan Lifetime = TimeSpan.FromHours(12);
    private const int MaxSessions = 1_000;

    // Only a hash is held, so a memory dump does not yield usable session tokens.
    private readonly ConcurrentDictionary<string, (string Role, DateTimeOffset ExpiresAt)> _sessions = new(StringComparer.Ordinal);

    public string Create(string role)
    {
        var now = clock.GetUtcNow();
        foreach (var (key, session) in _sessions)
        {
            if (session.ExpiresAt <= now) _sessions.TryRemove(key, out _);
        }

        if (_sessions.Count >= MaxSessions) _sessions.Clear();
        var token = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        _sessions[Hash(token)] = (role, now + Lifetime);
        return token;
    }

    public string? RoleOf(string? token) =>
        !string.IsNullOrEmpty(token) && _sessions.TryGetValue(Hash(token), out var session) && session.ExpiresAt > clock.GetUtcNow() ? session.Role : null;

    public void End(string? token)
    {
        if (!string.IsNullOrEmpty(token)) _sessions.TryRemove(Hash(token), out _);
    }

    private static string Hash(string token) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
}

/// <summary>Stops other websites from using a browser to reach Riffle.</summary>
internal static class BrowserRequestGuard
{
    /// <summary>
    /// Explains why a request must be refused, or returns null. A browser names the page a request
    /// came from, so a change requested by any other site can be recognised.
    /// </summary>
    public static string? Refuse(HttpRequest request, bool authEnabled, IReadOnlyList<string> allowedHosts)
    {
        // Without sign-in, answering to any name would let a hostile site point its own name here
        // and read everything as if it were the same site.
        if (!authEnabled && !IsLoopbackName(request.Host.Host) && !allowedHosts.Contains(request.Host.Host, StringComparer.OrdinalIgnoreCase))
        {
            return "This address is not allowed while sign-in is turned off. Set RIFFLE_API_KEY, or list the host name in RIFFLE_ALLOWED_HOSTS.";
        }

        if (HttpMethods.IsGet(request.Method) || HttpMethods.IsHead(request.Method) || HttpMethods.IsOptions(request.Method)) return null;
        if (request.Headers["Sec-Fetch-Site"].FirstOrDefault() is "cross-site" or "same-site") return "Requests from other sites are not accepted.";
        if (request.Headers.Origin.FirstOrDefault() is not { Length: > 0 } origin) return null;
        return Uri.TryCreate(origin, UriKind.Absolute, out var source) && source.Authority.Equals(Authority(request, source), StringComparison.OrdinalIgnoreCase)
            ? null
            : "Requests from other sites are not accepted.";
    }

    // The default port is left out of an origin but may be present in the Host header.
    private static string Authority(HttpRequest request, Uri origin) =>
        request.Host.Port is { } port && port != (origin.Scheme == Uri.UriSchemeHttps ? 443 : 80) ? $"{request.Host.Host}:{port}" : request.Host.Host;

    private static bool IsLoopbackName(string host) =>
        host.Equals("localhost", StringComparison.OrdinalIgnoreCase) || host is "127.0.0.1" or "[::1]" or "::1" || host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase);
}
