using Riffle.Core;

namespace Riffle.Server;

public sealed record RiffleServerOptions(
    string Host = "127.0.0.1",
    int Port = 8787,
    string DbPath = "./data/riffle.db",
    string? ApiKey = null,
    bool AllowUnauthenticatedNonLoopback = false,
    bool AutoBootstrapDemo = false,
    string OrganisationName = RiffleDefaults.Organisation,
    string DataResidency = RiffleDefaults.HostedOn,
    string? WebDistPath = null,
    string? DemoFixturesPath = null,
    int ScanIntervalMinutes = 0,
    int RateLimitRequestsPerMinute = 120,
    long MaxRequestBodyBytes = 1024 * 1024,
    string? ReadOnlyApiKey = null,
    IReadOnlyList<string>? AllowedHosts = null,
    string? SigningKeyPath = null)
{
    public static RiffleServerOptions FromEnvironment()
    {
        var dataDir = GetEnv("RIFFLE_DATA_DIR");
        var defaultDb = dataDir is not null ? Path.Combine(dataDir, "riffle.db") : "./data/riffle.db";

        return new RiffleServerOptions(
            Host: GetEnv("RIFFLE_HOST") ?? "127.0.0.1",
            Port: (int)ReadNumber("RIFFLE_PORT", 8787, 0, 65535),
            DbPath: GetEnv("RIFFLE_DB_PATH") ?? defaultDb,
            ApiKey: GetEnv("RIFFLE_API_KEY") ?? GetEnv("RIFFLE_API_TOKEN"),
            AllowUnauthenticatedNonLoopback:
                IsTruthy(Environment.GetEnvironmentVariable("RIFFLE_ALLOW_UNAUTHENTICATED_NON_LOOPBACK")) ||
                IsTruthy(Environment.GetEnvironmentVariable("RIFFLE_ALLOW_UNAUTHENTICATED")),
            AutoBootstrapDemo:
                IsTruthy(Environment.GetEnvironmentVariable("RIFFLE_BOOTSTRAP_DEMO")) ||
                IsTruthy(Environment.GetEnvironmentVariable("RIFFLE_SEED_DEMO_ON_EMPTY")),
            OrganisationName: GetEnv("RIFFLE_ORG_NAME") ?? GetEnv("RIFFLE_ORGANISATION_NAME") ?? RiffleDefaults.Organisation,
            DataResidency: GetEnv("RIFFLE_DATA_RESIDENCY") ?? RiffleDefaults.HostedOn,
            WebDistPath: ResolveWebDistPath(GetEnv("RIFFLE_WEB_DIST") ?? GetEnv("RIFFLE_STATIC_DIR")),
            DemoFixturesPath: GetEnv("RIFFLE_DEMO_FIXTURES") ?? GetEnv("RIFFLE_LOCAL_SCAN_ROOT"),
            ScanIntervalMinutes: (int)ReadNumber("RIFFLE_SCAN_INTERVAL_MINUTES", 0, 5, 10_080, orZero: true),
            RateLimitRequestsPerMinute: (int)ReadNumber("RIFFLE_RATE_LIMIT_RPM", 120, 0, 10_000),
            MaxRequestBodyBytes: ReadNumber("RIFFLE_MAX_BODY_BYTES", 1024 * 1024, 64 * 1024, 10 * 1024 * 1024),
            ReadOnlyApiKey: GetEnv("RIFFLE_READONLY_API_KEY") ?? GetEnv("RIFFLE_AUDITOR_API_KEY"),
            AllowedHosts: GetEnv("RIFFLE_ALLOWED_HOSTS")?.Split([',', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries),
            SigningKeyPath: GetEnv("RIFFLE_SIGNING_KEY_FILE"));
    }

    public static bool IsLoopbackHost(string host) =>
        host.Equals("127.0.0.1", StringComparison.OrdinalIgnoreCase) ||
        host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
        host.Equals("::1", StringComparison.OrdinalIgnoreCase) ||
        host.Equals("[::1]", StringComparison.OrdinalIgnoreCase);

    public void ValidateSecurityGuard()
    {
        if (!IsLoopbackHost(Host) &&
            string.IsNullOrWhiteSpace(ApiKey) &&
            string.IsNullOrWhiteSpace(ReadOnlyApiKey) &&
            !AllowUnauthenticatedNonLoopback)
        {
            throw new InvalidOperationException(
                $"Riffle will not listen on {Host} without a key, because anyone on the network could use it. Set RIFFLE_API_KEY, or listen on 127.0.0.1. " +
                "If something in front of Riffle signs people in, set RIFFLE_ALLOW_UNAUTHENTICATED_NON_LOOPBACK=true.");
        }
    }

    public static string? ResolveWebDistPath(string? explicitPath)
    {
        if (!string.IsNullOrWhiteSpace(explicitPath) && Directory.Exists(explicitPath))
        {
            return Path.GetFullPath(explicitPath);
        }

        var candidates = new[]
        {
            Path.Combine(Directory.GetCurrentDirectory(), "frontend", "dist"),
            Path.Combine(AppContext.BaseDirectory, "frontend", "dist"),
            "/app/frontend/dist",
        };

        return candidates.FirstOrDefault(Directory.Exists);
    }

    /// <summary>A number that cannot be used stops Riffle starting. Going on without it would, for example, quietly leave scans unscheduled.</summary>
    private static long ReadNumber(string name, long usual, long lowest, long highest, bool orZero = false) =>
        GetEnv(name) is not { } text ? usual
        : long.TryParse(text, out var number) && ((number >= lowest && number <= highest) || (orZero && number == 0)) ? number
        : throw new InvalidOperationException($"{name} is '{text}'. It must be {(orZero ? "0, or " : string.Empty)}a whole number from {lowest} to {highest}.");

    private static string? GetEnv(string name)
    {
        var val = Environment.GetEnvironmentVariable(name);
        return string.IsNullOrWhiteSpace(val) ? null : val.Trim();
    }

    private static bool IsTruthy(string? value) =>
        value is not null &&
        (value.Equals("1", StringComparison.OrdinalIgnoreCase) ||
         value.Equals("true", StringComparison.OrdinalIgnoreCase) ||
         value.Equals("yes", StringComparison.OrdinalIgnoreCase));
}
