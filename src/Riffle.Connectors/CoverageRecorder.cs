using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Records every HTTP request a connector could not complete, so a scan can tell the difference
/// between "this data is gone" and "Riffle was not able to look". Observation happens at the
/// transport layer, which means a connector that quietly skips a 403 is still accounted for.
/// </summary>
public sealed class CoverageRecorder
{
    /// <summary>Scope for probes whose failure tells the scan nothing, such as looking for an instance role.</summary>
    internal const string NotCounted = "not-counted";

    internal static readonly HttpRequestOptionsKey<string> ScopeKey = new("riffle.coverage.scope");
    private static readonly HttpRequestOptionsKey<(CoverageRecorder Recorder, long Id)> FailureKey = new("riffle.coverage.failure");

    private readonly Lock _lock = new();
    private readonly SortedDictionary<long, Observation> _failures = [];
    private readonly List<CoverageGap> _stated = [];
    private long _nextId;

    private sealed record Observation(string Scope, int? Status, string Host, string Example, bool Missing);

    /// <summary>True when any request failed, including 404 responses that are normally benign.</summary>
    public bool AnyFailure
    {
        get
        {
            lock (_lock) return _failures.Count > 0;
        }
    }

    /// <summary>Records something a connector knows it did not see. The same gap is kept once.</summary>
    internal void Add(CoverageGap gap)
    {
        if (gap.Scope == NotCounted) return;
        lock (_lock)
        {
            if (!_stated.Contains(gap)) _stated.Add(gap);
        }
    }

    internal void Observe(HttpRequestMessage request, int? status, string? transportError = null)
    {
        // A redirect that was not followed gave no answer.
        if (status is >= 200 and < 300 or 304) return;

        // 416 is how object stores answer a ranged read of an empty object. Nothing was missed.
        if (status is 412 or 416) return;

        var scope = request.Options.TryGetValue(ScopeKey, out var declared) ? declared : CoverageScopes.Inventory;
        if (scope == NotCounted) return;
        var uri = request.RequestUri;

        // Query strings can carry signatures or tokens, so only the path is ever retained.
        var path = uri?.AbsolutePath ?? string.Empty;
        if (path.Length > 120) path = $"{path[..117]}...";
        var example = $"{request.Method} {path}{(transportError is null ? string.Empty : $" ({transportError})")}";

        lock (_lock)
        {
            var id = _nextId++;
            _failures[id] = new Observation(scope, status, uri?.Host ?? "unknown host", example, Missing: status is 404 or 410);
            request.Options.Set(FailureKey, (this, id));
        }
    }

    /// <summary>Withdraws a recorded failure because the same request is about to be retried.</summary>
    internal static void Forgive(HttpRequestMessage request)
    {
        if (!request.Options.TryGetValue(FailureKey, out var failure)) return;
        lock (failure.Recorder._lock) failure.Recorder._failures.Remove(failure.Id);
    }

    /// <summary>
    /// Summarises unresolved failures. A 404 on an optional setting (for example a bucket with no
    /// policy) is a valid answer, so missing resources are excluded unless explicitly requested.
    /// </summary>
    public IReadOnlyList<CoverageGap> Summarise(bool includeMissing = false)
    {
        lock (_lock)
        {
            return _failures.Values
                .Where(f => includeMissing || !f.Missing)
                .GroupBy(static f => (f.Scope, f.Status, f.Host))
                .Select(static g => new CoverageGap(
                    Scope: g.Key.Scope,
                    Detail: g.Key.Status is int code
                        ? $"HTTP {code} from {g.Key.Host}, for example {g.First().Example}"
                        : $"No response from {g.Key.Host}, for example {g.First().Example}",
                    HttpStatus: g.Key.Status,
                    Count: g.Count()))
                .Concat(_stated)
                .ToList();
        }
    }
}

public static class CoverageRequestExtensions
{
    /// <summary>
    /// Declares what a request contributes to a scan. Requests are assumed to list inventory
    /// unless stated otherwise, because that is the failure with the most serious consequences.
    /// </summary>
    public static HttpRequestMessage ForCoverage(this HttpRequestMessage request, string scope)
    {
        request.Options.Set(CoverageRecorder.ScopeKey, scope);
        return request;
    }
}

internal sealed class CoverageObservingHandler(HttpMessageHandler inner, CoverageRecorder recorder) : DelegatingHandler(inner)
{
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        try
        {
            var response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
            recorder.Observe(request, (int)response.StatusCode);
            return response;
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or IOException)
        {
            recorder.Observe(request, null, ex is OperationCanceledException ? "timed out" : "connection failed");
            throw;
        }
    }
}
