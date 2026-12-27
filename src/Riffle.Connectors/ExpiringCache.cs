using System.Collections.Concurrent;

namespace Riffle.Connectors;

/// <summary>
/// Holds short-lived access tokens until shortly before they expire. Without this, a connector
/// would request a new token for every object it reads.
/// </summary>
internal sealed class ExpiringCache<T>
{
    private static readonly TimeSpan RefreshMargin = TimeSpan.FromMinutes(5);
    private readonly ConcurrentDictionary<string, (T Value, DateTimeOffset ExpiresAt)> _entries = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim _gate = new(1, 1);

    public async Task<T> GetAsync(string key, Func<Task<(T Value, DateTimeOffset ExpiresAt)>> acquire, CancellationToken cancellationToken)
    {
        if (TryGetFresh(key, out var cached)) return cached;

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (TryGetFresh(key, out cached)) return cached;
            var acquired = await acquire().ConfigureAwait(false);
            _entries[key] = acquired;
            return acquired.Value;
        }
        finally
        {
            _gate.Release();
        }
    }

    private bool TryGetFresh(string key, out T value)
    {
        if (_entries.TryGetValue(key, out var entry) && entry.ExpiresAt - RefreshMargin > DateTimeOffset.UtcNow)
        {
            value = entry.Value;
            return true;
        }

        value = default!;
        return false;
    }
}
