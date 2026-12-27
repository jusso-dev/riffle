namespace Riffle.Core.Concurrency;

public static class BoundedConcurrency
{
    public static async Task<TResult[]> MapAsync<T, TResult>(
        IReadOnlyList<T> items,
        int maxConcurrency,
        Func<T, int, CancellationToken, Task<TResult>> mapper,
        CancellationToken cancellationToken = default)
    {
        if (items.Count == 0)
        {
            return [];
        }

        var limit = Math.Max(1, maxConcurrency);
        var results = new TResult[items.Count];
        using var gate = new SemaphoreSlim(limit, limit);

        var tasks = new Task[items.Count];
        for (var i = 0; i < items.Count; i++)
        {
            var idx = i;
            var item = items[idx];
            tasks[idx] = Task.Run(async () =>
            {
                await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
                try
                {
                    results[idx] = await mapper(item, idx, cancellationToken).ConfigureAwait(false);
                }
                finally
                {
                    gate.Release();
                }
            }, cancellationToken);
        }

        await Task.WhenAll(tasks).ConfigureAwait(false);
        return results;
    }
}
