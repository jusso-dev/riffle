namespace Riffle.Core.Concurrency;

/// <summary>
/// Lets work start only while there is memory for it. Many small files can be read at once, but a few large
/// ones together would use up what a small server has, so each waits until enough of the others are done.
/// </summary>
public sealed class MemoryGate
{
    private const long Least = 128L * 1024 * 1024;
    private const long Most = 1024L * 1024 * 1024;

    private readonly Lock _lock = new();
    private readonly Queue<(long Weight, TaskCompletionSource Ready)> _waiting = new();
    private readonly long _budget;
    private long _free;

    /// <param name="budget">How many bytes the work in progress may use together.</param>
    public MemoryGate(long budget) => _budget = _free = budget;

    /// <summary>A gate for this computer or container, which leaves room for everything else Riffle holds.</summary>
    public static MemoryGate ForThisComputer() => new(BudgetFor(GC.GetGCMemoryInfo().TotalAvailableMemoryBytes));

    public static long BudgetFor(long available) => Math.Clamp(available * 2 / 5, Least, Most);

    /// <summary>
    /// Waits for room, first come, first served. Something that needs more than there is waits until it can run
    /// alone. Dispose the result when the work is done.
    /// </summary>
    public async Task<IDisposable> EnterAsync(long weight, CancellationToken cancellationToken = default)
    {
        weight = Math.Clamp(weight, 1, _budget);
        TaskCompletionSource? ready = null;
        lock (_lock)
        {
            if (_waiting.Count == 0 && _free >= weight)
            {
                _free -= weight;
            }
            else
            {
                ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                _waiting.Enqueue((weight, ready));
            }
        }

        var pass = new Pass(this, weight);
        if (ready is null) return pass;
        try
        {
            await ready.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            return pass;
        }
        catch (OperationCanceledException)
        {
            // Its turn may have come at the same moment. If not, it gives the room back when it does.
            _ = ready.Task.ContinueWith(_ => pass.Dispose(), CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            throw;
        }
    }

    private void Leave(long weight)
    {
        lock (_lock)
        {
            _free += weight;
            while (_waiting.TryPeek(out var next) && _free >= next.Weight)
            {
                _waiting.Dequeue();
                _free -= next.Weight;
                next.Ready.TrySetResult();
            }
        }
    }

    private sealed class Pass(MemoryGate gate, long weight) : IDisposable
    {
        private int _isDone;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _isDone, 1) == 0) gate.Leave(weight);
        }
    }
}
