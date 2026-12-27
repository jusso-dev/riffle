using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Riffle.Core.Models;
using Riffle.Engine;

namespace Riffle.Server;

/// <summary>
/// Starts scans by themselves. A workspace with a schedule in its policy is scanned at that time. The
/// others are scanned every so many minutes, if the server is set to do that. One scan runs at a time,
/// because they share the server.
/// </summary>
public sealed class RiffleScanScheduler(RiffleEngine engine, TimeSpan? interval, ILogger<RiffleScanScheduler> logger, TimeProvider? clock = null) : BackgroundService
{
    private static readonly TimeSpan HowOftenToLook = TimeSpan.FromSeconds(20);

    /// <summary>A scan missed by no more than this, because Riffle was restarting, is still run.</summary>
    private static readonly TimeSpan Grace = TimeSpan.FromHours(1);

    private readonly TimeProvider _clock = clock ?? TimeProvider.System;

    /// <summary>Each schedule as last seen, and the moment up to which it has been dealt with.</summary>
    private readonly Dictionary<string, (string Schedule, DateTimeOffset DoneUntil)> _seen = new(StringComparer.Ordinal);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (interval is { } every) logger.LogInformation("Workspaces without a schedule are scanned every {Minutes} minutes.", every.TotalMinutes);
        var nextRound = interval is { } first ? _clock.GetUtcNow() + first : DateTimeOffset.MaxValue;
        using var timer = new PeriodicTimer(HowOftenToLook, _clock);
        do
        {
            try
            {
                await RunDueAsync(stoppingToken);
                if (_clock.GetUtcNow() < nextRound) continue;
                await RunScheduledPassAsync(stoppingToken);
                nextRound = _clock.GetUtcNow() + interval!.Value;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // The database may be busy for a moment. The next look will catch up.
                logger.LogError(ex, "The schedule could not be read.");
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken));
    }

    /// <summary>Scans each workspace whose scheduled time has come, and returns how many were scanned.</summary>
    public async Task<int> RunDueAsync(CancellationToken stoppingToken = default)
    {
        var scanned = 0;
        foreach (var workspace in engine.Store.ListWorkspaces())
        {
            stoppingToken.ThrowIfCancellationRequested();
            var policy = engine.GetPolicy(workspace);
            if (policy.Schedule is not { } schedule)
            {
                _seen.Remove(workspace);
                continue;
            }

            // A new schedule counts from when it was saved, not from when it is first seen here, because its
            // time can come between two looks. Choosing a time that has just passed does not start a scan.
            var (now, text) = (_clock.GetUtcNow(), ScanTimes.Describe(schedule));
            if (!_seen.TryGetValue(workspace, out var seen) || seen.Schedule != text)
            {
                seen = (text, new[] { now - Grace, Time(engine.GetLatestScan(workspace)?.StartedAt), Time(policy.UpdatedAt) }.Max());
                _seen[workspace] = seen;
            }

            if (ScanTimes.Last(schedule, now) is not { } due || due <= seen.DoneUntil) continue;
            _seen[workspace] = (text, due);
            if (!engine.ListSources(workspace).Any(static s => s.Enabled)) continue;
            engine.RecordAuditEvent("scan.scheduled", $"Started the scan set for {text}.", workspace, "schedule", workspace);
            if (await ScanAsync(workspace, stoppingToken)) scanned++;
        }

        return scanned;
    }

    /// <summary>Scans every workspace that has no schedule of its own.</summary>
    public async Task<int> RunScheduledPassAsync(CancellationToken stoppingToken = default)
    {
        var scanned = 0;
        foreach (var workspace in engine.Store.ListWorkspaces())
        {
            stoppingToken.ThrowIfCancellationRequested();
            if (engine.GetPolicy(workspace).Schedule is not null || !engine.ListSources(workspace).Any(static s => s.Enabled)) continue;
            if (await ScanAsync(workspace, stoppingToken)) scanned++;
        }

        return scanned;
    }

    private async Task<bool> ScanAsync(string workspace, CancellationToken stoppingToken)
    {
        try
        {
            var result = await engine.RunScanAsync(new TriggerScanRequest(Incremental: true), workspace, stoppingToken);
            logger.LogInformation(
                "Finished scan {ScanId} of the workspace '{Workspace}' in {DurationMs} ms: {Assets} items, {Findings} open findings, posture score {Score}.",
                result.Scan.Id, workspace, result.Scan.DurationMs, result.Scan.AssetsScanned, result.Scan.FindingsTotal, result.Scan.PostureScore);
            return true;
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            throw;
        }
        catch (WorkspaceScanInProgressException)
        {
            logger.LogInformation("The workspace '{Workspace}' is already being scanned.", workspace);
            return false;
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "The scan of the workspace '{Workspace}' failed.", workspace);
            return false;
        }
    }

    private static DateTimeOffset Time(string? text) => DateTimeOffset.TryParse(text, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal, out var at) ? at : DateTimeOffset.MinValue;
}
