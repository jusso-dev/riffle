using Microsoft.Extensions.Logging.Abstractions;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Riffle.Server;
using Xunit;

namespace Riffle.Tests;

/// <summary>A scheduled scan has to happen once, at the time on the clock where the schedule was set.</summary>
public sealed class ScanScheduleTests
{
    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;

        public override DateTimeOffset GetUtcNow() => Now;
    }

    [Theory]
    [InlineData("02:00", "Australia/Sydney", null, "2026-12-26T09:00:00Z", "2026-12-26T15:00:00Z")] // 2 am in summer is UTC+11.
    [InlineData("02:00", "Australia/Sydney", null, "2026-07-01T09:00:00Z", "2026-07-01T16:00:00Z")] // And in winter UTC+10.
    [InlineData("02:00", "Australia/Brisbane", null, "2026-12-26T09:00:00Z", "2026-12-26T16:00:00Z")] // Queensland has no daylight saving.
    [InlineData("02:30", "Australia/Sydney", null, "2026-10-03T14:00:00Z", "2026-10-03T16:30:00Z")] // Clocks skip from 2 to 3 am, so 3:30.
    [InlineData("02:30", "Australia/Sydney", null, "2026-04-04T14:00:00Z", "2026-04-04T15:30:00Z")] // 2:30 am happens twice. The first is used,
    [InlineData("02:30", "Australia/Sydney", null, "2026-04-04T15:30:00Z", "2026-04-05T16:30:00Z")] // and the second is not another scan.
    [InlineData("02:00", "Australia/Sydney", "sun", "2026-12-26T09:00:00Z", "2026-12-26T15:00:00Z")] // It is still Saturday in UTC.
    [InlineData("02:00", "Australia/Sydney", "sat", "2026-12-26T09:00:00Z", "2027-01-01T15:00:00Z")]
    [InlineData("02:00", "Australia/Sydney", null, "2026-12-26T15:00:00Z", "2026-12-27T15:00:00Z")] // After, and never at, the moment asked about.
    public void NextScan_FollowsTheClockOnTheWall(string time, string zone, string? days, string after, string expected)
    {
        var schedule = new ScanSchedule(time, zone, days?.Split(' '));

        var next = ScanTimes.Next(schedule, DateTimeOffset.Parse(after))!.Value;

        Assert.Equal(DateTimeOffset.Parse(expected), next);
        Assert.Equal(next, ScanTimes.Last(schedule, next));
    }

    [Theory]
    [InlineData("02:00", null, "every day at 2:00 am, Australia/Sydney time")]
    [InlineData("14:30", "fri thu wed tue mon", "every weekday at 2:30 pm, Australia/Sydney time")]
    [InlineData("0:05", "sun", "every Sunday at 12:05 am, Australia/Sydney time")]
    [InlineData("12:00", "thu mon sat", "every Monday, Thursday and Saturday at 12:00 pm, Australia/Sydney time")]
    [InlineData("02:00", "mon tue wed thu fri sat sun", "every day at 2:00 am, Australia/Sydney time")]
    public void Schedule_IsDescribedInWords(string time, string? days, string expected) =>
        Assert.Equal(expected, ScanTimes.Describe(new ScanSchedule(time, "Australia/Sydney", days?.Split(' '))));

    [Theory]
    [InlineData("25:00", "Australia/Sydney", null, "'25:00' is not a time to scan at. Use one like 02:00 or 14:30.")]
    [InlineData("02:00", "Sydney", null, "This server does not know the time zone 'Sydney'. Use one like Australia/Sydney.")]
    [InlineData("02:00", "Australia/Sydney", "someday", "'someday' is not a day to scan on. Use mon, tue, wed, thu, fri, sat, sun.")]
    public void ScheduleThatCannotWork_IsRefused(string time, string zone, string? days, string expected)
    {
        var engine = new RiffleEngine(new InMemoryRiffleStore());
        var policy = engine.GetPolicy() with { Schedule = new ScanSchedule(time, zone, days?.Split(' ')) };
        Assert.Equal(expected, Assert.Throws<ArgumentException>(() => engine.SavePolicy(policy)).Message);
        Assert.Null(engine.GetPolicy().Schedule);
    }

    [Fact]
    public async Task ScheduledScan_RunsOnceAtItsTimeAndIsRecorded()
    {
        var engine = EngineWithASource("default", "other");
        Schedule(engine, "14:00");
        var clock = new Clock(DateTimeOffset.Parse("2030-01-10T13:59:50Z"));
        using var scheduler = Scheduler(engine, clock);

        Assert.Equal(0, await scheduler.RunDueAsync());
        clock.Now = clock.Now.AddSeconds(20);
        Assert.Equal(1, await scheduler.RunDueAsync());
        clock.Now = clock.Now.AddSeconds(20);
        Assert.Equal(0, await scheduler.RunDueAsync());
        clock.Now = clock.Now.AddDays(1);
        Assert.Equal(1, await scheduler.RunDueAsync());

        Assert.Equal(2, engine.Store.ListScans("default", 10).Count);
        Assert.Empty(engine.Store.ListScans("other", 10)); // It has no schedule of its own.
        var entry = engine.GetAuditLog().Events.First(static e => e.Action == "scan.scheduled");
        Assert.Equal(("schedule", "Started the scan set for every day at 2:00 pm, UTC time."), (entry.Actor, entry.Summary));

        // The setting for the whole server leaves a workspace with its own schedule alone.
        Assert.Equal(1, await scheduler.RunScheduledPassAsync());
        Assert.Equal((2, 1), (engine.Store.ListScans("default", 10).Count, engine.Store.ListScans("other", 10).Count));
    }

    [Theory]
    [InlineData(20, 1)] // Riffle was restarting at the time, so the scan still runs.
    [InlineData(90, 0)] // Too late. Nobody wants the nightly scan to start in the middle of the morning.
    public async Task ScanMissedWhileRiffleWasOff_RunsOnlyIfItIsRecent(int minutesLate, int expected)
    {
        var engine = EngineWithASource("default");
        Schedule(engine, "14:00");
        using var scheduler = Scheduler(engine, new Clock(DateTimeOffset.Parse("2030-01-10T14:00:00Z").AddMinutes(minutesLate)));

        Assert.Equal(expected, await scheduler.RunDueAsync());
        Assert.Equal(0, await scheduler.RunDueAsync());
    }

    [Fact]
    public async Task NewSchedule_CountsFromWhenItWasSaved()
    {
        var engine = EngineWithASource("default");
        var clock = new Clock(DateTimeOffset.UtcNow);
        using var scheduler = Scheduler(engine, clock);
        await scheduler.RunDueAsync();

        // The time has just passed, so the first scan is tomorrow.
        var start = clock.Now;
        Schedule(engine, start.AddMinutes(-2).ToString("HH:mm"));
        Assert.Equal(0, await scheduler.RunDueAsync());

        // The time comes a moment after saving, before the runner has looked again.
        var soon = start.AddMinutes(2);
        Schedule(engine, soon.ToString("HH:mm"));
        clock.Now = soon.AddSeconds(5);
        Assert.Equal(1, await scheduler.RunDueAsync());
        Assert.Equal(0, await scheduler.RunDueAsync());
    }

    [Fact]
    public void Preset_LeavesTheScheduleAloneAndTheAuditLogSaysWhatChanged()
    {
        var engine = EngineWithASource("default");
        Assert.Null(engine.GetDashboardSummary().NextScanAt);
        engine.SavePolicy(engine.GetPolicy() with { Schedule = new ScanSchedule("2:00", " Australia/Sydney ", ["SUN", "mon"]) });
        Assert.Contains("scan every Monday and Sunday at 2:00 am, Australia/Sydney time", engine.GetAuditLog().Events[0].Summary, StringComparison.Ordinal);
        Assert.NotNull(engine.GetDashboardSummary().NextScanAt);

        var saved = engine.ApplyPolicyPreset(new ApplyPolicyPresetRequest("au-defence-disp")).Policy.Schedule!;

        Assert.Equal(("02:00", "Australia/Sydney"), (saved.Time, saved.TimeZone));
        Assert.Equal(["mon", "sun"], saved.Days!);
    }

    private static RiffleEngine EngineWithASource(params string[] workspaces)
    {
        var engine = new RiffleEngine(new InMemoryRiffleStore());
        foreach (var workspace in workspaces) engine.CreateSource(new CreateSourceRequest("Sample", ConnectorTypes.AwsS3, true, new SourceSettings(Mode: "fixture")), workspace);
        return engine;
    }

    private static void Schedule(RiffleEngine engine, string time) => engine.SavePolicy(engine.GetPolicy() with { Schedule = new ScanSchedule(time, "UTC") });

    private static RiffleScanScheduler Scheduler(RiffleEngine engine, Clock clock) => new(engine, null, NullLogger<RiffleScanScheduler>.Instance, clock);
}
