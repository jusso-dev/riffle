using System.Globalization;
using Riffle.Core;
using Riffle.Core.Models;

namespace Riffle.Engine;

/// <summary>Works out when a scheduled scan is due. Times are local to the schedule, so 2 am stays 2 am when daylight saving starts and ends.</summary>
public static class ScanTimes
{
    /// <summary>The days in the order a week is written, with the codes a policy uses.</summary>
    private static readonly (string Code, DayOfWeek Day)[] Week =
    [
        ("mon", DayOfWeek.Monday), ("tue", DayOfWeek.Tuesday), ("wed", DayOfWeek.Wednesday), ("thu", DayOfWeek.Thursday),
        ("fri", DayOfWeek.Friday), ("sat", DayOfWeek.Saturday), ("sun", DayOfWeek.Sunday),
    ];

    /// <summary>What is wrong with a schedule, or null when it can be used.</summary>
    public static string? Problem(ScanSchedule schedule)
    {
        if (!TryTime(schedule.Time, out _)) return $"'{schedule.Time}' is not a time to scan at. Use one like 02:00 or 14:30.";
        if (!TryZone(schedule.TimeZone, out _)) return $"This server does not know the time zone '{schedule.TimeZone}'. Use one like Australia/Sydney.";
        var unknown = (schedule.Days ?? []).Where(static d => !Week.Any(w => w.Code.Equals(d?.Trim(), StringComparison.OrdinalIgnoreCase))).ToList();
        return unknown.Count > 0 ? $"'{unknown[0]}' is not a day to scan on. Use {string.Join(", ", Week.Select(static w => w.Code))}." : null;
    }

    /// <summary>The same schedule in one form. All seven days, or none, means every day.</summary>
    public static ScanSchedule Tidy(ScanSchedule schedule)
    {
        _ = TryTime(schedule.Time, out var time);
        var days = Week.Where(w => (schedule.Days ?? []).Any(d => w.Code.Equals(d.Trim(), StringComparison.OrdinalIgnoreCase))).Select(static w => w.Code).ToList();
        return new ScanSchedule(time.ToString("HH:mm", CultureInfo.InvariantCulture), schedule.TimeZone.Trim(), days.Count is 0 or 7 ? null : days);
    }

    /// <summary>The first scan after a moment, or null when the schedule cannot be used.</summary>
    public static DateTimeOffset? Next(ScanSchedule schedule, DateTimeOffset after) => Find(schedule, after, 1, at => at > after);

    /// <summary>The latest scan that was due at or before a moment.</summary>
    public static DateTimeOffset? Last(ScanSchedule schedule, DateTimeOffset until) => Find(schedule, until, -1, at => at <= until);

    /// <summary>"every day at 2:00 am, Australia/Sydney time", for the middle of a sentence.</summary>
    public static string Describe(ScanSchedule schedule)
    {
        var tidy = Tidy(schedule);
        var days = tidy.Days is not { } some ? "every day" : some.SequenceEqual(["mon", "tue", "wed", "thu", "fri"]) ? "every weekday" : $"every {Words.Join(some.Select(static d => Week.First(w => w.Code == d).Day.ToString()).ToList())}";
        _ = TryTime(tidy.Time, out var time);
        return $"{days} at {time.ToString("h:mm", CultureInfo.InvariantCulture)} {(time.Hour < 12 ? "am" : "pm")}, {tidy.TimeZone} time";
    }

    private static DateTimeOffset? Find(ScanSchedule schedule, DateTimeOffset from, int step, Func<DateTimeOffset, bool> isWanted)
    {
        if (Problem(schedule) is not null || !TryTime(schedule.Time, out var time) || !TryZone(schedule.TimeZone, out var zone)) return null;
        var days = Tidy(schedule).Days?.Select(static d => Week.First(w => w.Code == d).Day).ToHashSet();
        var today = TimeZoneInfo.ConvertTime(from, zone).Date;
        for (var i = 0; i <= 8; i++)
        {
            var date = today.AddDays(i * step);
            if (days is not null && !days.Contains(date.DayOfWeek)) continue;
            var at = Moment(date + time.ToTimeSpan(), zone);
            if (isWanted(at)) return at.ToUniversalTime();
        }

        return null;
    }

    /// <summary>
    /// When clocks go forward an hour is skipped, and a time inside it is taken as an hour later. When they
    /// go back an hour happens twice, and the first one is used, so there is always exactly one scan.
    /// </summary>
    private static DateTimeOffset Moment(DateTime local, TimeZoneInfo zone)
    {
        if (zone.IsInvalidTime(local)) local = local.AddHours(1);
        return new DateTimeOffset(local, zone.IsAmbiguousTime(local) ? zone.GetAmbiguousTimeOffsets(local).Max() : zone.GetUtcOffset(local));
    }

    private static bool TryTime(string? text, out TimeOnly time) => TimeOnly.TryParseExact(text?.Trim(), ["HH:mm", "H:mm"], CultureInfo.InvariantCulture, DateTimeStyles.None, out time);

    private static bool TryZone(string? id, out TimeZoneInfo zone)
    {
        zone = TimeZoneInfo.Utc;
        return !string.IsNullOrWhiteSpace(id) && TimeZoneInfo.TryFindSystemTimeZoneById(id.Trim(), out zone!);
    }
}
