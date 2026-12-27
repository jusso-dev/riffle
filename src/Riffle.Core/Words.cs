using System.Globalization;
using System.Text.Json;

namespace Riffle.Core;

/// <summary>Small helpers for sentences that people read.</summary>
public static class Words
{
    /// <summary>"1 source" or "2 sources". Give the plural when it is not made by adding an s.</summary>
    public static string Count(long number, string one, string? many = null) =>
        $"{number.ToString("N0", CultureInfo.InvariantCulture)} {(number == 1 ? one : many ?? $"{one}s")}";

    /// <summary>"26 December 2026, 4:39 pm (UTC+11:00)" in the server's own time zone, or the text as it was when it is not a date.</summary>
    public static string Moment(string? timestamp, TimeZoneInfo? zone = null)
    {
        if (!DateTimeOffset.TryParse(timestamp, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var at)) return timestamp ?? "Not known";
        at = TimeZoneInfo.ConvertTime(at, zone ?? TimeZoneInfo.Local);
        var offset = at.Offset == TimeSpan.Zero ? "UTC" : $"UTC{at.ToString("zzz", CultureInfo.InvariantCulture)}";
        return $"{at.ToString("d MMMM yyyy, h:mm", CultureInfo.InvariantCulture)} {(at.Hour < 12 ? "am" : "pm")} ({offset})";
    }

    /// <summary>"26 December 2026", or the text as it was when it is not a date.</summary>
    public static string Day(string? timestamp) =>
        DateTimeOffset.TryParse(timestamp, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var at)
            ? at.ToUniversalTime().ToString("d MMMM yyyy", CultureInfo.InvariantCulture)
            : timestamp ?? "Not known";

    /// <summary>"2026-12-26 05:39", which a spreadsheet reads as a time. It is in UTC, so say so in the heading.</summary>
    public static string Cell(string? timestamp) =>
        DateTimeOffset.TryParse(timestamp, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var at)
            ? at.ToUniversalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)
            : timestamp ?? string.Empty;

    /// <summary>"one", "one and two", or "one, two and three".</summary>
    public static string Join(IReadOnlyList<string> parts) => parts.Count < 2 ? string.Concat(parts) : $"{string.Join(", ", parts.Take(parts.Count - 1))} and {parts[^1]}";

    /// <summary>"in_review" as "In review".</summary>
    public static string Sentence(string code)
    {
        var words = code.Replace('-', ' ').Replace('_', ' ').Replace('.', ' ').Trim();
        return words.Length == 0 ? words : $"{char.ToUpperInvariant(words[0])}{words[1..]}";
    }

    /// <summary>
    /// Where a file stops being valid JSON. The exception's own message quotes the text it stopped at,
    /// which could be a password.
    /// </summary>
    public static string JsonProblem(JsonException problem) => problem.LineNumber is { } line
        ? $"It stops making sense at line {line + 1}, character {(problem.BytePositionInLine ?? 0) + 1}{(problem.Path is { Length: > 1 } path ? $", in {path}" : string.Empty)}."
        : "It is not valid JSON.";
}
