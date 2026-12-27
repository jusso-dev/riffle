using System.Collections.Frozen;
using System.Text.Json;

namespace Riffle.Core;

/// <summary>
/// What everything is called. The names are in one file, names.json, which the console reads too, so a
/// report, a search and a screen always use the same words.
/// </summary>
public static class Names
{
    private static readonly FrozenDictionary<string, FrozenDictionary<string, string>> All = Load();

    public static string Connector(string type) => Of("connectors", type);

    /// <summary>A kind of sensitive data. A rule of the customer's own is known by its ID.</summary>
    public static string Data(string ruleId) => All["data"].GetValueOrDefault(ruleId, ruleId);

    public static string Exposure(string type) => Of("exposures", type);

    public static string Shadow(string type) => Of("shadow", type);

    /// <summary>Where something is held. A cloud region with no name here is known by its code.</summary>
    public static string Place(string? region) => string.IsNullOrWhiteSpace(region) ? All["places"]["unknown"] : All["places"].GetValueOrDefault(region, region);

    /// <summary>A kind of identity, such as a group.</summary>
    public static string Person(string type) => Of("people", type);

    /// <summary>How access was given.</summary>
    public static string Access(string mechanism) => Of("access", mechanism);

    public static string FindingStatus(string status) => Of("findingStatuses", status);

    /// <summary>How an item's label compares with what is in it.</summary>
    public static string LabelProblem(string status) => Of("labels", status);

    public static string BreachRisk(string tier) => Of("breach", tier);

    /// <summary>The result of checking an obligation.</summary>
    public static string Assurance(string status) => Of("assurance", status);

    public static string AuditAction(string action) => Of("audit", action);

    /// <summary>A list for the middle of a sentence: "public bucket, not encrypted".</summary>
    public static string Join(IEnumerable<string> names) => string.Join(", ", names.Select(static n => char.ToLowerInvariant(n[0]) + n[1..]));

    internal static IReadOnlyCollection<string> Codes(string kind) => All[kind].Keys;

    private static string Of(string kind, string code) => All[kind].GetValueOrDefault(code) ?? Words.Sentence(code);

    private static FrozenDictionary<string, FrozenDictionary<string, string>> Load()
    {
        using var file = typeof(Names).Assembly.GetManifestResourceStream("names.json")!;
        using var json = JsonDocument.Parse(file);
        return json.RootElement.EnumerateObject().ToFrozenDictionary(
            static kind => kind.Name,
            static kind => kind.Value.EnumerateObject().ToFrozenDictionary(static n => n.Name, static n => n.Value.GetString()!, StringComparer.Ordinal),
            StringComparer.Ordinal);
    }
}
