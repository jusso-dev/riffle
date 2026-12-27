using System.Buffers;
using System.Collections.Concurrent;

namespace Riffle.Classifiers;

/// <summary>
/// Looks for words in a whole file, in capitals or not. Riffle runs without language data, and there
/// <c>Contains(..., OrdinalIgnoreCase)</c> goes letter by letter. With some 200 words to look for in every
/// file, that took nine tenths of the time of a scan. This compares many letters at once.
/// </summary>
internal static class QuickSearch
{
    private static readonly ConcurrentDictionary<string, SearchValues<string>> Words = new(StringComparer.Ordinal);

    /// <summary>Whether a word is anywhere in the text, whatever its capitals.</summary>
    public static bool Holds(this string text, string word) => text.AsSpan().ContainsAny(For(word));

    /// <summary>Where a word is next in the text, whatever its capitals, or -1.</summary>
    public static int Find(this string text, string word, int from = 0)
    {
        var at = text.AsSpan(from).IndexOfAny(For(word));
        return at < 0 ? -1 : from + at;
    }

    private static SearchValues<string> For(string word) => Words.GetOrAdd(word, static w => SearchValues.Create([w], StringComparison.OrdinalIgnoreCase));
}
