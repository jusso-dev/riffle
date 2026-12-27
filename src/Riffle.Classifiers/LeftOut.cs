using System.Text;

namespace Riffle.Classifiers;

/// <summary>
/// Finds what a format reader did not pass on, such as a comment, a script or an attribute. A reader keeps the
/// parts it knows, and Riffle must not call a file clean because of a part that nobody looked at.
/// </summary>
internal static class LeftOut
{
    /// <summary>A shorter word turns up by chance, so it counts as passed on only beside the same neighbour.</summary>
    private const int LongEnough = 4;

    /// <summary>How many words to keep in front, because they say what a value is. A number does not.</summary>
    private const int WordsBefore = 3;

    private const int ShortestPiece = 6;

    public static string Find(string original, IEnumerable<ExtractedSegment> kept)
    {
        var words = new HashSet<ulong>();
        var pairs = new HashSet<ulong>();
        foreach (var segment in kept)
        {
            var before = 0UL;
            var isBeforeShort = false;
            for (var at = 0; Next(segment.Text, ref at, out var start);)
            {
                var word = Hash(segment.Text.AsSpan(start, at - start));
                var isShort = at - start < LongEnough;
                if (!isShort) words.Add(word);
                if (isShort || isBeforeShort) pairs.Add(Pair(before, word));
                (before, isBeforeShort) = (word, isShort);
            }
        }

        var found = new StringBuilder();
        var line = new List<(int Start, int End, ulong Hash)>();
        var lineStart = 0;
        while (lineStart < original.Length)
        {
            var lineEnd = original.IndexOf('\n', lineStart);
            if (lineEnd < 0) lineEnd = original.Length;
            line.Clear();
            for (var at = lineStart; at < lineEnd && Next(original, ref at, out var start) && start < lineEnd;) line.Add((start, at, Hash(original.AsSpan(start, at - start))));
            AddPieces(lineStart, lineEnd);
            lineStart = lineEnd + 1;
        }

        return found.ToString();

        void AddPieces(int from, int to)
        {
            for (var i = 0; i < line.Count; i++)
            {
                if (WasKept(i)) continue;
                var last = i;
                var length = line[i].End - line[i].Start;
                while (last + 1 < line.Count && !WasKept(last + 1))
                {
                    last++;
                    length += line[last].End - line[last].Start;
                }

                if (length >= ShortestPiece)
                {
                    var first = i;
                    while (first > 0 && i - first < WordsBefore && !original.AsSpan(line[first - 1].Start, line[first - 1].End - line[first - 1].Start).ContainsAnyInRange('0', '9')) first--;
                    var start = line[first].Start;
                    var end = line[last].End;
                    while (start > from && !char.IsWhiteSpace(original[start - 1]) && !char.IsLetterOrDigit(original[start - 1])) start--;
                    while (end < to && !char.IsWhiteSpace(original[end]) && !char.IsLetterOrDigit(original[end])) end++;
                    found.Append(original, start, end - start).Append('\n');
                }

                i = last;
            }
        }

        bool WasKept(int i)
        {
            var (start, end, hash) = line[i];
            return end - start >= LongEnough
                ? words.Contains(hash)
                : (i > 0 && pairs.Contains(Pair(line[i - 1].Hash, hash))) ||
                (i + 1 < line.Count && pairs.Contains(Pair(hash, line[i + 1].Hash)));
        }
    }

    /// <summary>Moves to the next run of letters and digits.</summary>
    private static bool Next(string text, ref int at, out int start)
    {
        while (at < text.Length && !char.IsLetterOrDigit(text[at])) at++;
        start = at;
        while (at < text.Length && char.IsLetterOrDigit(text[at])) at++;
        return at > start;
    }

    // FNV-1a. It gives the same answer every time Riffle runs, which the hashes built into .NET do not.
    private static ulong Hash(ReadOnlySpan<char> word)
    {
        var hash = 14695981039346656037UL;
        foreach (var c in word) hash = (hash ^ c) * 1099511628211UL;
        return hash;
    }

    private static ulong Pair(ulong first, ulong second) => (((first << 7) | (first >> 57)) ^ second) * 1099511628211UL;
}
