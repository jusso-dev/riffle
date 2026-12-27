namespace Riffle.Connectors;

internal static class WildcardPattern
{
    /// <summary>
    /// Matches the pattern syntax cloud access policies use, where * is any run of characters and,
    /// if enabled, ? is any single character. Runs in time proportional to the input.
    /// </summary>
    public static bool Matches(string pattern, string text, bool ignoreCase = false, bool singleCharacter = true)
    {
        bool Same(char a, char b) => ignoreCase ? char.ToLowerInvariant(a) == char.ToLowerInvariant(b) : a == b;

        int p = 0, t = 0, star = -1, resume = 0;
        while (t < text.Length)
        {
            if (p < pattern.Length && pattern[p] == '*')
            {
                star = p++;
                resume = t;
            }
            else if (p < pattern.Length && ((singleCharacter && pattern[p] == '?') || Same(pattern[p], text[t])))
            {
                p++;
                t++;
            }
            else if (star >= 0)
            {
                p = star + 1;
                t = ++resume;
            }
            else
            {
                return false;
            }
        }

        while (p < pattern.Length && pattern[p] == '*') p++;
        return p == pattern.Length;
    }
}
