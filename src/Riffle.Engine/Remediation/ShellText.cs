using System.Globalization;
using System.Text;

namespace Riffle.Engine.Remediation;

/// <summary>
/// Puts names from scanned stores into commands. Anyone who can create a file chooses its name, so a
/// name is treated as hostile: it is quoted whole, and never edited, because a changed name would
/// point the command at a different file.
/// </summary>
public static class ShellText
{
    private const string Refused = "<NAME HAS UNPRINTABLE CHARACTERS - FIND IT BY HAND>";

    /// <summary>One literal argument for sh, bash or zsh.</summary>
    public static string Posix(string value) =>
        HasHiddenCharacters(value) ? $"'{Refused}'" : $"'{value.Replace("'", "'\\''", StringComparison.Ordinal)}'";

    /// <summary>One literal argument for PowerShell, which also ends a string at curly quotes.</summary>
    public static string PowerShell(string value)
    {
        if (HasHiddenCharacters(value)) return $"'{Refused}'";
        var quoted = new StringBuilder(value.Length + 2).Append('\'');
        foreach (var c in value)
        {
            if (c is '\'' or '\u2018' or '\u2019' or '\u201A' or '\u201B') quoted.Append(c);
            quoted.Append(c);
        }

        return quoted.Append('\'').ToString();
    }

    /// <summary>A name to show to a person, with characters that could disguise it made visible.</summary>
    public static string Printable(string value)
    {
        if (!HasHiddenCharacters(value)) return value;
        var shown = new StringBuilder(value.Length);
        foreach (var c in value) shown.Append(IsHidden(c) ? $"\\u{(int)c:x4}" : c);
        return shown.ToString();
    }

    /// <summary>Inline code in Markdown, whatever backticks the text holds.</summary>
    public static string MarkdownCode(string value)
    {
        var text = Printable(value);
        var longest = 0;
        for (int i = 0, run = 0; i < text.Length; i++)
        {
            run = text[i] == '`' ? run + 1 : 0;
            longest = Math.Max(longest, run);
        }

        if (longest == 0) return $"`{text}`";
        var fence = new string('`', longest + 1);
        return $"{fence} {text} {fence}";
    }

    private static bool HasHiddenCharacters(string value) => value.Any(IsHidden);

    // Control characters end a line early. Format characters include the ones that reverse text.
    private static bool IsHidden(char c) =>
        char.GetUnicodeCategory(c) is UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator;
}
