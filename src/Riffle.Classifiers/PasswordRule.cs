using System.Text.RegularExpressions;
using Riffle.Core.Models;
using Riffle.Core.Security;

namespace Riffle.Classifiers;

/// <summary>
/// Finds a password or a key written beside the word for it: in settings, a table, a command or a note. The word alone says
/// little, because code and manuals are full of it, so what follows also has to look like a password and
/// not like a variable, a piece of code, a hash, or an instruction.
/// </summary>
internal static partial class PasswordRule
{
    private const int Shortest = 8;

    public static void Scan(string text, string source, List<ClassifierHit> hits)
    {
        // Settings and tables have been taken apart already, so a value in them is a value even without quotes.
        var isData = source.EndsWith("structured:kv", StringComparison.Ordinal) || source.EndsWith("csv:rows", StringComparison.Ordinal);
        foreach (Match m in AssignedRegex().Matches(text))
        {
            var isQuoted = m.Groups["quoted"].Success;
            var value = m.Groups[isQuoted ? "quoted" : "bare"];
            if (NotAPasswordKeyRegex().IsMatch(NameBefore(text, m.Index))) continue;
            if (text.AsSpan(0, m.Index).EndsWith("/etc/")) continue; // The name of a file.
            var password = isQuoted ? value.Value : isData ? value.Value : value.Value.TrimEnd(',', ';', '.', ')');
            if (LooksLikeOne(password, isQuoted || isData)) Add(password, value.Index, "high");
        }

        foreach (Match m in SpokenRegex().Matches(text))
        {
            var value = m.Groups["bare"];
            var password = value.Value.TrimEnd(',', ';', '.', ')', '!', '?');
            if (LooksLikeOne(password, isQuoted: false)) Add(password, value.Index, "medium");
        }

        foreach (Match m in CommandRegex().Matches(text))
        {
            var value = m.Groups["bare"];
            if (LooksLikeOne(value.Value, isQuoted: false)) Add(value.Value, value.Index, "high");
        }

        foreach (Match m in KeyRegex().Matches(text))
        {
            var value = m.Groups["value"].Value;
            if (PublicKeyRegex().IsMatch(NameBefore(text, m.Index)) || PublicValueRegex().IsMatch(value) || AustralianChecksums.IsLikelyPlaceholderSecret(value)) continue;
            if (!value.Any(char.IsAsciiDigit) || !value.Any(char.IsAsciiLetter) || AustralianChecksums.ShannonEntropy(value) < 3.2) continue;

            // A rule that knows the product has already said more than this can.
            var (start, end) = (m.Groups["value"].Index, m.Groups["value"].Index + value.Length);
            if (hits.Any(h => h.SourceSegment == source && h.Category == "secret" && h.OffsetStart < end && h.OffsetEnd > start)) continue;
            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.SecretSaasApiToken,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                Category: "secret",
                Severity: Severities.High,
                Confidence: "medium",
                MaskedValue: SecurityHelpers.MaskSensitiveValue(value),
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, value),
                ChecksumVerified: false,
                ContextMatched: true,
                Jurisdiction: null,
                SourceSegment: source,
                OffsetStart: start,
                OffsetEnd: end));
        }

        void Add(string password, int start, string confidence) => hits.Add(new ClassifierHit(
            RuleId: ClassifierRuleIds.SecretPassword,
            RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretPassword),
            Category: "secret",
            Severity: Severities.High,
            Confidence: confidence,
            MaskedValue: "[REDACTED PASSWORD]",
            ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretPassword, password),
            ChecksumVerified: false,
            ContextMatched: true,
            Jurisdiction: null,
            SourceSegment: source,
            OffsetStart: start,
            OffsetEnd: start + password.Length));
    }

    /// <summary>
    /// What comes before the word on the same line, such as "min_" in "min_password". Matching it as part of
    /// the pattern would try every position in the file, which takes most of the time of a whole scan.
    /// </summary>
    private static ReadOnlySpan<char> NameBefore(string text, int at)
    {
        var start = at;
        while (start > 0 && at - start < 48 && (char.IsAsciiLetterOrDigit(text[start - 1]) || text[start - 1] is '_' or '-' or '.' or ' ' or '[' or ']')) start--;
        return text.AsSpan(start, at - start);
    }

    internal static bool LooksLikeOne(string value, bool isQuoted)
    {
        if (value.Length is < Shortest or > 128 || value.Any(char.IsWhiteSpace)) return false;
        if (AustralianChecksums.IsLikelyPlaceholderSecret(value) || ReferenceRegex().IsMatch(value) || HashOrDateRegex().IsMatch(value)) return false;

        // Outside quotes, brackets mean code, such as getpass() or args[1].
        if (!isQuoted && value.AsSpan().IndexOfAny("(){}[]<>") >= 0) return false;

        // Words joined by dots, dashes or underscores are names of things. A password has something else in it.
        var hasLetter = value.Any(char.IsAsciiLetter);
        var hasDigit = value.Any(char.IsAsciiDigit);
        var hasSymbol = value.Any(static c => char.IsAscii(c) && !char.IsAsciiLetterOrDigit(c) && c is not ('_' or '-' or '.' or '/' or ':'));
        return hasLetter && (hasDigit || hasSymbol) && !MemberRegex().IsMatch(value);
    }

    [GeneratedRegex(
        """(?:password|passwd|passphrase|pwd)["'`]?\s*(?:=>|:=|[:=])\s*(?:@?"(?<quoted>[^"\r\n]{1,160})"|'(?<quoted>[^'\r\n]{1,160})'|`(?<quoted>[^`\r\n]{1,160})`|(?<bare>[^\s"'`]{1,160}))""",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AssignedRegex();

    /// <summary>"The wifi password is Tr0ub4dor".</summary>
    [GeneratedRegex("""\b(?:password|passphrase|pwd)\s+(?:is|was|to|set\s+to)\s*:?\s*["'`]?(?<bare>[^\s"'`]{1,160})""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SpokenRegex();

    /// <summary>A password typed into a command, which stays in scripts and shell histories.</summary>
    [GeneratedRegex("""(?:\s--pass(?:word)?\s+|\bsshpass\s+-p\s*|\bcurl\b[^\r\n]{0,200}?\s(?:-u|--user)\s+["']?[^\s:"'$]{1,64}:|\bmysql(?:dump|admin)?\b[^\r\n]{0,200}?\s-p(?=\S)|\s/user:\S{1,64}\s+)["']?(?<bare>[^\s"']{1,160})""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CommandRegex();

    /// <summary>A key for a product Riffle has no rule for.</summary>
    [GeneratedRegex("""(?:(?:api|secret|app|access|auth|refresh|shared|signing|webhook)[_\-. ]?(?:key|secret|token)|client[_\-. ]?(?:secret|token))["'`]?\s*(?:=>|:=|[:=])\s*["'`]?(?<value>[A-Za-z0-9+/_\-=.~]{20,200})(?![A-Za-z0-9+/_\-=.~(\[])""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex KeyRegex();

    [GeneratedRegex("(?:public|publishable|site|captcha|cache|sort|foreign|primary|partition)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PublicKeyRegex();

    /// <summary>Keys meant to be public or for testing, names made of words, and paths in a program.</summary>
    [GeneratedRegex(@"^(?:(?:sk|rk|pk)_test_|pk_live_|[a-z]+(?:[_\-.][a-z]+)*[_\-.]?\d{0,4}$|[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+$)|1234567890|0123456789|(?i:abcdefgh)", RegexOptions.CultureInvariant)]
    private static partial Regex PublicValueRegex();

    /// <summary>Settings about passwords that do not hold one.</summary>
    [GeneratedRegex("(?<![A-Za-z])(?:hash(?:ed)?|encrypted|cipher|salt|reset|forgot|confirm|policy|expir|min|max|length|hint|prompt|label|placeholder|show|hide|toggle|no|without)[_\\-. ]*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NotAPasswordKeyRegex();

    /// <summary>Something that stands for a password kept elsewhere, an address, or a path.</summary>
    [GeneratedRegex("""^(?:[$%*!@#]\{?[A-Za-z_(]|\$|%|\*|<|\{|\\|\.{0,2}/|~/|[A-Za-z]:\\|ENC[\[(]|vault:|secret:|secretref|op://|arn:|ref\+|env[.:]|(?:process|os|var|local|module|data|config|settings|secrets|self|this|options|params|request|req|user|form|props|state|args)\.)|://|\$\{|\{\{|%\(""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ReferenceRegex();

    [GeneratedRegex(@"^(?:[0-9a-f]{32,}|\d{1,4}[\-/]\d{1,2}[\-/]\d{1,4}.*|\d+(?:\.\d+)*[a-z]{0,7})$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex HashOrDateRegex();

    /// <summary>form.password1 or db_password_2: a name in a program.</summary>
    [GeneratedRegex(@"^(?:[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+|[a-z]+(?:[_\-][a-z0-9]+)+|(?:my|new|old|user|test|the)?_?pass(?:word)?_?\d{0,2})$", RegexOptions.CultureInvariant)]
    private static partial Regex MemberRegex();
}
