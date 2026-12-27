using System.Text;
using System.Text.RegularExpressions;
using Riffle.Core.Models;

namespace Riffle.Engine;

/// <summary>
/// Spots a sign-in page sent in place of a file, which some servers do when a session ends part way through a
/// scan. It arrives as a success, so the file would otherwise be reported as holding nothing sensitive.
/// </summary>
internal static partial class SignInPage
{
    private const int Beginning = 64 * 1024;

    public static bool IsInPlaceOf(DiscoveredAsset asset, ReadOnlySpan<byte> content)
    {
        var ending = Path.GetExtension(asset.Name);
        if (asset.MimeType.Contains("html", StringComparison.OrdinalIgnoreCase) || PageEnding().IsMatch(ending)) return false;
        var start = Encoding.UTF8.GetString(content[..Math.Min(content.Length, Beginning)]).TrimStart('\uFEFF', ' ', '\t', '\r', '\n');
        return PageStart().IsMatch(start) && (PasswordField().IsMatch(start) || SignInTitle().IsMatch(start));
    }

    [GeneratedRegex(@"\A\.(?:html?|xhtml|mhtml?|php|aspx?|jspx?|cshtml|razor|vue|svelte|ejs|hbs|erb|twig|tmpl|tpl|j2|liquid|md)\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PageEnding();

    [GeneratedRegex(@"\A(?:<!--.{0,2000}?-->\s*)?(?:<!doctype html|<html)\b", RegexOptions.IgnoreCase | RegexOptions.Singleline | RegexOptions.CultureInvariant)]
    private static partial Regex PageStart();

    [GeneratedRegex(@"<input\b[^>]{0,500}\btype\s*=\s*[""']?password", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PasswordField();

    [GeneratedRegex(@"<title>[^<]{0,200}\b(?:sign[ -]?in|log[ -]?in|log[ -]?on|authenticat\w*|session (?:has )?(?:expired|timed out))\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SignInTitle();
}
