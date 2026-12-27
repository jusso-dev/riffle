using System.Buffers;
using System.Security.Cryptography;
using System.Text;

namespace Riffle.Core.Security;

public static class SecurityHelpers
{
    private static readonly SearchValues<char> CsvQuoteChars = SearchValues.Create("\",\r\n");
    /// <summary>
    /// Mask a matched secret or sensitive identifier so plaintext values are
    /// never persisted, logged, or exported.
    /// </summary>
    public static string MaskSensitiveValue(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return "[REDACTED]";
        }

        var trimmed = raw.Trim();
        if (trimmed.Contains("BEGIN", StringComparison.Ordinal) &&
            trimmed.Contains("PRIVATE KEY", StringComparison.Ordinal))
        {
            return "[REDACTED PRIVATE KEY]";
        }

        if (trimmed.Contains("AccountKey=", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("SharedAccessSignature", StringComparison.OrdinalIgnoreCase))
        {
            return "[REDACTED AZURE CREDENTIAL]";
        }

        if (trimmed.Contains("://", StringComparison.Ordinal) && trimmed.Contains('@', StringComparison.Ordinal) ||
            trimmed.Contains("Password=", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("Pwd=", StringComparison.OrdinalIgnoreCase))
        {
            return "[REDACTED DB CONNECTION STRING]";
        }

        var sb = new StringBuilder(trimmed.Length);
        foreach (var ch in trimmed)
        {
            sb.Append(char.IsControl(ch) ? ' ' : ch);
        }

        var clean = sb.ToString();
        if (clean.Length <= 8)
        {
            return "[REDACTED]";
        }

        if (clean.Length <= 12)
        {
            return $"{clean[..2]}****{clean[^2..]}";
        }

        return $"{clean[..4]}****{clean[^4..]}";
    }

    public static string Sha256Hex(ReadOnlySpan<byte> data)
    {
        Span<byte> hash = stackalloc byte[32];
        SHA256.HashData(data, hash);
        return Convert.ToHexStringLower(hash);
    }

    public static string Sha256Hex(string input) =>
        Sha256Hex(Encoding.UTF8.GetBytes(input));

    /// <summary>Made afresh each time Riffle starts, and never written anywhere.</summary>
    private static readonly byte[] FingerprintKey = RandomNumberGenerator.GetBytes(32);

    /// <summary>
    /// Tells whether two matches are the same value, within one run. An identifier has so few digits
    /// that a plain hash of it can be undone by trying them all, so this uses a key that is never kept.
    /// </summary>
    public static string FingerprintSensitiveValue(string ruleId, string normalisedValue) =>
        Convert.ToHexStringLower(HMACSHA256.HashData(FingerprintKey, Encoding.UTF8.GetBytes($"{ruleId}:{normalisedValue}")))[..16];

    public static string BuildFindingFingerprint(
        string connectorType,
        string canonicalUri,
        string category,
        string primaryRule) =>
        Sha256Hex($"riffle-finding:v1:{connectorType}:{canonicalUri}:{category}:{primaryRule}")[..24];

    public static bool ConstantTimeEquals(string a, string b)
    {
        var aBytes = Encoding.UTF8.GetBytes(a);
        var bBytes = Encoding.UTF8.GetBytes(b);
        return CryptographicOperations.FixedTimeEquals(aBytes, bBytes);
    }

    public static string EscapeHtml(string value)
    {
        if (string.IsNullOrEmpty(value)) return string.Empty;
        return value
            .Replace("&", "&amp;", StringComparison.Ordinal)
            .Replace("<", "&lt;", StringComparison.Ordinal)
            .Replace(">", "&gt;", StringComparison.Ordinal)
            .Replace("\"", "&quot;", StringComparison.Ordinal)
            .Replace("'", "&#39;", StringComparison.Ordinal);
    }

    /// <summary>
    /// Neutralise spreadsheet formula injection when exporting CSV files.
    /// </summary>
    public static string NeutralizeSpreadsheetFormula(string text)
    {
        if (string.IsNullOrEmpty(text)) return string.Empty;
        return text[0] is '=' or '+' or '-' or '@' or '\t' or '\r'
            ? $"'{text}"
            : text;
    }

    public static string EscapeCsvCell(string? value)
    {
        var safe = NeutralizeSpreadsheetFormula(value ?? string.Empty);
        if (!safe.AsSpan().ContainsAny(CsvQuoteChars))
        {
            return safe;
        }

        return $"\"{safe.Replace("\"", "\"\"", StringComparison.Ordinal)}\"";
    }

    public static string FormatCsv(
        IReadOnlyList<string> headers,
        IEnumerable<IReadOnlyList<string?>> rows)
    {
        var sb = new StringBuilder();
        sb.Append(string.Join(',', headers.Select(EscapeCsvCell)));
        foreach (var row in rows)
        {
            sb.Append('\n');
            sb.Append(string.Join(',', row.Select(EscapeCsvCell)));
        }

        return sb.ToString();
    }
}
