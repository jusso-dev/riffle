using System.Buffers.Text;
using System.Text;
using System.Text.Json;

namespace Riffle.Classifiers;

/// <summary>
/// Real mathematical checksum and structural validators for Australian sensitive identifiers and secrets.
/// </summary>
public static class AustralianChecksums
{
    private static readonly int[] TfnWeights = [1, 4, 3, 7, 5, 8, 6, 9, 10];
    private static readonly int[] MedicareWeights = [1, 3, 7, 9, 1, 3, 7, 9];
    private static readonly int[] AbnWeights = [10, 1, 3, 5, 7, 9, 11, 13, 15, 17, 19];
    private static readonly int[] AcnWeights = [8, 7, 6, 5, 4, 3, 2, 1];

    // Valid AusPayNet 2-digit BSB bank identifier prefixes
    private static readonly HashSet<string> ValidBsbPrefixes = new(StringComparer.Ordinal)
    {
        "01", "03", "06", "08", "11", "12", "14", "15", "18", "19",
        "24", "30", "31", "32", "33", "34", "48", "51", "61", "62",
        "63", "64", "65", "67", "70", "72", "73", "76", "77", "80",
        "81", "82", "83", "88", "91", "92", "93", "94", "95", "96",
    };

    public static string DigitsOnly(ReadOnlySpan<char> input)
    {
        var sb = new StringBuilder(input.Length);
        foreach (var ch in input)
        {
            if (ch is >= '0' and <= '9')
            {
                sb.Append(ch);
            }
        }

        return sb.ToString();
    }

    public static bool IsAllSameDigit(ReadOnlySpan<char> digits)
    {
        if (digits.Length == 0) return true;
        var first = digits[0];
        for (var i = 1; i < digits.Length; i++)
        {
            if (digits[i] != first) return false;
        }

        return true;
    }

    private const string StudentIdentifierLetters = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

    /// <summary>
    /// The last of the ten letters and digits of a Unique Student Identifier checks the other nine, with the Luhn
    /// algorithm in base 32.
    /// </summary>
    public static bool IsValidStudentIdentifier(string identifier)
    {
        if (identifier.Length != 10 || identifier.All(c => c == identifier[0])) return false;
        var sum = 0;
        for (var i = 0; i < identifier.Length; i++)
        {
            var value = StudentIdentifierLetters.IndexOf(identifier[^(i + 1)], StringComparison.Ordinal);
            if (value < 0) return false;
            var counted = i % 2 == 0 ? value : value * 2;
            sum += (counted / 32) + (counted % 32);
        }

        return sum % 32 == 0;
    }

    /// <summary>
    /// ATO 9-digit Tax File Number (TFN) weighted mod-11 checksum.
    /// </summary>
    public static bool ValidateAuTfn(string raw)
    {
        var digits = DigitsOnly(raw);
        if (digits.Length != 9 || IsAllSameDigit(digits))
        {
            return false;
        }

        var sum = 0;
        for (var i = 0; i < 9; i++)
        {
            sum += (digits[i] - '0') * TfnWeights[i];
        }

        return sum % 11 == 0;
    }

    /// <summary>
    /// Australian Medicare card number checksum (10 digits, or 11 digits including IRN).
    /// First digit must be 2-6; weighted mod-10 of first 8 digits equals the 9th digit;
    /// 10th digit (issue number) is 1-9; optional 11th digit (IRN) is 1-9.
    /// </summary>
    public static bool ValidateAuMedicare(string raw)
    {
        var digits = DigitsOnly(raw);
        if (digits.Length is not (10 or 11))
        {
            return false;
        }

        var first = digits[0] - '0';
        if (first is < 2 or > 6)
        {
            return false;
        }

        var issue = digits[9] - '0';
        if (issue is < 1 or > 9)
        {
            return false;
        }

        if (digits.Length == 11)
        {
            var irn = digits[10] - '0';
            if (irn is < 1 or > 9)
            {
                return false;
            }
        }

        var sum = 0;
        for (var i = 0; i < 8; i++)
        {
            sum += (digits[i] - '0') * MedicareWeights[i];
        }

        return sum % 10 == (digits[8] - '0');
    }

    /// <summary>
    /// ATO 11-digit Australian Business Number (ABN) weighted mod-89 checksum.
    /// </summary>
    public static bool ValidateAuAbn(string raw)
    {
        var digits = DigitsOnly(raw);
        if (digits.Length != 11 || digits[0] == '0' || IsAllSameDigit(digits))
        {
            return false;
        }

        var sum = ((digits[0] - '0') - 1) * AbnWeights[0];
        for (var i = 1; i < 11; i++)
        {
            sum += (digits[i] - '0') * AbnWeights[i];
        }

        return sum % 89 == 0;
    }

    /// <summary>
    /// ASIC 9-digit Australian Company Number (ACN) weighted mod-10 checksum.
    /// </summary>
    public static bool ValidateAuAcn(string raw)
    {
        var digits = DigitsOnly(raw);
        if (digits.Length != 9 || IsAllSameDigit(digits))
        {
            return false;
        }

        var sum = 0;
        for (var i = 0; i < 8; i++)
        {
            sum += (digits[i] - '0') * AcnWeights[i];
        }

        var expected = (10 - (sum % 10)) % 10;
        return expected == (digits[8] - '0');
    }

    /// <summary>
    /// ISO/IEC 7812 Luhn mod-10 payment card checksum (13 to 19 digits).
    /// </summary>
    public static bool ValidateLuhn(string raw)
    {
        var digits = DigitsOnly(raw);
        if (digits.Length is < 13 or > 19 || IsAllSameDigit(digits))
        {
            return false;
        }

        var sum = 0;
        var shouldDouble = false;
        for (var i = digits.Length - 1; i >= 0; i--)
        {
            var digit = digits[i] - '0';
            if (shouldDouble)
            {
                digit *= 2;
                if (digit > 9) digit -= 9;
            }

            sum += digit;
            shouldDouble = !shouldDouble;
        }

        return sum % 10 == 0;
    }

    /// <summary>
    /// Known major payment card BIN prefix check (Visa, Mastercard, Amex, Diners, JCB).
    /// </summary>
    public static bool HasKnownPaymentCardPrefix(string digits)
    {
        if (digits.Length == 16 && digits[0] == '4') return true;
        if (digits.Length == 16 && digits.Length >= 2)
        {
            var two = int.Parse(digits.AsSpan(0, 2));
            if (two is >= 51 and <= 55) return true;
            if (digits.Length >= 4)
            {
                var four = int.Parse(digits.AsSpan(0, 4));
                if (four is >= 2221 and <= 2720) return true;
            }
        }

        if (digits.Length == 15 && (digits.StartsWith("34", StringComparison.Ordinal) || digits.StartsWith("37", StringComparison.Ordinal)))
        {
            return true;
        }

        return false;
    }

    /// <summary>
    /// Australian Digital Health Agency Individual Healthcare Identifier (IHI):
    /// 16 digits beginning with 800360 and passing ISO/IEC 7812 Luhn validation.
    /// </summary>
    public static bool ValidateAuIhi(string raw)
    {
        var digits = DigitsOnly(raw);
        return digits.Length == 16 &&
               digits.StartsWith("800360", StringComparison.Ordinal) &&
               ValidateLuhn(digits);
    }

    /// <summary>
    /// Australian Digital Health Agency Healthcare Provider Identifier (HPI-I / HPI-O):
    /// 16 digits beginning with 800361 (Individual) or 800362 (Organisation) and passing Luhn validation.
    /// </summary>
    public static bool ValidateAuHpi(string raw)
    {
        var digits = DigitsOnly(raw);
        return digits.Length == 16 &&
               (digits.StartsWith("800361", StringComparison.Ordinal) ||
                digits.StartsWith("800362", StringComparison.Ordinal)) &&
               ValidateLuhn(digits);
    }

    private static readonly int[] MedicareProviderWeights = [3, 5, 8, 4, 2, 1];
    private const string MedicareProviderLocationChars = "0123456789ABCDEFGHJKLMNPQRTUVWXY";
    private const string MedicareProviderCheckChars = "YXWTLKJHFBA";

    /// <summary>
    /// Official Services Australia Medicare Provider Number check-letter validation:
    /// 5 or 6 digit provider stem + 1 practice location character (PLV 0..31) + 1 check letter
    /// derived from (sum(stem[i] * weights[i]) + 6 * PLV) % 11 indexed into "YXWTLKJHFBA".
    /// </summary>
    public static bool ValidateAuMedicareProviderNumber(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return false;
        var clean = raw.Trim().ToUpperInvariant();
        if (clean.Length is not (7 or 8)) return false;

        var stem = clean.Length == 7 ? "0" + clean[..5] : clean[..6];
        foreach (var ch in stem)
        {
            if (ch is < '0' or > '9') return false;
        }

        if (IsAllSameDigit(stem)) return false;

        var plv = MedicareProviderLocationChars.IndexOf(clean[^2]);
        if (plv < 0) return false;

        var sum = 6 * plv;
        for (var i = 0; i < 6; i++)
        {
            sum += (stem[i] - '0') * MedicareProviderWeights[i];
        }

        var expectedCheck = MedicareProviderCheckChars[sum % 11];
        return clean[^1] == expectedCheck;
    }

    private static readonly string[] PlaceholderSecretTokens =
    [
        "changeme",
        "your_password",
        "your-password",
        "password123",
        "example",
        "placeholder",
        "redacted",
        "dummy",
        "sample",
        "replace_me",
        "replace-me",
        "secret_here",
        "<password>",
        "${",
        "{{",
    ];

    public static bool IsLikelyPlaceholderSecret(string value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length < 6) return true;
        var lower = value.Trim().ToLowerInvariant();
        if (IsAllSameDigit(lower)) return true;

        // Check repeated single character (e.g. "xxxxxxxx" or "********")
        var allSameChar = true;
        for (var i = 1; i < lower.Length; i++)
        {
            if (lower[i] != lower[0])
            {
                allSameChar = false;
                break;
            }
        }

        if (allSameChar) return true;

        foreach (var token in PlaceholderSecretTokens)
        {
            if (lower.Contains(token, StringComparison.Ordinal)) return true;
        }

        return false;
    }

    /// <summary>
    /// AusPayNet 6-digit BSB prefix validation.
    /// </summary>
    public static bool ValidateAuBsb(string raw)
    {
        var digits = DigitsOnly(raw);
        if (digits.Length != 6 || IsAllSameDigit(digits))
        {
            return false;
        }

        return ValidBsbPrefixes.Contains(digits[..2]);
    }

    /// <summary>
    /// APRA SuperStream Unique Superannuation Identifier (USI):
    /// either a valid 11-digit ATO ABN + 3-digit product suffix (14 digits)
    /// or the 9-character alphanumeric code ([A-Z]{3}\d{4}AU).
    /// </summary>
    public static bool ValidateAuSuperUsi(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return false;
        var compact = raw.Replace(" ", "", StringComparison.Ordinal).Replace("-", "", StringComparison.Ordinal).ToUpperInvariant();
        if (compact.Length == 14 && compact.All(char.IsAsciiDigit))
        {
            return ValidateAuAbn(compact[..11]);
        }

        return compact.Length == 9 &&
               char.IsAsciiLetterUpper(compact[0]) &&
               char.IsAsciiLetterUpper(compact[1]) &&
               char.IsAsciiLetterUpper(compact[2]) &&
               char.IsAsciiDigit(compact[3]) &&
               char.IsAsciiDigit(compact[4]) &&
               char.IsAsciiDigit(compact[5]) &&
               char.IsAsciiDigit(compact[6]) &&
               compact[7] == 'A' &&
               compact[8] == 'U';
    }

    /// <summary>
    /// Compute Shannon entropy in bits per character for high-entropy secret validation.
    /// </summary>
    public static double ShannonEntropy(string value)
    {
        if (string.IsNullOrEmpty(value)) return 0d;

        var counts = new Dictionary<char, int>();
        foreach (var ch in value)
        {
            counts[ch] = counts.TryGetValue(ch, out var current) ? current + 1 : 1;
        }

        var entropy = 0d;
        double length = value.Length;
        foreach (var count in counts.Values)
        {
            var p = count / length;
            entropy -= p * Math.Log2(p);
        }

        return entropy;
    }

    /// <summary>
    /// Structurally validate a JWT by decoding its base64url header and payload JSON objects.
    /// Uses JsonDocument (100% Native AOT safe, zero reflection).
    /// </summary>
    public static bool IsValidJwtStructure(string token)
    {
        var parts = token.Split('.');
        if (parts.Length != 3) return false;
        if (parts[0].Length < 8 || parts[1].Length < 8 || parts[2].Length < 16) return false;

        try
        {
            var headerBytes = DecodeBase64Url(parts[0]);
            var payloadBytes = DecodeBase64Url(parts[1]);
            if (headerBytes is null || payloadBytes is null) return false;

            using var headerDoc = JsonDocument.Parse(headerBytes);
            using var payloadDoc = JsonDocument.Parse(payloadBytes);

            if (headerDoc.RootElement.ValueKind != JsonValueKind.Object ||
                payloadDoc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            var hasAlgOrTyp = headerDoc.RootElement.TryGetProperty("alg", out _) ||
                              headerDoc.RootElement.TryGetProperty("typ", out _);
            if (!hasAlgOrTyp) return false;

            using var enumerator = payloadDoc.RootElement.EnumerateObject();
            return enumerator.MoveNext();
        }
        catch (JsonException)
        {
            return false;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private static byte[]? DecodeBase64Url(string segment)
    {
        var padded = segment.Replace('-', '+').Replace('_', '/');
        var mod = padded.Length % 4;
        if (mod == 1) return null;
        if (mod == 2) padded += "==";
        else if (mod == 3) padded += "=";

        var utf8 = Encoding.ASCII.GetBytes(padded);
        var buffer = new byte[Base64.GetMaxDecodedFromUtf8Length(utf8.Length)];
        var status = Base64.DecodeFromUtf8(utf8, buffer, out _, out var written);
        if (status != System.Buffers.OperationStatus.Done)
        {
            return null;
        }

        return buffer[..written];
    }

    /// <summary>
    /// True when a spaced number is only part of a longer list, such as "108 109 110 111 112", where any
    /// three neighbours look like one number written in groups.
    /// </summary>
    public static bool IsPartOfAList(string text, int start, int end)
    {
        return IsShortNumber(start - 1, -1) || IsShortNumber(end, 1);

        bool IsShortNumber(int at, int step)
        {
            var gap = 0;
            for (; at >= 0 && at < text.Length && (text[at] is ' ' or ','); at += step) gap++;
            var digits = 0;
            for (; at >= 0 && at < text.Length && char.IsAsciiDigit(text[at]); at += step) digits++;
            var next = at >= 0 && at < text.Length ? text[at] : ' ';
            return gap is 1 or 2 && digits is >= 1 and <= 3 && next is not ('/' or '-' or '.' or ':') && !char.IsLetter(next);
        }
    }

    /// <summary>
    /// Guard against false-positive TFNs sitting inside dense rows of arbitrary 8-10 digit IDs.
    /// </summary>
    public static bool LooksLikeRowOfNumbers(string text, int matchStart, int matchEnd)
    {
        var (lineStart, lineEnd) = Nearby.Line(text, matchStart, matchEnd);
        var line = text.AsSpan(lineStart, lineEnd - lineStart);
        var digitGroups = 0;
        var run = 0;
        foreach (var ch in line)
        {
            if (ch is >= '0' and <= '9')
            {
                run++;
            }
            else
            {
                if (run >= 6) digitGroups++;
                run = 0;
            }
        }

        if (run >= 6) digitGroups++;
        return digitGroups >= 3;
    }
}
