using System.Security.Cryptography;
using System.Text;
using Riffle.Core.Security;

namespace Riffle.Connectors;

public sealed record AwsCredentials(
    string AccessKeyId,
    string SecretAccessKey,
    string? SessionToken = null);

/// <summary>
/// Pure .NET Native AOT AWS Signature Version 4 (AWS4-HMAC-SHA256) request signer
/// supporting S3, STS, and IAM read-only REST calls with zero reflection.
/// </summary>
public static class AwsSigV4Signer
{
    private const string EmptyPayloadSha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    public static void SignRequest(
        HttpRequestMessage request,
        AwsCredentials credentials,
        string region,
        string service,
        ReadOnlySpan<byte> payloadBytes = default,
        DateTimeOffset? timestamp = null)
    {
        var now = (timestamp ?? DateTimeOffset.UtcNow).ToUniversalTime();
        var amzDate = now.ToString("yyyyMMdd'T'HHmmss'Z'");
        var dateStamp = now.ToString("yyyyMMdd");

        var uri = request.RequestUri ?? throw new InvalidOperationException("Request URI is required for AWS SigV4 signing.");
        var payloadHash = payloadBytes.IsEmpty ? EmptyPayloadSha256 : SecurityHelpers.Sha256Hex(payloadBytes);

        request.Headers.Remove("x-amz-date");
        request.Headers.Remove("x-amz-content-sha256");
        request.Headers.Remove("x-amz-security-token");
        request.Headers.Remove("Authorization");

        request.Headers.Host = uri.IsDefaultPort ? uri.Host : $"{uri.Host}:{uri.Port}";
        request.Headers.TryAddWithoutValidation("x-amz-date", amzDate);
        request.Headers.TryAddWithoutValidation("x-amz-content-sha256", payloadHash);

        var headersToSign = new SortedDictionary<string, string>(StringComparer.Ordinal)
        {
            ["host"] = request.Headers.Host,
            ["x-amz-content-sha256"] = payloadHash,
            ["x-amz-date"] = amzDate,
        };

        if (!string.IsNullOrWhiteSpace(credentials.SessionToken))
        {
            request.Headers.TryAddWithoutValidation("x-amz-security-token", credentials.SessionToken);
            headersToSign["x-amz-security-token"] = credentials.SessionToken.Trim();
        }

        // AWS rejects a request that carries an x-amz- header the signature does not cover.
        foreach (var header in request.Headers)
        {
            var name = header.Key.ToLowerInvariant();
            if (name.StartsWith("x-amz-", StringComparison.Ordinal))
            {
                headersToSign.TryAdd(name, string.Join(",", header.Value).Trim());
            }
        }

        var canonicalUri = BuildCanonicalUri(uri.AbsolutePath);
        var canonicalQuery = BuildCanonicalQueryString(uri.Query);

        var canonicalHeadersBuilder = new StringBuilder();
        var signedHeadersList = new List<string>(headersToSign.Count);
        foreach (var (key, value) in headersToSign)
        {
            canonicalHeadersBuilder.Append(key).Append(':').Append(value.Trim()).Append('\n');
            signedHeadersList.Add(key);
        }

        var signedHeaders = string.Join(';', signedHeadersList);
        var canonicalRequest = string.Join(
            '\n',
            request.Method.Method.ToUpperInvariant(),
            canonicalUri,
            canonicalQuery,
            canonicalHeadersBuilder.ToString(),
            signedHeaders,
            payloadHash);

        var credentialScope = $"{dateStamp}/{region}/{service}/aws4_request";
        var stringToSign = string.Join(
            '\n',
            "AWS4-HMAC-SHA256",
            amzDate,
            credentialScope,
            SecurityHelpers.Sha256Hex(canonicalRequest));

        var signingKey = DeriveSigningKey(credentials.SecretAccessKey, dateStamp, region, service);
        var signature = Convert.ToHexStringLower(HmacSha256(signingKey, Encoding.UTF8.GetBytes(stringToSign)));

        var authorization =
            $"AWS4-HMAC-SHA256 Credential={credentials.AccessKeyId}/{credentialScope}, SignedHeaders={signedHeaders}, Signature={signature}";
        request.Headers.TryAddWithoutValidation("Authorization", authorization);
    }

    private static string BuildCanonicalUri(string absolutePath)
    {
        if (string.IsNullOrEmpty(absolutePath)) return "/";
        var segments = absolutePath.Split('/');
        for (var i = 0; i < segments.Length; i++)
        {
            segments[i] = AwsUriEncode(Uri.UnescapeDataString(segments[i]));
        }

        return string.Join('/', segments);
    }

    private static string BuildCanonicalQueryString(string rawQuery)
    {
        if (string.IsNullOrEmpty(rawQuery) || rawQuery == "?") return string.Empty;

        var trimmed = rawQuery.StartsWith('?') ? rawQuery[1..] : rawQuery;
        var pairs = new List<(string Key, string Value)>();
        foreach (var part in trimmed.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = part.IndexOf('=');
            var rawKey = eq >= 0 ? part[..eq] : part;
            var rawVal = eq >= 0 ? part[(eq + 1)..] : string.Empty;
            pairs.Add((AwsUriEncode(Uri.UnescapeDataString(rawKey)), AwsUriEncode(Uri.UnescapeDataString(rawVal))));
        }

        pairs.Sort(static (a, b) =>
        {
            var cmp = string.CompareOrdinal(a.Key, b.Key);
            return cmp != 0 ? cmp : string.CompareOrdinal(a.Value, b.Value);
        });

        return string.Join('&', pairs.Select(static p => $"{p.Key}={p.Value}"));
    }

    private static string AwsUriEncode(string value)
    {
        var sb = new StringBuilder(value.Length);
        foreach (var b in Encoding.UTF8.GetBytes(value))
        {
            if ((b >= 'A' && b <= 'Z') ||
                (b >= 'a' && b <= 'z') ||
                (b >= '0' && b <= '9') ||
                b is (byte)'_' or (byte)'-' or (byte)'~' or (byte)'.')
            {
                sb.Append((char)b);
            }
            else
            {
                sb.Append('%').Append(b.ToString("X2"));
            }
        }

        return sb.ToString();
    }

    private static byte[] DeriveSigningKey(string secretKey, string dateStamp, string region, string service)
    {
        var kSecret = Encoding.UTF8.GetBytes($"AWS4{secretKey}");
        var kDate = HmacSha256(kSecret, Encoding.UTF8.GetBytes(dateStamp));
        var kRegion = HmacSha256(kDate, Encoding.UTF8.GetBytes(region));
        var kService = HmacSha256(kRegion, Encoding.UTF8.GetBytes(service));
        return HmacSha256(kService, Encoding.UTF8.GetBytes("aws4_request"));
    }

    private static byte[] HmacSha256(byte[] key, byte[] data)
    {
        using var hmac = new HMACSHA256(key);
        return hmac.ComputeHash(data);
    }
}
