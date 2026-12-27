using System.Globalization;
using System.Text.Json;
using System.Xml.Linq;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Resolves AWS credentials in the standard order: environment keys, EKS web identity, ECS or EKS
/// container role, then the EC2 instance role through IMDSv2. Running with an attached role means
/// no long-lived access key has to exist. An optional read-only role is assumed on top.
/// </summary>
internal sealed class AwsCredentialProvider
{
    private const string MetadataBase = "http://169.254.169.254/latest";
    private static readonly TimeSpan SessionLength = TimeSpan.FromHours(1);
    private static readonly TimeSpan MetadataTimeout = TimeSpan.FromSeconds(2);

    private readonly ExpiringCache<AwsCredentials> _cache = new();

    public async Task<AwsCredentials> GetAsync(HttpClient client, SourceSettings settings, string region, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(settings.RoleArn))
        {
            return await GetBaseAsync(client, region, cancellationToken);
        }

        var roleArn = settings.RoleArn.Trim();
        return await _cache.GetAsync(
            $"assume|{roleArn}|{settings.ExternalId}|{region}|{Env("AWS_ACCESS_KEY_ID")}",
            async () => await AssumeRoleAsync(client, await GetBaseAsync(client, region, cancellationToken), roleArn, settings.ExternalId, region, cancellationToken),
            cancellationToken);
    }

    private async Task<AwsCredentials> GetBaseAsync(HttpClient client, string region, CancellationToken ct)
    {
        if (Env("AWS_ACCESS_KEY_ID") is { } accessKey && Env("AWS_SECRET_ACCESS_KEY") is { } secretKey)
        {
            return new AwsCredentials(accessKey, secretKey, Env("AWS_SESSION_TOKEN"));
        }

        if (Env("AWS_WEB_IDENTITY_TOKEN_FILE") is { } tokenFile && Env("AWS_ROLE_ARN") is { } webRole)
        {
            return await _cache.GetAsync($"web|{webRole}", () => AssumeWithWebIdentityAsync(client, tokenFile, webRole, region, ct), ct);
        }

        if (ContainerCredentialsUri() is { } containerUri)
        {
            return await _cache.GetAsync($"container|{containerUri}", () => ReadContainerRoleAsync(client, containerUri, ct), ct);
        }

        if (!string.Equals(Env("AWS_EC2_METADATA_DISABLED"), "true", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                return await _cache.GetAsync("instance", () => ReadInstanceRoleAsync(client, ct), ct);
            }
            catch (Exception ex) when (!ct.IsCancellationRequested && ex is HttpRequestException or OperationCanceledException or JsonException or InvalidOperationException)
            {
                // Not running on EC2, or no role is attached. The message below covers both.
            }
        }

        throw new InvalidOperationException(
            "No AWS credentials were found. Run Riffle with an attached IAM role (EC2 instance profile, ECS task role, or EKS service account), or set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY.");
    }

    private static async Task<(AwsCredentials, DateTimeOffset)> AssumeRoleAsync(
        HttpClient client, AwsCredentials caller, string roleArn, string? externalId, string region, CancellationToken ct)
    {
        var query = $"Action=AssumeRole&DurationSeconds={(int)SessionLength.TotalSeconds}&RoleArn={Uri.EscapeDataString(roleArn)}&RoleSessionName=riffle-readonly-dspm&Version=2011-06-15";
        if (!string.IsNullOrWhiteSpace(externalId)) query += $"&ExternalId={Uri.EscapeDataString(externalId.Trim())}";

        using var response = await RetryHelper.SendWithRetryAsync(
            client,
            () =>
            {
                var request = new HttpRequestMessage(HttpMethod.Get, $"https://sts.{region}.amazonaws.com/?{query}");
                AwsSigV4Signer.SignRequest(request, caller, region, "sts");
                return request;
            },
            cancellationToken: ct);
        response.EnsureSuccessStatusCode();
        return ParseStsCredentials(await response.Content.ReadAsStringAsync(ct));
    }

    private static async Task<(AwsCredentials, DateTimeOffset)> AssumeWithWebIdentityAsync(
        HttpClient client, string tokenFile, string roleArn, string region, CancellationToken ct)
    {
        var token = (await File.ReadAllTextAsync(tokenFile, ct)).Trim();
        using var response = await RetryHelper.SendWithRetryAsync(
            client,
            () => new HttpRequestMessage(HttpMethod.Post, $"https://sts.{region}.amazonaws.com/")
            {
                Content = new FormUrlEncodedContent(new Dictionary<string, string>
                {
                    ["Action"] = "AssumeRoleWithWebIdentity",
                    ["Version"] = "2011-06-15",
                    ["RoleArn"] = roleArn,
                    ["RoleSessionName"] = "riffle-readonly-dspm",
                    ["WebIdentityToken"] = token,
                }),
            },
            cancellationToken: ct);
        response.EnsureSuccessStatusCode();
        return ParseStsCredentials(await response.Content.ReadAsStringAsync(ct));
    }

    private static string? ContainerCredentialsUri()
    {
        if (Env("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI") is { } relative) return $"http://169.254.170.2{relative}";
        return Env("AWS_CONTAINER_CREDENTIALS_FULL_URI") is { } full && IsTrustedContainerEndpoint(full) ? full : null;
    }

    /// <summary>The credential endpoint is always link-local or loopback, unless it uses HTTPS.</summary>
    private static bool IsTrustedContainerEndpoint(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri) &&
        (uri.Scheme == Uri.UriSchemeHttps || uri.IsLoopback || uri.Host is "169.254.170.2" or "169.254.170.23" or "[fd00:ec2::23]");

    private static async Task<(AwsCredentials, DateTimeOffset)> ReadContainerRoleAsync(HttpClient client, string uri, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(MetadataTimeout);
        using var request = new HttpRequestMessage(HttpMethod.Get, uri);
        var authorisation = Env("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE") is { } file
            ? (await File.ReadAllTextAsync(file, timeout.Token)).Trim()
            : Env("AWS_CONTAINER_AUTHORIZATION_TOKEN");
        if (authorisation is not null) request.Headers.TryAddWithoutValidation("Authorization", authorisation);

        using var response = await client.SendAsync(request, timeout.Token);
        response.EnsureSuccessStatusCode();
        return ParseMetadataCredentials(await response.Content.ReadAsStringAsync(timeout.Token));
    }

    private static async Task<(AwsCredentials, DateTimeOffset)> ReadInstanceRoleAsync(HttpClient client, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(MetadataTimeout);

        using var tokenRequest = new HttpRequestMessage(HttpMethod.Put, $"{MetadataBase}/api/token").ForCoverage(CoverageRecorder.NotCounted);
        tokenRequest.Headers.TryAddWithoutValidation("X-aws-ec2-metadata-token-ttl-seconds", "21600");
        using var tokenResponse = await client.SendAsync(tokenRequest, timeout.Token);
        tokenResponse.EnsureSuccessStatusCode();
        var token = await tokenResponse.Content.ReadAsStringAsync(timeout.Token);

        async Task<string> GetAsync(string path)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, $"{MetadataBase}/meta-data/iam/security-credentials/{path}").ForCoverage(CoverageRecorder.NotCounted);
            request.Headers.TryAddWithoutValidation("X-aws-ec2-metadata-token", token);
            using var response = await client.SendAsync(request, timeout.Token);
            response.EnsureSuccessStatusCode();
            return await response.Content.ReadAsStringAsync(timeout.Token);
        }

        var role = (await GetAsync(string.Empty)).Split('\n')[0].Trim();
        return ParseMetadataCredentials(await GetAsync(role));
    }

    private static (AwsCredentials, DateTimeOffset) ParseStsCredentials(string xml)
    {
        var credentials = XDocument.Parse(xml).Descendants().FirstOrDefault(static e => e.Name.LocalName == "Credentials");
        string? Value(string name) => credentials?.Elements().FirstOrDefault(e => e.Name.LocalName == name)?.Value;
        return Validate(Value("AccessKeyId"), Value("SecretAccessKey"), Value("SessionToken"), Value("Expiration"));
    }

    private static (AwsCredentials, DateTimeOffset) ParseMetadataCredentials(string json)
    {
        using var doc = JsonDocument.Parse(json);
        string? Value(string name) => doc.RootElement.TryGetProperty(name, out var el) ? el.GetString() : null;
        return Validate(Value("AccessKeyId"), Value("SecretAccessKey"), Value("Token"), Value("Expiration"));
    }

    private static (AwsCredentials, DateTimeOffset) Validate(string? accessKey, string? secretKey, string? token, string? expiration)
    {
        if (string.IsNullOrWhiteSpace(accessKey) || string.IsNullOrWhiteSpace(secretKey) || string.IsNullOrWhiteSpace(token))
        {
            throw new InvalidOperationException("AWS did not return a complete set of temporary credentials.");
        }

        var expiresAt = DateTimeOffset.TryParse(expiration, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var parsed)
            ? parsed
            : DateTimeOffset.UtcNow + SessionLength;
        return (new AwsCredentials(accessKey, secretKey, token), expiresAt);
    }

    private static string? Env(string name)
    {
        var value = Environment.GetEnvironmentVariable(name);
        return string.IsNullOrWhiteSpace(value) ? null : value.Trim();
    }
}
