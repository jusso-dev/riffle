using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Obtains Google access tokens, reusing each until shortly before it expires. Uses a token or a
/// service account key named in the settings, and otherwise the identity Riffle runs as.
/// </summary>
internal sealed class GoogleTokenProvider
{
    // What a token may do is limited by the roles its identity holds, and Riffle needs only roles
    // that read. The read-only scope cannot be used everywhere: Google refuses it for reading who has
    // access to a bucket or a secret.
    public const string CloudScope = "https://www.googleapis.com/auth/cloud-platform";
    public const string CloudReadScope = "https://www.googleapis.com/auth/cloud-platform.read-only";
    public const string FirestoreScope = "https://www.googleapis.com/auth/datastore";
    public const string DriveReadScope = "https://www.googleapis.com/auth/drive.readonly";

    private const string DefaultTokenUri = "https://oauth2.googleapis.com/token";
    private const string MetadataUri = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token";
    private readonly ExpiringCache<string> _cache = new();

    /// <summary>Returns a token, and a label for the identity it belongs to.</summary>
    public async Task<(string Token, string Identity)> GetAsync(
        HttpClient client, SourceSettings settings, string scope, string? defaultTokenVariable, CancellationToken cancellationToken)
    {
        if (!string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar))
        {
            var named = settings.DelegatedTokenEnvVar.Trim();
            return (Env(named) ?? throw NotSet(named), $"env:{named}");
        }

        if (!string.IsNullOrWhiteSpace(settings.ServiceAccountJsonEnvVar))
        {
            var variable = settings.ServiceAccountJsonEnvVar.Trim();
            var value = Env(variable) ?? throw NotSet(variable);
            var key = ParseServiceAccount(value.StartsWith('{') ? value : await File.ReadAllTextAsync(value, cancellationToken));
            var token = await _cache.GetAsync($"{key.ClientEmail}|{scope}|{key.PrivateKeyId}", () => ExchangeAsync(client, key, scope, cancellationToken), cancellationToken);
            return (token, key.ClientEmail);
        }

        if (defaultTokenVariable is not null && Env(defaultTokenVariable) is { } supplied) return (supplied, $"env:{defaultTokenVariable}");
        return (await _cache.GetAsync($"metadata|{scope}", () => ReadMetadataAsync(client, scope, defaultTokenVariable, cancellationToken), cancellationToken), "the identity Riffle runs as");
    }

    internal sealed record ServiceAccountKey(string ClientEmail, string PrivateKeyPem, string? PrivateKeyId, string TokenUri);

    internal static ServiceAccountKey ParseServiceAccount(string json)
    {
        using var doc = JsonDocument.Parse(json);
        string? Text(string name) => doc.RootElement.TryGetProperty(name, out var el) && el.ValueKind == JsonValueKind.String ? el.GetString() : null;

        if (Text("client_email") is not { Length: > 0 } email || Text("private_key") is not { Length: > 0 } key)
        {
            throw new InvalidOperationException("The Google key must be a service account key, with client_email and private_key.");
        }

        var tokenUri = Text("token_uri") ?? DefaultTokenUri;
        if (!Uri.TryCreate(tokenUri, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
        {
            throw new InvalidOperationException("The token_uri in the Google key must be an https address.");
        }

        return new ServiceAccountKey(email, key, Text("private_key_id"), tokenUri);
    }

    internal static string SignAssertion(ServiceAccountKey key, string scope, DateTimeOffset now)
    {
        using var claims = new MemoryStream();
        using (var writer = new Utf8JsonWriter(claims))
        {
            writer.WriteStartObject();
            writer.WriteString("iss", key.ClientEmail);
            writer.WriteString("scope", scope);
            writer.WriteString("aud", key.TokenUri);
            writer.WriteNumber("iat", now.ToUnixTimeSeconds());
            writer.WriteNumber("exp", now.AddHours(1).ToUnixTimeSeconds());
            writer.WriteEndObject();
        }

        var body = $"{Base64Url.EncodeToString("""{"alg":"RS256","typ":"JWT"}"""u8)}.{Base64Url.EncodeToString(claims.ToArray())}";
        using var rsa = RSA.Create();
        rsa.ImportFromPem(key.PrivateKeyPem);
        return $"{body}.{Base64Url.EncodeToString(rsa.SignData(Encoding.ASCII.GetBytes(body), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))}";
    }

    private static async Task<(string Value, DateTimeOffset ExpiresAt)> ExchangeAsync(HttpClient client, ServiceAccountKey key, string scope, CancellationToken cancellationToken)
    {
        using var response = await RetryHelper.SendWithRetryAsync(
            client,
            () => new HttpRequestMessage(HttpMethod.Post, key.TokenUri)
            {
                Content = new FormUrlEncodedContent(new Dictionary<string, string>
                {
                    ["grant_type"] = "urn:ietf:params:oauth:grant-type:jwt-bearer",
                    ["assertion"] = SignAssertion(key, scope, DateTimeOffset.UtcNow),
                }),
            },
            cancellationToken: cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            throw new InvalidOperationException($"Google refused the service account key for {key.ClientEmail} (HTTP {(int)response.StatusCode}).");
        }

        return await ReadTokenAsync(response, cancellationToken);
    }

    private static async Task<(string Value, DateTimeOffset ExpiresAt)> ReadMetadataAsync(HttpClient client, string scope, string? tokenVariable, CancellationToken cancellationToken)
    {
        try
        {
            using var response = await RetryHelper.SendWithRetryAsync(
                client,
                () =>
                {
                    var request = new HttpRequestMessage(HttpMethod.Get, $"{MetadataUri}?scopes={Uri.EscapeDataString(scope)}");
                    request.Headers.TryAddWithoutValidation("Metadata-Flavor", "Google");
                    return request;
                },
                maxAttempts: 2,
                cancellationToken: cancellationToken);
            response.EnsureSuccessStatusCode();
            return await ReadTokenAsync(response, cancellationToken);
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException && !cancellationToken.IsCancellationRequested)
        {
            var token = tokenVariable is null ? "a token variable" : $"the token variable {tokenVariable}";
            throw new InvalidOperationException($"Riffle has no Google identity to use. Set a service account key variable or {token}, or run Riffle on Google Cloud with a service account.", ex);
        }
    }

    private static async Task<(string Value, DateTimeOffset ExpiresAt)> ReadTokenAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
        var token = doc.RootElement.TryGetProperty("access_token", out var el) ? el.GetString() : null;
        var seconds = (int?)doc.RootElement.Whole("expires_in") ?? 0;
        return (token ?? throw new InvalidOperationException("Google's sign-in response held no access token."), DateTimeOffset.UtcNow.AddSeconds(seconds));
    }

    private static string? Env(string name) => Environment.GetEnvironmentVariable(name)?.Trim() is { Length: > 0 } value ? value : null;

    private static InvalidOperationException NotSet(string variable) => new($"Environment variable '{variable}' is not set.");
}
