using System.Buffers.Text;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Obtains Microsoft Entra tokens for Graph and Azure, reusing each until shortly before it expires.
/// Supports managed identity, AKS workload identity, certificate credentials, and client secrets.
/// </summary>
internal sealed class EntraTokenProvider
{
    public const string GraphSecretVariable = "RIFFLE_M365_CLIENT_SECRET";
    public const string AzureSecretVariable = "RIFFLE_AZURE_CLIENT_SECRET";

    private const string JwtBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
    private readonly ExpiringCache<string> _cache = new();

    public static bool UsesDelegatedToken(SourceSettings settings) => DelegatedToken(settings) is not null;

    public async Task<string> GetAsync(HttpClient client, SourceSettings settings, string resource, string defaultSecretVariable, CancellationToken cancellationToken)
    {
        if (DelegatedToken(settings) is { } delegated) return delegated;

        resource = resource.TrimEnd('/');
        var mode = settings.AuthMode?.Trim().Replace('-', '_').ToUpperInvariant();
        if (mode == "MANAGED_IDENTITY")
        {
            return await _cache.GetAsync(
                $"identity|{resource}|{settings.ClientId}",
                () => ReadManagedIdentityAsync(client, resource, settings.ClientId, cancellationToken),
                cancellationToken);
        }

        if (mode == "WORKLOAD_IDENTITY")
        {
            var tenant = settings.TenantId ?? Env("AZURE_TENANT_ID") ?? throw Missing("TenantId or AZURE_TENANT_ID");
            var workloadClient = settings.ClientId ?? Env("AZURE_CLIENT_ID") ?? throw Missing("ClientId or AZURE_CLIENT_ID");
            var tokenFile = Env("AZURE_FEDERATED_TOKEN_FILE") ?? throw Missing("AZURE_FEDERATED_TOKEN_FILE");
            return await _cache.GetAsync(
                $"workload|{tenant}|{workloadClient}|{resource}",
                async () => await RequestAsync(client, settings.Cloud, tenant, workloadClient, resource, ("client_assertion", (await File.ReadAllTextAsync(tokenFile, cancellationToken)).Trim()), cancellationToken),
                cancellationToken);
        }

        var tenantId = settings.TenantId ?? throw Missing("TenantId");
        var clientId = settings.ClientId ?? throw Missing("ClientId");
        if (!string.IsNullOrWhiteSpace(settings.ClientCertificatePath))
        {
            return await _cache.GetAsync(
                $"certificate|{tenantId}|{clientId}|{resource}|{settings.ClientCertificatePath}",
                () => RequestAsync(client, settings.Cloud, tenantId, clientId, resource, ("client_assertion", SignAssertion(settings.ClientCertificatePath, TokenEndpoint(settings.Cloud, tenantId), clientId)), cancellationToken),
                cancellationToken);
        }

        var secretVariable = settings.ClientSecretEnvVar ?? defaultSecretVariable;
        var secret = Env(secretVariable) ?? throw new InvalidOperationException($"Environment variable '{secretVariable}' is not set.");
        return await _cache.GetAsync(
            $"secret|{tenantId}|{clientId}|{resource}|{secretVariable}",
            () => RequestAsync(client, settings.Cloud, tenantId, clientId, resource, ("client_secret", secret), cancellationToken),
            cancellationToken);
    }

    /// <summary>
    /// Uses a token supplied through an environment variable if there is one, and signs in otherwise.
    /// Also returns a label for the identity in use.
    /// </summary>
    public async Task<(string Token, string Identity)> GetWithEnvironmentTokenAsync(
        HttpClient client, SourceSettings settings, string resource, string tokenVariable, CancellationToken cancellationToken)
    {
        var variable = string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar) ? tokenVariable : settings.DelegatedTokenEnvVar.Trim();
        if (Env(variable) is { } supplied) return (supplied, $"env:{variable}");
        if (string.IsNullOrWhiteSpace(settings.AuthMode) && string.IsNullOrWhiteSpace(settings.ClientId))
        {
            throw new InvalidOperationException($"Azure live mode requires a managed identity, workload identity, certificate, or client secret, or a token in the environment variable '{variable}'.");
        }

        var token = await GetAsync(client, settings, resource, AzureSecretVariable, cancellationToken);
        return (token, string.IsNullOrWhiteSpace(settings.ClientId) ? "azure-managed-identity" : $"entra-app:{settings.ClientId.Trim()}");
    }

    private static string? DelegatedToken(SourceSettings settings) =>
        string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar) ? null : Env(settings.DelegatedTokenEnvVar);

    private static InvalidOperationException Missing(string setting) => new($"Live mode requires {setting} for this authentication mode.");

    private static string? Env(string name)
    {
        var value = Environment.GetEnvironmentVariable(name);
        return string.IsNullOrWhiteSpace(value) ? null : value.Trim();
    }

    private static string TokenEndpoint(string? cloud, string tenantId)
    {
        var login = cloud?.ToLowerInvariant().Replace('_', '-') is "gcc-high" or "dod" ? "login.microsoftonline.us" : "login.microsoftonline.com";
        return $"https://{login}/{Uri.EscapeDataString(tenantId)}/oauth2/v2.0/token";
    }

    private static async Task<(string, DateTimeOffset)> RequestAsync(
        HttpClient client, string? cloud, string tenantId, string clientId, string resource, (string Name, string Value) credential, CancellationToken ct)
    {
        using var response = await RetryHelper.SendWithRetryAsync(
            client,
            () =>
            {
                var form = new Dictionary<string, string>
                {
                    ["grant_type"] = "client_credentials",
                    ["client_id"] = clientId,
                    ["scope"] = $"{resource}/.default",
                    [credential.Name] = credential.Value,
                };
                if (credential.Name == "client_assertion") form["client_assertion_type"] = JwtBearer;
                return new HttpRequestMessage(HttpMethod.Post, TokenEndpoint(cloud, tenantId)) { Content = new FormUrlEncodedContent(form) };
            },
            cancellationToken: ct);
        response.EnsureSuccessStatusCode();
        return ParseToken(await response.Content.ReadAsStringAsync(ct));
    }

    private static async Task<(string, DateTimeOffset)> ReadManagedIdentityAsync(HttpClient client, string resource, string? clientId, CancellationToken ct)
    {
        // App Service and Container Apps publish a local endpoint. Virtual machines use the metadata service.
        var endpoint = Env("IDENTITY_ENDPOINT");
        var header = Env("IDENTITY_HEADER");
        var hosted = endpoint is not null && header is not null;
        var url = (hosted ? $"{endpoint}?api-version=2019-08-01" : "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01") +
                  $"&resource={Uri.EscapeDataString(resource)}" +
                  (string.IsNullOrWhiteSpace(clientId) ? string.Empty : $"&client_id={Uri.EscapeDataString(clientId)}");
        using var response = await RetryHelper.SendWithRetryAsync(
            client,
            () =>
            {
                var request = new HttpRequestMessage(HttpMethod.Get, url);
                request.Headers.TryAddWithoutValidation(hosted ? "X-IDENTITY-HEADER" : "Metadata", hosted ? header : "true");
                return request;
            },
            cancellationToken: ct);
        response.EnsureSuccessStatusCode();
        return ParseToken(await response.Content.ReadAsStringAsync(ct));
    }

    /// <summary>Proves possession of the certificate's private key, which never leaves this host.</summary>
    internal static string SignAssertion(string certificatePath, string audience, string clientId)
    {
        using var certificate = X509Certificate2.CreateFromPemFile(certificatePath);
        using var key = certificate.GetRSAPrivateKey()
            ?? throw new InvalidOperationException("The client certificate file must contain an RSA certificate and its private key in PEM format.");

        static string Encode(ReadOnlySpan<byte> bytes) => Base64Url.EncodeToString(bytes);
        static string Json(Action<Utf8JsonWriter> write)
        {
            using var buffer = new MemoryStream();
            using (var writer = new Utf8JsonWriter(buffer))
            {
                writer.WriteStartObject();
                write(writer);
                writer.WriteEndObject();
            }

            return Encode(buffer.ToArray());
        }

        var now = DateTimeOffset.UtcNow;
        var head = Json(w =>
        {
            w.WriteString("alg", "PS256");
            w.WriteString("typ", "JWT");
            w.WriteString("x5t#S256", Encode(SHA256.HashData(certificate.RawData)));
        });
        var claims = Json(w =>
        {
            w.WriteString("aud", audience);
            w.WriteString("iss", clientId);
            w.WriteString("sub", clientId);
            w.WriteString("jti", Guid.NewGuid().ToString());
            w.WriteNumber("nbf", now.AddMinutes(-1).ToUnixTimeSeconds());
            w.WriteNumber("exp", now.AddMinutes(9).ToUnixTimeSeconds());
        });
        var payload = $"{head}.{claims}";
        return $"{payload}.{Encode(key.SignData(Encoding.ASCII.GetBytes(payload), HashAlgorithmName.SHA256, RSASignaturePadding.Pss))}";
    }

    private static (string, DateTimeOffset) ParseToken(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var token = doc.RootElement.GetProperty("access_token").GetString()
            ?? throw new InvalidOperationException("Microsoft Entra did not return an access token.");

        // Managed identity endpoints return this number as text.
        var seconds = doc.RootElement.TryGetProperty("expires_in", out var expiry)
            ? expiry.ValueKind == JsonValueKind.Number ? expiry.GetInt32() : int.TryParse(expiry.GetString(), out var parsed) ? parsed : 3600
            : 3600;
        return (token, DateTimeOffset.UtcNow.AddSeconds(seconds));
    }
}
