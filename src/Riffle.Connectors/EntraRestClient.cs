using System.Net.Http.Headers;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only requests to one Microsoft API (Graph, Azure Resource Manager, or a storage endpoint)
/// with token renewal, paging, throttling, and bounded concurrency.
/// </summary>
internal sealed class EntraRestClient(
    HttpClient http,
    EntraTokenProvider tokens,
    SourceSettings settings,
    string baseUrl,
    string tokenResource,
    string secretVariable,
    string pathPrefix = "") : IDisposable
{
    public const string ArmBase = "https://management.azure.com";
    private const int MaxConcurrentRequests = 16;
    private readonly SemaphoreSlim _gate = new(MaxConcurrentRequests, MaxConcurrentRequests);

    public static EntraRestClient ForGraph(HttpClient http, EntraTokenProvider tokens, SourceSettings settings, string secretVariable = EntraTokenProvider.GraphSecretVariable)
    {
        var graph = settings.Cloud?.ToLowerInvariant().Replace('_', '-') switch
        {
            "gcc-high" => "https://graph.microsoft.us",
            "dod" => "https://dod-graph.microsoft.us",
            _ => "https://graph.microsoft.com",
        };
        return new EntraRestClient(http, tokens, settings, graph, graph, secretVariable, "/v1.0");
    }

    public static EntraRestClient ForArm(HttpClient http, EntraTokenProvider tokens, SourceSettings settings) =>
        new(http, tokens, settings, ArmBase, ArmBase, EntraTokenProvider.AzureSecretVariable);

    public async Task<HttpResponseMessage> SendAsync(
        string pathOrUrl, string scope, CancellationToken ct, Action<HttpRequestMessage>? configure = null, HttpMethod? method = null)
    {
        var url = pathOrUrl.StartsWith('/') ? $"{baseUrl}{pathPrefix}{pathOrUrl}" : pathOrUrl;

        // Page links come from response bodies. The token must never follow one to another host.
        if (!url.StartsWith($"{baseUrl}/", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException($"{new Uri(baseUrl).Host} returned a link to an unexpected host.");
        }

        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var token = await tokens.GetAsync(http, settings, tokenResource, secretVariable, ct);
            return await RetryHelper.SendWithRetryAsync(
                http,
                () =>
                {
                    var request = new HttpRequestMessage(method ?? HttpMethod.Get, url).ForCoverage(scope);
                    request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                    configure?.Invoke(request);
                    return request;
                },
                cancellationToken: ct);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<JsonElement?> GetAsync(string path, string scope, CancellationToken ct) =>
        await ReadJsonAsync(await SendAsync(path, scope, ct), ct);

    /// <summary>Sends a lookup whose parameters are too large for a URL. It changes nothing.</summary>
    public async Task<JsonElement?> QueryAsync(string path, string json, string scope, CancellationToken ct) =>
        await ReadJsonAsync(
            await SendAsync(path, scope, ct, request => request.Content = new StringContent(json, Encoding.UTF8, "application/json"), HttpMethod.Post),
            ct);

    private static async Task<JsonElement?> ReadJsonAsync(HttpResponseMessage response, CancellationToken ct)
    {
        using (response)
        {
            if (!response.IsSuccessStatusCode) return null;
            using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
            return doc.RootElement.Clone();
        }
    }

    /// <summary>
    /// Follows every page of a collection. Stops at the first page that cannot be read. Pass
    /// <paramref name="firstPageScope"/> when the first request only tests whether a call is allowed,
    /// and <paramref name="required"/> when nothing useful can be scanned without the first page.
    /// </summary>
    public async IAsyncEnumerable<JsonElement> ListAsync(
        string path, string scope, [EnumeratorCancellation] CancellationToken ct, string? firstPageScope = null, bool required = false)
    {
        var next = path;
        while (!string.IsNullOrEmpty(next))
        {
            var isFirst = ReferenceEquals(next, path);
            var response = await SendAsync(next, isFirst ? firstPageScope ?? scope : scope, ct);
            if (isFirst && required) response.EnsureSuccessStatusCode();
            if (await ReadJsonAsync(response, ct) is not { } page) yield break;
            foreach (var item in page.Array("value")) yield return item;
            next = page.Text("@odata.nextLink") ?? page.Text("nextLink");
        }
    }

    public void Dispose() => _gate.Dispose();
}

internal static class JsonElementReading
{
    public static string? Text(this JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;

    /// <summary>A whole number, or null when it is missing or null, which the built-in reader throws on.</summary>
    public static long? Whole(this JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out var number)
            ? number
            : null;

    public static bool? Flag(this JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind is JsonValueKind.True or JsonValueKind.False
            ? value.GetBoolean()
            : null;

    public static JsonElement? Object(this JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Object
            ? value
            : null;

    public static IEnumerable<JsonElement> Array(this JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Array
            ? value.EnumerateArray()
            : Enumerable.Empty<JsonElement>();

    public static List<string> Strings(this JsonElement element, string name) =>
        element.Array(name).Where(static v => v.ValueKind == JsonValueKind.String).Select(static v => v.GetString()!).ToList();

    public static bool Has(this JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind is not JsonValueKind.Null;
}
