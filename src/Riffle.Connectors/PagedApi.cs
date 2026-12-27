using System.Globalization;
using System.Net;
using System.Runtime.CompilerServices;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>One answer from a list, and what was asked to get it.</summary>
internal readonly record struct ListPage(Uri Uri, HttpResponseMessage Response, JsonElement Root, int Count);

/// <summary>
/// Read-only requests to one server, following every page of a list. Whatever cannot be listed is
/// recorded, because a list that ends early looks the same as data that is gone.
/// </summary>
internal sealed class PagedApi(HttpClient client, ConnectorContext context, Func<Uri, HttpRequestMessage> request)
{
    private const int MaxPages = 100_000;

    /// <summary>Reads an answer that is itself the list.</summary>
    public static IEnumerable<JsonElement> Array(JsonElement root) => root.ValueKind == JsonValueKind.Array ? root.EnumerateArray() : [];

    /// <summary>Reads the list held in one property of an answer.</summary>
    public static Func<JsonElement, IEnumerable<JsonElement>> In(string property) => root => root.Array(property);

    /// <summary>
    /// Returns the answer, or null if there was none. A refusal is recorded as a gap, unless its status
    /// is <paramref name="empty"/>, which is how some servers say there is nothing there.
    /// </summary>
    public async Task<JsonElement?> GetAsync(Uri uri, CancellationToken cancellationToken, string scope = CoverageScopes.Inventory, HttpStatusCode? empty = null)
    {
        using var response = await SendAsync(uri, empty is null ? scope : CoverageRecorder.NotCounted, cancellationToken);
        if (response.IsSuccessStatusCode) return await ReadAsync(uri, response, scope, cancellationToken);
        if (empty is not null && response.StatusCode != empty && response.StatusCode != HttpStatusCode.NotFound)
        {
            Missed(scope, $"HTTP {(int)response.StatusCode} from {uri.Host}, for example GET {uri.AbsolutePath}");
        }

        return null;
    }

    /// <summary>
    /// Lists every item of a collection. <paramref name="items"/> finds the items in one answer and
    /// <paramref name="next"/> finds the address of the page after it. Pass <paramref name="required"/>
    /// when nothing useful can be scanned without the first page.
    /// </summary>
    public async IAsyncEnumerable<JsonElement> ListAsync(
        Uri first,
        Func<JsonElement, IEnumerable<JsonElement>> items,
        Func<ListPage, Uri?> next,
        [EnumeratorCancellation] CancellationToken cancellationToken,
        string scope = CoverageScopes.Inventory,
        bool required = false)
    {
        var asked = new HashSet<Uri>();
        var repeated = $"{first.Host} kept sending the same page of {first.AbsolutePath}, so the rest of that list may be missing";
        string? previous = null;
        for (var uri = first; uri is not null;)
        {
            if (!asked.Add(uri) || asked.Count > MaxPages)
            {
                Missed(scope, repeated);
                yield break;
            }

            using var response = await SendAsync(uri, scope, cancellationToken);
            if (!response.IsSuccessStatusCode)
            {
                if (uri == first && required) throw new HttpRequestException($"{first.Host} answered HTTP {(int)response.StatusCode} for {first.AbsolutePath}.", null, response.StatusCode);
                if (uri != first) Missed(scope, $"A later page of {first.AbsolutePath} on {first.Host} could not be read (HTTP {(int)response.StatusCode}), so the rest of that list is missing");
                yield break;
            }

            if (await ReadAsync(uri, response, scope, cancellationToken) is not { } root) yield break;

            // Some servers ignore a page number they do not support, and answer with the first page again.
            var text = root.GetRawText();
            var isRepeat = text == previous;
            previous = text;
            var count = 0;
            foreach (var item in items(root))
            {
                if (isRepeat)
                {
                    Missed(scope, repeated);
                    yield break;
                }

                count++;
                yield return item;
            }

            uri = next(new ListPage(uri, response, root, count)) is { } link ? OnThisServer(first, link) : null;
        }
    }

    /// <summary>
    /// Lists a collection for services that take questions by POST. <paramref name="next"/> gives the
    /// address and body to ask for the page after an answer. These requests only read.
    /// </summary>
    public async IAsyncEnumerable<JsonElement> QueryAsync(
        Uri uri,
        string body,
        Func<Uri, string, HttpRequestMessage> post,
        Func<JsonElement, IEnumerable<JsonElement>> items,
        Func<JsonElement, (Uri Uri, string Body)?> next,
        [EnumeratorCancellation] CancellationToken cancellationToken,
        string scope = CoverageScopes.Inventory,
        bool required = false)
    {
        (Uri Uri, string Body)? ask = (uri, body);
        for (var page = 0; ask is var (to, content); page++)
        {
            using var response = await RetryHelper.SendWithRetryAsync(client, () => post(to, content).ForCoverage(scope), cancellationToken: cancellationToken);
            if (!response.IsSuccessStatusCode)
            {
                if (page == 0 && required) throw new HttpRequestException($"{uri.Host} answered HTTP {(int)response.StatusCode} for {uri.AbsolutePath}.", null, response.StatusCode);
                if (page > 0) Missed(scope, $"A later page of {uri.AbsolutePath} on {uri.Host} could not be read (HTTP {(int)response.StatusCode}), so the rest of that list is missing");
                yield break;
            }

            if (await ReadAsync(to, response, scope, cancellationToken) is not { } root) yield break;
            foreach (var item in items(root)) yield return item;

            var following = next(root);
            if (following == ask || page >= MaxPages)
            {
                Missed(scope, $"{uri.Host} kept sending the same page of {uri.AbsolutePath}, so the rest of that list may be missing");
                yield break;
            }

            ask = following;
        }
    }

    /// <summary>
    /// Asks for something without signing in. A setting called "public" often still needs a sign-in,
    /// so this is the only proof that anyone can read it.
    /// </summary>
    public async Task<bool> AnyoneCanReadAsync(Uri uri, CancellationToken cancellationToken, string format = "json")
    {
        using var response = await RetryHelper.SendWithRetryAsync(
            client,
            () =>
            {
                var question = new HttpRequestMessage(HttpMethod.Get, uri).ForCoverage(CoverageRecorder.NotCounted);
                question.Headers.Accept.ParseAdd($"application/{format}");
                return question;
            },
            cancellationToken: cancellationToken);

        // A sign-in page also comes with a success status, sometimes after a redirect.
        return response.IsSuccessStatusCode &&
               (response.RequestMessage?.RequestUri is null || response.RequestMessage.RequestUri == uri) &&
               response.Content.Headers.ContentType?.MediaType?.Contains(format, StringComparison.OrdinalIgnoreCase) == true;
    }

    /// <summary>True once as many items are held as the source allows. What is left out is recorded.</summary>
    public bool IsFull(int count, string what)
    {
        if (count < context.MaxItemsPerRepository) return false;
        Missed(CoverageScopes.Inventory, $"There are more than {context.MaxItemsPerRepository:N0} {what} and listing stopped there. Raise maxItemsPerRepository on this source to cover the rest");
        return true;
    }

    public void Missed(string scope, string detail) => context.Coverage?.Add(new CoverageGap(scope, detail));

    private Task<HttpResponseMessage> SendAsync(Uri uri, string scope, CancellationToken cancellationToken) =>
        RetryHelper.SendWithRetryAsync(client, () => request(uri).ForCoverage(scope), cancellationToken: cancellationToken);

    private async Task<JsonElement?> ReadAsync(Uri uri, HttpResponseMessage response, string scope, CancellationToken cancellationToken)
    {
        try
        {
            using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
            return doc.RootElement.Clone();
        }
        catch (JsonException)
        {
            // Often a sign-in page sent with a success status.
            Missed(scope, $"{uri.Host} did not answer {uri.AbsolutePath} with data");
            return null;
        }
    }

    /// <summary>
    /// Page links come from the server, and may name its internal address or another host. Only the
    /// path is used, so credentials never leave the server they were given for.
    /// </summary>
    public static Uri OnThisServer(Uri first, Uri link)
    {
        var target = link.IsAbsoluteUri ? link : new Uri(first, link);
        return new UriBuilder(target) { Scheme = first.Scheme, Host = first.Host, Port = first.Port, UserName = string.Empty, Password = string.Empty }.Uri;
    }
}

/// <summary>The ways servers say where the next page of a list is.</summary>
internal static class NextPage
{
    /// <summary>In a Link header, as GitHub, GitLab, Gitea and registries do.</summary>
    public static Uri? Link(ListPage page)
    {
        if (!page.Response.Headers.TryGetValues("Link", out var headers)) return null;
        foreach (var link in headers.SelectMany(static h => h.Split(',')))
        {
            var parts = link.Split(';', StringSplitOptions.TrimEntries);
            if (!parts[0].StartsWith('<') || !parts[0].EndsWith('>')) continue;
            // Sentry always sends a next link, and says here whether it leads anywhere.
            if (parts.Contains("results=\"false\"", StringComparer.OrdinalIgnoreCase)) continue;
            if (parts.Skip(1).Any(static p => p.Replace("\"", string.Empty, StringComparison.Ordinal).Equals("rel=next", StringComparison.OrdinalIgnoreCase)) &&
                Uri.TryCreate(parts[0][1..^1], UriKind.RelativeOrAbsolute, out var uri))
            {
                return uri;
            }
        }

        return null;
    }

    /// <summary>As an address in the answer.</summary>
    public static Func<ListPage, Uri?> Address(Func<JsonElement, string?> find) =>
        page => find(page.Root) is { Length: > 0 } link && Uri.TryCreate(link, UriKind.RelativeOrAbsolute, out var uri) ? uri : null;

    /// <summary>As a token in the answer, to send back in a parameter.</summary>
    public static Func<ListPage, Uri?> Token(string parameter, Func<JsonElement, string?> find) =>
        page => find(page.Root) is { Length: > 0 } token ? With(page.Uri, parameter, token) : null;

    /// <summary>
    /// By counting the items so far. A short page is not the end, because servers send fewer than
    /// asked for, so this goes on until a page is empty or the stated total is reached.
    /// </summary>
    public static Func<ListPage, Uri?> Offset(string parameter, Func<JsonElement, long?>? total = null) =>
        page =>
        {
            var reached = Number(page.Uri, parameter, 0) + page.Count;
            return page.Count == 0 || (total?.Invoke(page.Root) is { } all && reached >= all) ? null : With(page.Uri, parameter, reached.ToString(CultureInfo.InvariantCulture));
        };

    /// <summary>By page number, until a page is empty.</summary>
    public static Func<ListPage, Uri?> PageNumber(string parameter, int first = 1) =>
        page => page.Count == 0 ? null : With(page.Uri, parameter, (Number(page.Uri, parameter, first) + 1).ToString(CultureInfo.InvariantCulture));

    /// <summary>The whole list comes in one answer.</summary>
    public static Uri? None(ListPage page) => null;

    /// <summary>Sets one parameter of an address and keeps the others as they are.</summary>
    public static Uri With(Uri uri, string parameter, string value)
    {
        var name = Uri.EscapeDataString(parameter);
        var kept = uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries).Where(p => p.Split('=')[0] != name && p.Split('=')[0] != parameter);
        return new UriBuilder(uri) { Query = string.Join('&', kept.Append($"{name}={Uri.EscapeDataString(value)}")) }.Uri;
    }

    private static long Number(Uri uri, string parameter, long otherwise)
    {
        var name = Uri.EscapeDataString(parameter);
        var pair = uri.Query.TrimStart('?').Split('&').Select(static p => p.Split('=', 2)).FirstOrDefault(p => p.Length == 2 && (p[0] == name || p[0] == parameter));
        return pair is not null && long.TryParse(pair[1], CultureInfo.InvariantCulture, out var number) ? number : otherwise;
    }
}
