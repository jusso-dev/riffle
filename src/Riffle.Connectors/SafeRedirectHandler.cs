namespace Riffle.Connectors;

/// <summary>
/// Follows redirects without giving credentials to another server. The built-in handling removes
/// only the Authorization header, and many platforms take their key in a header of their own.
/// </summary>
internal sealed class SafeRedirectHandler(HttpMessageHandler inner) : DelegatingHandler(inner)
{
    private const int MaxRedirects = 5;

    // Headers that say what is wanted, and nothing about who is asking.
    private static readonly HashSet<string> HarmlessHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Accept", "Accept-Encoding", "Accept-Language", "Range", "User-Agent",
    };

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        var current = request;
        for (var followed = 0; followed < MaxRedirects; followed++)
        {
            // Anything but a plain read could be changed or repeated by a redirect, so it is not followed.
            if (request.Method != HttpMethod.Get && request.Method != HttpMethod.Head) return response;
            if ((int)response.StatusCode is not (301 or 302 or 303 or 307 or 308) || response.Headers.Location is not { } location) return response;

            var from = current.RequestUri!;
            var to = location.IsAbsoluteUri ? location : new Uri(from, location);
            if (to.Scheme != Uri.UriSchemeHttps && to.Scheme != from.Scheme) return response;

            var next = new HttpRequestMessage(request.Method, to) { Version = request.Version, VersionPolicy = request.VersionPolicy };
            var sameServer = to.Scheme == from.Scheme && to.Host.Equals(from.Host, StringComparison.OrdinalIgnoreCase) && to.Port == from.Port;
            foreach (var (name, values) in current.Headers)
            {
                if (name.Equals("Host", StringComparison.OrdinalIgnoreCase)) continue;
                if (sameServer || HarmlessHeaders.Contains(name)) next.Headers.TryAddWithoutValidation(name, values);
            }

            response.Dispose();
            current = next;
            response = await base.SendAsync(next, cancellationToken).ConfigureAwait(false);
        }

        return response;
    }
}
