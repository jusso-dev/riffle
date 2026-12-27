using System.Net;

namespace Riffle.Connectors;

/// <summary>
/// Bounded exponential-backoff HTTP retry helper honouring Retry-After headers,
/// Microsoft Graph 429 throttling, Azure ARM throttling, and AWS S3 SlowDown responses.
/// </summary>
public static class RetryHelper
{
    // Microsoft Graph routinely asks for waits of 30 seconds or more. Retrying sooner is refused
    // again and extends the throttling.
    private static readonly TimeSpan MaxRetryAfter = TimeSpan.FromMinutes(2);

    public static async Task<HttpResponseMessage> SendWithRetryAsync(
        HttpClient client,
        Func<HttpRequestMessage> requestFactory,
        int maxAttempts = 4,
        int baseDelayMs = 150,
        CancellationToken cancellationToken = default)
    {
        HttpResponseMessage? lastResponse = null;

        for (var attempt = 1; attempt <= maxAttempts; attempt++)
        {
            using var request = requestFactory();
            HttpResponseMessage response;
            try
            {
                response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            }
            catch (Exception ex) when (attempt < maxAttempts &&
                                       (ex is HttpRequestException ||
                                        (ex is OperationCanceledException && !cancellationToken.IsCancellationRequested)))
            {
                CoverageRecorder.Forgive(request);
                await DelayAsync(attempt, baseDelayMs, null, cancellationToken);
                continue;
            }

            if (IsRetryableStatus(response.StatusCode) && attempt < maxAttempts)
            {
                var retryAfter = ParseRetryAfter(response);
                CoverageRecorder.Forgive(request);
                response.Dispose();
                await DelayAsync(attempt, baseDelayMs, retryAfter, cancellationToken);
                continue;
            }

            // AWS S3 returns HTTP 503 with XML <Code>SlowDown</Code>
            if (response.StatusCode == HttpStatusCode.ServiceUnavailable && attempt < maxAttempts)
            {
                var body = await response.Content.ReadAsStringAsync(cancellationToken);
                if (body.Contains("SlowDown", StringComparison.OrdinalIgnoreCase))
                {
                    CoverageRecorder.Forgive(request);
                    response.Dispose();
                    await DelayAsync(attempt, baseDelayMs, null, cancellationToken);
                    continue;
                }
            }

            lastResponse = response;
            return lastResponse;
        }

        return lastResponse ?? throw new HttpRequestException("Request failed after maximum retry attempts.");
    }

    private static bool IsRetryableStatus(HttpStatusCode statusCode) =>
        statusCode is HttpStatusCode.TooManyRequests
            or HttpStatusCode.ServiceUnavailable
            or HttpStatusCode.GatewayTimeout
            or HttpStatusCode.BadGateway
            or HttpStatusCode.InternalServerError;

    private static TimeSpan? ParseRetryAfter(HttpResponseMessage response)
    {
        var ra = response.Headers.RetryAfter;
        if (ra is null) return null;
        if (ra.Delta.HasValue)
        {
            var ms = Math.Clamp(ra.Delta.Value.TotalMilliseconds, 10, MaxRetryAfter.TotalMilliseconds);
            return TimeSpan.FromMilliseconds(ms);
        }

        if (ra.Date.HasValue)
        {
            var diff = ra.Date.Value - DateTimeOffset.UtcNow;
            if (diff > TimeSpan.Zero)
            {
                var ms = Math.Clamp(diff.TotalMilliseconds, 10, MaxRetryAfter.TotalMilliseconds);
                return TimeSpan.FromMilliseconds(ms);
            }
        }

        return null;
    }

    private static Task DelayAsync(int attempt, int baseDelayMs, TimeSpan? explicitDelay, CancellationToken ct)
    {
        var delay = explicitDelay ?? TimeSpan.FromMilliseconds(Math.Min(5000, baseDelayMs * (1 << (attempt - 1))));
        return Task.Delay(delay, ct);
    }
}
