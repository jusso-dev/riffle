using System.Net;
using System.Text.Json;
using Riffle.Core.Concurrency;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// What to ask a server to see whether a scan would work. Ask for the list a scan starts with: a health
/// or version page answers anyone, so it says nothing about the sign-in.
/// </summary>
/// <param name="NoSignIn">True when the source has no credentials.</param>
/// <param name="NoneIsFine">True when the server answers "not found" for an empty list.</param>
/// <param name="Problem">Finds a refusal inside an answer that claims success.</param>
internal sealed record Question(
    Uri Server, Func<HttpRequestMessage> Ask, string? Identity = null, bool NoSignIn = false, bool NoneIsFine = false, Func<JsonElement, string?>? Problem = null);

/// <summary>Tests a source, and says in plain words what to do when it does not work.</summary>
internal static class ConnectionTest
{
    public static ConnectorTestResult Sample() =>
        new(true, SourceModes.Sample, "This source holds made-up sample data, so there is nothing to connect to.", "sample data");

    public static ConnectorTestResult Connected(string to, string? identity = null, bool noSignIn = false) =>
        new(true, SourceModes.Live, $"Connected to {to}. Riffle only reads.{(noSignIn ? " It answers anyone who can reach it, without signing in." : string.Empty)}", identity);

    public static ConnectorTestResult NotConnected(string why) => new(false, SourceModes.Live, why);

    public static Task<ConnectorTestResult> RunAsync(ConnectorContext context, string product, Func<HttpClient, Question> prepare, CancellationToken cancellationToken) =>
        RunAsync(context, product, client => Task.FromResult(prepare(client)), cancellationToken);

    public static async Task<ConnectorTestResult> RunAsync(ConnectorContext context, string product, Func<HttpClient, Task<Question>> prepare, CancellationToken cancellationToken)
    {
        if (SourceModes.IsSample(context.Source.Settings.Mode)) return Sample();
        Uri? server = null;
        try
        {
            using var client = context.CreateHttpClient();
            var question = await prepare(client);
            server = question.Server;
            using var answer = await RetryHelper.SendWithRetryAsync(client, question.Ask, cancellationToken: cancellationToken);
            var connected = Connected($"{product} at {server.Host}", question.Identity, question.NoSignIn);
            if (answer.StatusCode == HttpStatusCode.NotFound && question.NoneIsFine) return connected;
            if (!answer.IsSuccessStatusCode || answer.StatusCode == HttpStatusCode.NonAuthoritativeInformation) return NotConnected(Refusal(product, server.Host, answer, question.NoSignIn));
            if (answer.Content.Headers.ContentType?.MediaType == "text/html")
            {
                return NotConnected($"{server.Host} answered with a web page and not with data. The address may be wrong, or the sign-in was not accepted.");
            }

            if (question.Problem is null) return connected;
            await using var body = await answer.Content.ReadAsStreamAsync(cancellationToken);
            using var json = await JsonDocument.ParseAsync(body, cancellationToken: cancellationToken);
            return question.Problem(json.RootElement) is { } problem ? NotConnected(problem) : connected;
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            return Failed(product, ex, server?.Host);
        }
    }

    /// <summary>For services that take more than one request to reach. The check says what it reached, or throws.</summary>
    public static async Task<ConnectorTestResult> CheckAsync(ConnectorContext context, string product, Func<HttpClient, Task<string>> check, CancellationToken cancellationToken)
    {
        if (SourceModes.IsSample(context.Source.Settings.Mode)) return Sample();
        try
        {
            using var client = context.CreateHttpClient();
            return Connected(await check(client));
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            return Failed(product, ex);
        }
    }

    public static ConnectorTestResult Failed(string product, Exception error, string? host = null)
    {
        var where = host ?? product;
        return NotConnected(error switch
        {
            HttpRequestException { StatusCode: { } status } => Refusal(product, where, status, false, null),
            HttpRequestException { HttpRequestError: HttpRequestError.NameResolutionError } => $"There is no server called {where}. Check the address.",
            HttpRequestException { HttpRequestError: HttpRequestError.ConnectionError } => $"Nothing answered at {where}. Check the address, and that Riffle's server can reach it.",
            HttpRequestException { HttpRequestError: HttpRequestError.SecureConnectionError } => $"Riffle could not make a secure connection to {where}. Its certificate may have expired, or be one this server does not trust.",
            OperationCanceledException => $"{where} did not answer in time.",
            JsonException => $"{where} gave an answer Riffle does not understand. Check that the address is the one for {product}.",
            _ => error.Message,
        });
    }

    private static string Refusal(string product, string host, HttpResponseMessage answer, bool noSignIn) =>
        Refusal(product, host, answer.StatusCode, noSignIn, answer.Headers.Location);

    private static string Refusal(string product, string host, HttpStatusCode status, bool noSignIn, Uri? movedTo) => (int)status switch
    {
        401 or 203 when noSignIn => $"{host} needs a sign-in, and this source has none.",
        401 or 203 => $"{host} did not accept the sign-in. Check it, and that it has not expired.",
        403 when noSignIn => $"{host} does not let visitors read this. Add a sign-in to the source.",
        403 => $"{host} refused. The sign-in may be wrong, or its account may not be allowed to read this (HTTP 403).",
        404 => $"{host} answered, but {product} is not at this address. Check the address, including its path (HTTP 404).",
        429 => $"{host} is limiting requests. Try again in a few minutes.",
        >= 300 and < 400 => $"{host} sends visitors {(movedTo is { IsAbsoluteUri: true } ? $"to {movedTo.Host}. Use that address" : "somewhere else. Check the address")}, or check the sign-in.",
        >= 500 => $"{host} has a problem of its own (HTTP {(int)status}). Try again later.",
        _ => $"{host} answered HTTP {(int)status}, which Riffle did not expect.",
    };
}
