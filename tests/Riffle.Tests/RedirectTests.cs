using System.Net;
using Riffle.Connectors;
using Riffle.Core.Models;
using Xunit;

namespace Riffle.Tests;

/// <summary>A server that is scanned must not be able to send Riffle's credentials somewhere else.</summary>
public class RedirectTests
{
    private sealed class Server(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        public List<(Uri Uri, Dictionary<string, string> Headers)> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add((request.RequestUri!, request.Headers.ToDictionary(static h => h.Key, static h => string.Join(",", h.Value), StringComparer.OrdinalIgnoreCase)));
            return Task.FromResult(respond(request));
        }
    }

    private static HttpResponseMessage Redirect(string to, HttpStatusCode status = HttpStatusCode.Found)
    {
        var response = new HttpResponseMessage(status);
        response.Headers.Location = new Uri(to, UriKind.RelativeOrAbsolute);
        return response;
    }

    private static HttpResponseMessage Ok() => new(HttpStatusCode.OK) { Content = new StringContent("data") };

    private static async Task<(HttpStatusCode Status, CoverageRecorder Coverage)> SendAsync(Server server, HttpMethod method, bool follow = true)
    {
        var coverage = new CoverageRecorder();
        var source = new DataSourceConfig("src", "Source", ConnectorTypes.GitLabRepo, true, new SourceSettings(), "", "");
        using var client = new ConnectorContext(source, HttpHandler: server, Coverage: coverage).CreateHttpClient(follow);
        using var request = new HttpRequestMessage(method, "https://git.example.gov.au/file");
        request.Headers.TryAddWithoutValidation("Authorization", "Bearer made-up");
        request.Headers.TryAddWithoutValidation("PRIVATE-TOKEN", "made-up");
        request.Headers.TryAddWithoutValidation("Range", "bytes=0-9");
        using var response = await client.SendAsync(request);
        return (response.StatusCode, coverage);
    }

    [Theory]
    [InlineData("https://cdn.example.net/file")]
    [InlineData("https://git.example.gov.au.evil.example/file")]
    [InlineData("https://git.example.gov.au:8443/file")]
    public async Task AnotherServer_GetsTheRequestWithoutCredentials(string elsewhere)
    {
        var server = new Server(r => r.RequestUri!.AbsoluteUri == elsewhere ? Ok() : Redirect(elsewhere));

        Assert.Equal(HttpStatusCode.OK, (await SendAsync(server, HttpMethod.Get)).Status);

        var sent = server.Requests[1].Headers;
        Assert.DoesNotContain("Authorization", sent.Keys);
        Assert.DoesNotContain("PRIVATE-TOKEN", sent.Keys);
        Assert.Equal("bytes=0-9", sent["Range"]);
        Assert.StartsWith("Riffle", sent["User-Agent"], StringComparison.Ordinal);
    }

    [Fact]
    public async Task CredentialsAreNotSentAgainOnTheWayBack()
    {
        var server = new Server(r => r.RequestUri!.AbsolutePath switch
        {
            "/file" => Redirect("https://cdn.example.net/hop"),
            "/hop" => Redirect("https://git.example.gov.au/back"),
            _ => Ok(),
        });

        await SendAsync(server, HttpMethod.Get);

        Assert.DoesNotContain("PRIVATE-TOKEN", server.Requests[2].Headers.Keys);
    }

    [Fact]
    public async Task TheSameServer_KeepsTheCredentials()
    {
        var server = new Server(r => r.RequestUri!.AbsolutePath == "/moved" ? Ok() : Redirect("/moved", HttpStatusCode.PermanentRedirect));

        Assert.Equal(HttpStatusCode.OK, (await SendAsync(server, HttpMethod.Get)).Status);
        Assert.Equal("made-up", server.Requests[1].Headers["PRIVATE-TOKEN"]);
        Assert.Equal("Bearer made-up", server.Requests[1].Headers["Authorization"]);
    }

    [Theory]
    [InlineData("GET", "http://git.example.gov.au/file", true)]
    [InlineData("GET", "ftp://git.example.gov.au/file", true)]
    [InlineData("POST", "https://git.example.gov.au/other", true)]
    [InlineData("GET", "https://git.example.gov.au/other", false)]
    public async Task ARedirectThatIsNotFollowed_CountsAsAGap(string method, string to, bool follow)
    {
        var server = new Server(_ => Redirect(to));

        var (status, coverage) = await SendAsync(server, new HttpMethod(method), follow);

        Assert.Equal(HttpStatusCode.Found, status);
        Assert.Single(server.Requests);
        Assert.Equal(302, Assert.Single(coverage.Summarise()).HttpStatus);
    }

    [Fact]
    public async Task ALoop_EndsAsAGap()
    {
        var server = new Server(static _ => Redirect("https://git.example.gov.au/file"));

        var (status, coverage) = await SendAsync(server, HttpMethod.Get);

        Assert.Equal(HttpStatusCode.Found, status);
        Assert.Equal(6, server.Requests.Count);
        Assert.Single(coverage.Summarise());
    }

    /// <summary>
    /// Credentials are only sent to the server in the settings, or to the vendor's own address when the
    /// product is a cloud service. A guessed address could belong to anyone.
    /// </summary>
    [Fact]
    public async Task WithoutAServerAddress_CredentialsGoToNobodyElse()
    {
        const string Variable = "RIFFLE_TEST_NO_ADDRESS";
        string[] vendors =
        [
            "googleapis.com", "microsoft.com", "microsoftonline.com", "azure.com", "windows.net", "database.azure.com", "amazonaws.com", "slack.com",
            "buildkite.com", "box.com", "dropboxapi.com", "notion.com", "metadata.google.internal", "169.254.169.254",
        ];
        Environment.SetEnvironmentVariable(Variable, "made-up:made-up");
        try
        {
            var registry = new ConnectorRegistry();
            foreach (var type in registry.SupportedTypes)
            {
                var server = new Server(static _ => new HttpResponseMessage(HttpStatusCode.NotFound));
                var settings = new SourceSettings(Mode: "live", ProjectId: "acme", AccountId: "acme", DelegatedTokenEnvVar: Variable, UsernameEnvVar: Variable, ClientSecretEnvVar: Variable);
                var context = new ConnectorContext(new DataSourceConfig("src", "Source", type, true, settings, "", ""), HttpHandler: server);

                Assert.False((await registry.Get(type).TestConnectionAsync(context)).Ok, type);
                await Record.ExceptionAsync(() => registry.Get(type).DiscoverAsync(context));

                Assert.All(server.Requests, r => Assert.True(vendors.Any(v => r.Uri.Host == v || r.Uri.Host.EndsWith($".{v}", StringComparison.Ordinal)), $"{type} asked {r.Uri.Host}"));
            }
        }
        finally
        {
            Environment.SetEnvironmentVariable(Variable, null);
        }
    }
}
