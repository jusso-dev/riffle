using System.Net;
using System.Text;
using System.Text.Json;
using Riffle.Connectors;
using Riffle.Core.Models;
using Xunit;

namespace Riffle.Tests;

public class PagedApiTests
{
    private sealed class Server(Func<Uri, HttpResponseMessage> respond) : HttpMessageHandler
    {
        public List<Uri> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(request.RequestUri!);
            return Task.FromResult(respond(request.RequestUri!));
        }
    }

    private static HttpResponseMessage Json(string body, string? link = null)
    {
        var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        if (link is not null) response.Headers.TryAddWithoutValidation("Link", link);
        return response;
    }

    private static async Task<(List<int> Items, IReadOnlyList<CoverageGap> Gaps)> ListAsync(
        Server server, Func<ListPage, Uri?> next, string path = "/items?size=2", bool required = false)
    {
        var context = new ConnectorContext(new DataSourceConfig("s", "S", ConnectorTypes.GiteaRepo, true, new SourceSettings(), "", ""), HttpHandler: server, Coverage: new CoverageRecorder());
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, static uri => new HttpRequestMessage(HttpMethod.Get, uri));
        var items = new List<int>();
        await foreach (var item in api.ListAsync(new Uri($"https://api.example.gov.au{path}"), static root => root.Array("items"), next, CancellationToken.None, required: required)) items.Add(item.GetInt32());
        return (items, context.Coverage!.Summarise());
    }

    public static TheoryData<string> Styles => new("link", "address", "token", "offset", "total", "number");

    [Theory]
    [MemberData(nameof(Styles))]
    public async Task EveryPageIsFollowed(string style)
    {
        // The server sends two at a time, although more were asked for.
        var server = new Server(uri =>
        {
            var query = System.Web.HttpUtility.ParseQueryString(uri.Query);
            Assert.Equal("9", query["size"]);
            var start = style switch
            {
                "number" => (int.Parse(query["page"] ?? "1") - 1) * 2,
                _ => int.Parse(query["at"] ?? "0"),
            };
            var items = string.Join(',', Enumerable.Range(0, 5).Skip(start).Take(2));
            var more = start + 2 < 5;
            var to = $"/items?size=9&at={start + 2}";
            return style switch
            {
                "link" => Json($$"""{"items":[{{items}}]}""", more ? $"""<https://internal.local{to}>; rel="next", <https://internal.local/items>; rel="first" """ : """</items>; rel="next"; results="false" """),
                "address" => Json($$"""{"items":[{{items}}],"next":{{(more ? $"\"{to}\"" : "null")}}}"""),
                "token" => Json($$"""{"items":[{{items}}],"next":"{{(more ? (start + 2).ToString() : "")}}"}"""),
                _ => Json($$"""{"items":[{{items}}],"total":5}"""),
            };
        });

        var (items, gaps) = await ListAsync(server, style switch
        {
            "link" => NextPage.Link,
            "address" => NextPage.Address(static root => root.Text("next")),
            "token" => NextPage.Token("at", static root => root.Text("next")),
            "offset" => NextPage.Offset("at"),
            "total" => NextPage.Offset("at", static root => root.GetProperty("total").GetInt64()),
            _ => NextPage.PageNumber("page"),
        }, "/items?size=9");

        Assert.Equal([0, 1, 2, 3, 4], items);
        Assert.Empty(gaps);
        Assert.All(server.Requests, static uri => Assert.Equal("api.example.gov.au", uri.Host));
        Assert.Equal(style is "offset" or "number" ? 4 : 3, server.Requests.Count);
    }

    [Theory]
    [InlineData(HttpStatusCode.Forbidden)]
    [InlineData(HttpStatusCode.NotFound)]
    public async Task ALaterPageThatFails_IsAGap(HttpStatusCode status)
    {
        var server = new Server(uri => uri.Query.Contains("page=2", StringComparison.Ordinal) ? new HttpResponseMessage(status) : Json("""{"items":[1]}"""));

        var (items, gaps) = await ListAsync(server, NextPage.PageNumber("page"));

        Assert.Equal([1], items);
        Assert.Contains(gaps, static g => g.Detail.Contains("rest of that list is missing", StringComparison.Ordinal));
    }

    [Fact]
    public async Task APageThatRepeats_EndsAsAGap()
    {
        var server = new Server(static _ => Json("""{"items":[1]}""", "</items?size=2>; rel=next"));

        var (items, gaps) = await ListAsync(server, NextPage.Link);

        Assert.Equal([1], items);
        Assert.Contains("same page", Assert.Single(gaps).Detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AServerThatIgnoresThePageNumber_EndsAsAGap()
    {
        var server = new Server(static _ => Json("""{"items":[1,2]}"""));

        var (items, gaps) = await ListAsync(server, NextPage.PageNumber("page"));

        Assert.Equal([1, 2], items);
        Assert.Equal(2, server.Requests.Count);
        Assert.Contains("same page", Assert.Single(gaps).Detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ASignInPageInsteadOfData_IsAGap()
    {
        var (items, gaps) = await ListAsync(new Server(static _ => Json("<html>")), NextPage.None);

        Assert.Empty(items);
        Assert.Single(gaps);
    }

    [Fact]
    public async Task ARequiredListThatIsRefused_StopsTheSource() =>
        await Assert.ThrowsAsync<HttpRequestException>(() => ListAsync(new Server(static _ => new HttpResponseMessage(HttpStatusCode.Unauthorized)), NextPage.None, required: true));
}
