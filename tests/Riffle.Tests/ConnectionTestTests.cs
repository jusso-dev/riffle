using System.Net;
using System.Text;
using Riffle.Connectors;
using Riffle.Core.Models;
using Xunit;

namespace Riffle.Tests;

public sealed class ConnectionTestTests
{
    private const string Variable = "RIFFLE_TEST_CONNECTION_SIGN_IN";

    // These read files on the server, or sign each request for AWS, which has no page for visitors.
    private static readonly string[] Others =
    [
        ConnectorTypes.LocalFs, ConnectorTypes.SqliteDb, ConnectorTypes.PostgreSql, ConnectorTypes.MySql, ConnectorTypes.SqlServer, ConnectorTypes.MongoDb, ConnectorTypes.GitRepo, ConnectorTypes.AwsS3, ConnectorTypes.AwsDynamoDb,
        ConnectorTypes.AwsKmsPosture, ConnectorTypes.AwsRdsPosture, ConnectorTypes.AwsSecretsMgr, ConnectorTypes.AwsSsmParams,
    ];

    /// <summary>Pages that servers show to anyone, so an answer from one says nothing about the sign-in.</summary>
    private static readonly string[] Public =
    [
        "/", "/api", "/health", "/version", "/api/health", "/api/version", "/api/0/", "/api/system/status", "/api/system/ping", "/api/v1/version",
        "/api/v1/health", "/api/v2/monitor/health", "/v1/version", "/v1/info", "/v1/sys/health", "/v1/status/leader", "/v3/maintenance/status", "/service/rest/v1/status",
    ];

    public static TheoryData<string> Types()
    {
        Environment.SetEnvironmentVariable(Variable, "wrong");
        var types = new TheoryData<string>();
        foreach (var type in new ConnectorRegistry().SupportedTypes.Where(static t => !Others.Contains(t))) types.Add(type);
        return types;
    }

    [Theory]
    [MemberData(nameof(Types))]
    public async Task AWrongPasswordNeverPasses(string type)
    {
        var asked = new List<string>();
        var result = await TestAsync(type, request =>
        {
            asked.Add(request.RequestUri!.AbsoluteUri);
            if (request.RequestUri.Host.StartsWith("login.", StringComparison.Ordinal)) return Json("""{"access_token":"t","expires_in":3600}""");
            var isScannedAtTheTop = type is ConnectorTypes.PostgRestApi or ConnectorTypes.ClickHouseDb or ConnectorTypes.WebDavStore;
            return Public.Contains(request.RequestUri.AbsolutePath) && !isScannedAtTheTop ? Json("{}") : new HttpResponseMessage(HttpStatusCode.Unauthorized);
        });

        Assert.False(result.Ok, $"passed after asking only {string.Join(", ", asked)}");
        Assert.NotEmpty(asked);
        Assert.Contains("did not accept the sign-in", result.Message, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(Types))]
    public async Task SampleDataSaysSoAndContactsNothing(string type)
    {
        var result = await TestAsync(type, static _ => throw new InvalidOperationException("Sample data must not contact anything."), SourceModes.Sample);
        Assert.True(result.Ok);
        Assert.Equal("This source holds made-up sample data, so there is nothing to connect to.", result.Message);
    }

    [Theory]
    [InlineData(HttpStatusCode.Forbidden, "service.example.gov.au refused. The sign-in may be wrong, or its account may not be allowed to read this (HTTP 403).")]
    [InlineData(HttpStatusCode.NotFound, "service.example.gov.au answered, but Sentry is not at this address. Check the address, including its path (HTTP 404).")]
    [InlineData(HttpStatusCode.NonAuthoritativeInformation, "service.example.gov.au did not accept the sign-in. Check it, and that it has not expired.")]
    [InlineData(HttpStatusCode.NotImplemented, "service.example.gov.au has a problem of its own (HTTP 501). Try again later.")]
    public async Task ARefusalSaysWhatToDo(HttpStatusCode status, string message)
    {
        var result = await TestAsync(ConnectorTypes.SentryEvents, _ => new HttpResponseMessage(status));
        Assert.False(result.Ok);
        Assert.Equal(message, result.Message);
    }

    [Fact]
    public async Task ASignInPageIsNotAnAnswer()
    {
        var result = await TestAsync(ConnectorTypes.SentryEvents, static _ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("<html>Sign in</html>", Encoding.UTF8, "text/html") });
        Assert.False(result.Ok);
        Assert.StartsWith("service.example.gov.au answered with a web page and not with data.", result.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(HttpRequestError.NameResolutionError, "There is no server called service.example.gov.au. Check the address.")]
    [InlineData(HttpRequestError.ConnectionError, "Nothing answered at service.example.gov.au. Check the address, and that Riffle's server can reach it.")]
    [InlineData(HttpRequestError.SecureConnectionError, "Riffle could not make a secure connection to service.example.gov.au. Its certificate may have expired, or be one this server does not trust.")]
    public void AFailureNamesTheServer(HttpRequestError error, string message)
    {
        var result = ConnectionTest.Failed("Sentry", new HttpRequestException(error), "service.example.gov.au");
        Assert.False(result.Ok);
        Assert.Equal(message, result.Message);
    }

    [Fact]
    public async Task ACouchDbAccountThatCannotListDatabasesCanNameThem()
    {
        HttpResponseMessage Answer(HttpRequestMessage request) => request.Headers.Authorization is null
            ? new HttpResponseMessage(HttpStatusCode.Unauthorized)
            : request.RequestUri!.AbsolutePath switch
            {
                "/_all_dbs" => new HttpResponseMessage(HttpStatusCode.Forbidden),
                "/grants" => Json("""{"db_name":"grants"}"""),
                "/grants/_security" => Json("""{"admins":{"names":["amy"],"roles":[]},"members":{"names":["ben"],"roles":[]}}"""),
                _ => new HttpResponseMessage(HttpStatusCode.NotFound),
            };

        Environment.SetEnvironmentVariable(Variable, "wrong");
        Assert.False((await TestAsync(ConnectorTypes.CouchDbStore, Answer)).Ok);
        Assert.True((await TestAsync(ConnectorTypes.CouchDbStore, Answer, names: ["grants"])).Ok);
        var inventory = await new CouchDbStoreConnector().DiscoverAsync(Context(ConnectorTypes.CouchDbStore, Answer, SourceModes.Live, ["grants"]));
        Assert.Contains(inventory.Assets, static a => a.RepositoryName.Contains("grants", StringComparison.Ordinal));
    }

    private static Task<ConnectorTestResult> TestAsync(string type, Func<HttpRequestMessage, HttpResponseMessage> answer, string mode = SourceModes.Live, IReadOnlyList<string>? names = null) =>
        new ConnectorRegistry().Get(type).TestConnectionAsync(Context(type, answer, mode, names));

    private static ConnectorContext Context(string type, Func<HttpRequestMessage, HttpResponseMessage> answer, string mode, IReadOnlyList<string>? names)
    {
        var isMicrosoft365 = type is ConnectorTypes.M365SharePoint or ConnectorTypes.M365TeamsMail or ConnectorTypes.AzureBlob;
        var hasOwnAddress = type.StartsWith("gcp-", StringComparison.Ordinal) || type.StartsWith("gcs-", StringComparison.Ordinal) || type is ConnectorTypes.BigQueryWarehouse;
        var now = DateTimeOffset.UtcNow.ToString("O");
        return new ConnectorContext(
            new DataSourceConfig("src", "Source", type, true, new SourceSettings(
                Mode: mode, EndpointUrl: hasOwnAddress ? null : "https://service.example.gov.au/", DelegatedTokenEnvVar: Variable, ProjectId: "my-project",
                SubscriptionId: "11111111-1111-1111-1111-111111111111", IncludeSites: names, AuthMode: isMicrosoft365 ? "SERVICE_PRINCIPAL" : null,
                TenantId: "22222222-2222-2222-2222-222222222222", ClientId: "33333333-3333-3333-3333-333333333333", ClientSecretEnvVar: isMicrosoft365 ? Variable : null), now, now),
            HttpHandler: new Answers(answer));
    }

    private static HttpResponseMessage Json(string text) => new(HttpStatusCode.OK) { Content = new StringContent(text, Encoding.UTF8, "application/json") };

    private sealed class Answers(Func<HttpRequestMessage, HttpResponseMessage> answer) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => Task.FromResult(answer(request));
    }
}
