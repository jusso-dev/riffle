using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Reads one kind of resource across an Azure subscription, and who its roles let in. It only asks
/// Azure Resource Manager to list and show, never to change anything or to hand over a key.
/// </summary>
internal sealed class AzureSubscription
{
    private const string TokenVariable = "RIFFLE_AZURE_ARM_TOKEN";
    private readonly HttpClient _client;
    private readonly EntraTokenProvider _tokens;
    private readonly SourceSettings _settings;
    private readonly PagedApi _api;
    private readonly CancellationToken _ct;
    private readonly Uri _server;
    private readonly bool _hasReadyToken;

    private AzureSubscription(HttpClient client, EntraTokenProvider tokens, ConnectorContext context, string itemKinds, string token, bool hasReadyToken, CancellationToken ct)
    {
        (_client, _tokens, _settings, _ct, _hasReadyToken) = (client, tokens, context.Source.Settings, ct, hasReadyToken);
        _server = Endpoint(_settings);
        _api = new PagedApi(client, context, uri =>
        {
            var request = new HttpRequestMessage(HttpMethod.Get, uri);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            return request;
        });
        Found = new LiveInventory(context, _api, itemKinds);
        Directory = new EntraDirectory();
        Access = new AzureAccess(Directory, (path, scope) => ListAsync(path, scope));
    }

    public LiveInventory Found { get; }

    public EntraDirectory Directory { get; }

    public AzureAccess Access { get; }

    /// <summary>Azure Resource Manager, or the address set for another Azure cloud.</summary>
    public static Uri Endpoint(SourceSettings settings) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(string.IsNullOrWhiteSpace(settings.EndpointUrl) ? EntraRestClient.ArmBase : settings.EndpointUrl);

    public static async Task<AzureSubscription> OpenAsync(HttpClient client, EntraTokenProvider tokens, ConnectorContext context, string itemKinds, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(context.Source.Settings.SubscriptionId)) throw new InvalidOperationException("Enter the ID of the Azure subscription to read.");
        var (token, identity) = await tokens.GetWithEnvironmentTokenAsync(client, context.Source.Settings, EntraRestClient.ArmBase, TokenVariable, ct);
        return new AzureSubscription(client, tokens, context, itemKinds, token, identity.StartsWith("env:", StringComparison.Ordinal), ct);
    }

    /// <summary>Checks that Riffle can sign in and list one kind of resource.</summary>
    public static Task<ConnectorTestResult> TestAsync(ConnectorContext context, EntraTokenProvider tokens, string product, string type, string version, CancellationToken ct) =>
        ConnectionTest.CheckAsync(context, product, async client =>
        {
            var azure = await OpenAsync(client, tokens, context, product, ct);
            await foreach (var _ in azure.ListAsync(azure.PathTo(type, version), CoverageScopes.Inventory, required: true)) break;
            return product;
        }, ct);

    /// <summary>
    /// Lists every resource of one kind, such as "Microsoft.KeyVault/vaults", leaving out any the
    /// source is not set to read. Roles are loaded once there is something to use them on.
    /// </summary>
    public async IAsyncEnumerable<(string Id, string Name, JsonElement Resource)> ResourcesAsync(string type, string version)
    {
        var only = (_settings.StorageAccountAllowlist ?? _settings.BucketAllowlist ?? []).Select(static n => n.Trim()).Where(static n => n.Length > 0).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var isFirst = true;
        await foreach (var resource in ListAsync(PathTo(type, version), CoverageScopes.Inventory, required: true))
        {
            if (resource.Text("id") is not { Length: > 0 } id || resource.Text("name") is not { Length: > 0 } name || (only.Count > 0 && !only.Contains(name))) continue;
            if (isFirst) await Access.LoadRolesAsync(_settings.SubscriptionId!.Trim());
            isFirst = false;
            yield return (id, name, resource);
        }
    }

    public IAsyncEnumerable<JsonElement> ListAsync(string path, string scope = CoverageScopes.Inventory, bool required = false) =>
        _api.ListAsync(new Uri(_server, path), PagedApi.In("value"), static page => page.Root.Text("nextLink") is { Length: > 0 } next ? new Uri(page.Uri, next) : null, _ct, scope, required);

    public Task<JsonElement?> GetAsync(string path, string scope) => _api.GetAsync(new Uri(_server, path), _ct, scope);

    /// <summary>Finishes the inventory with the names and members that only Microsoft Entra ID knows.</summary>
    public async Task<ConnectorInventory> BuildAsync()
    {
        if (Access.ObjectIds.Count > 0)
        {
            if (_hasReadyToken)
            {
                _api.Missed(CoverageScopes.Identity, "A ready-made Azure token cannot look people up in Microsoft Entra ID, so they are shown by number and groups are shown without their members");
            }
            else
            {
                using var graph = EntraRestClient.ForGraph(_client, _tokens, _settings, EntraTokenProvider.AzureSecretVariable);
                await Directory.ResolveNamesAsync(graph, Access.ObjectIds, _ct);
                await Directory.ExpandGroupsAsync(graph, _ct);
            }
        }

        return Directory.Complete(Found.Build());
    }

    public void Missed(string scope, string detail) => _api.Missed(scope, detail);

    /// <summary>Azure writes the same region as "Australia East" in some places and "australiaeast" in others.</summary>
    public static string? Region(string? location) =>
        string.IsNullOrWhiteSpace(location) ? null : string.Concat(location.Where(char.IsLetterOrDigit)).ToLowerInvariant();

    /// <summary>Where to look at a resource in the Azure portal.</summary>
    public static string Portal(string id) => $"https://portal.azure.com/#resource{id}/overview";

    /// <summary>Adds a resource's tags to its text, and returns the highest protective marking among them.</summary>
    public static string? AppendTags(StringBuilder text, JsonElement resource) =>
        AwsAccount.AppendTags(text, resource.Object("tags")?.EnumerateObject().Select(static t => ((string?)t.Name, t.Value.ValueKind == JsonValueKind.String ? t.Value.GetString() : null)) ?? []);

    /// <summary>
    /// Says which networks can connect, and why that is a concern when it is all of them. Azure treats
    /// a missing setting as open.
    /// </summary>
    public static (string Networks, string? Concern) Reach(string? publicAccess, bool isLimited) =>
        string.Equals(publicAccess, "Disabled", StringComparison.OrdinalIgnoreCase) ? ("Private connections only", null)
        : string.Equals(publicAccess, "SecuredByPerimeter", StringComparison.OrdinalIgnoreCase) ? ("Its network security perimeter", null)
        : isLimited ? ("Chosen networks", null)
        : ("Any network", "Its network rules let anyone on the internet connect, and they are then only asked to sign in");

    private string PathTo(string type, string version) => $"/subscriptions/{Uri.EscapeDataString(_settings.SubscriptionId!.Trim())}/providers/{type}?api-version={version}";
}
