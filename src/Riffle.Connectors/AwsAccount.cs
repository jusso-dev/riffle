using System.Net.Http.Headers;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Signed requests to one AWS service that only read, and who in the account can use what it holds.
/// The IAM limits noted on <see cref="AwsIamDirectory"/> apply here too.
/// </summary>
internal sealed class AwsAccount(HttpClient client, ConnectorContext context, PagedApi api, AwsCredentialProvider credentials, string service, string jsonVersion = "1.1")
{
    private const string DefaultRegion = "ap-southeast-2";
    private readonly SourceSettings _settings = context.Source.Settings;
    private readonly Dictionary<string, List<AccessGrant>> _shared = new(StringComparer.Ordinal);
    private AwsIamDirectory _iam = new();

    public static PrincipalRecord AnyAccount { get; } = new("aws:any-account", "Anyone with an AWS account", "aws-account", External: true, BroadScope: true);

    /// <summary>The account being looked at, or null when AWS would not say.</summary>
    public string? Id { get; private set; }

    /// <summary>True for a stand-in such as LocalStack, which has no accounts, users or other regions.</summary>
    public bool IsStandIn => !string.IsNullOrWhiteSpace(_settings.EndpointUrl);

    private IReadOnlyList<string> ChosenRegions => (_settings.Region ?? string.Empty).Split([',', ' ', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    private string Home => ChosenRegions.FirstOrDefault() ?? DefaultRegion;

    /// <summary>Reads the account's number, users, groups, roles and their policies.</summary>
    public async Task LoadPeopleAsync(List<string> warnings, CancellationToken ct)
    {
        if (IsStandIn) return;
        Id = (await AskXmlAsync($"https://sts.{Home}.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15", "sts", Home, CoverageScopes.Identity, ct))?.Descendants().FirstOrDefault(static e => e.Name.LocalName == "Account")?.Value ?? _settings.AccountId;
        _iam = await AwsIamDirectory.LoadAsync(url => SendAsync(HttpMethod.Get, new Uri(url), "iam", "us-east-1", CoverageScopes.Identity, null, null, ct), warnings, ct);
    }

    /// <summary>
    /// The regions the source names, or every region the account uses. Data left in another region is
    /// often what nobody knows about, so being unable to list them is a gap.
    /// </summary>
    public async Task<IReadOnlyList<string>> RegionsAsync(CancellationToken ct)
    {
        if (IsStandIn || ChosenRegions.Count > 0) return IsStandIn ? [Home] : ChosenRegions;
        var answer = await AskXmlAsync($"https://ec2.{Home}.amazonaws.com/?Action=DescribeRegions&Version=2016-11-15", "ec2", Home, CoverageRecorder.NotCounted, ct);
        var regions = answer?.Descendants().Where(static e => e.Name.LocalName == "regionName").Select(static e => e.Value).Order(StringComparer.Ordinal).ToList() ?? [];
        if (regions.Count > 0) return regions;
        api.Missed(CoverageScopes.Inventory, $"AWS did not list the account's regions, so only {Home} was looked at. Allow ec2:DescribeRegions, or name the regions in the source");
        return [Home];
    }

    /// <summary>Asks one question. Returns null when there is no such thing, or when AWS refused, which is recorded.</summary>
    public async Task<JsonElement?> AskAsync(string region, string action, string body, string scope, CancellationToken ct, bool required = false)
    {
        for (var attempt = 1; ; attempt++)
        {
            using var response = await SendAsync(HttpMethod.Post, Endpoint(region), service, region, CoverageRecorder.NotCounted, body, action, ct);
            var text = await response.Content.ReadAsStringAsync(ct);
            if (response.IsSuccessStatusCode)
            {
                using var doc = JsonDocument.Parse(text.Length > 0 ? text : "{}");
                return doc.RootElement.Clone();
            }

            // Every refusal has the same status, and only the text says why.
            var reason = ReasonIn(text) ?? $"HTTP {(int)response.StatusCode}";
            if (attempt < 6 && (reason.Contains("Throttl", StringComparison.Ordinal) || reason.Contains("ThroughputExceeded", StringComparison.Ordinal) || reason.Contains("LimitExceeded", StringComparison.Ordinal)))
            {
                await Task.Delay(TimeSpan.FromMilliseconds(200 * Math.Pow(2, attempt)), ct);
                continue;
            }

            if (reason.EndsWith("NotFoundException", StringComparison.Ordinal) || reason.EndsWith("NotFound", StringComparison.Ordinal)) return null;
            var refusal = $"AWS refused {action[(action.IndexOf('.') + 1)..]} in {region} ({reason})";
            if (required) throw new HttpRequestException($"{refusal}.", null, response.StatusCode);
            if (scope != CoverageRecorder.NotCounted) api.Missed(scope, refusal);
            return null;
        }
    }

    /// <summary>Lists every item, following the marker that <paramref name="next"/> finds in each answer.</summary>
    public async IAsyncEnumerable<JsonElement> ListAsync(
        string region, string action, Func<string?, string> body, string items, Func<JsonElement, string?> next, string scope, [EnumeratorCancellation] CancellationToken ct, bool required = false)
    {
        string? marker = null;
        do
        {
            if (await AskAsync(region, action, body(marker), scope, ct, required && marker is null) is not { } answer) yield break;
            foreach (var item in answer.Array(items)) yield return item;
            var following = next(answer);
            if (following is not null && following == marker) yield break;
            marker = following;
        }
        while (!string.IsNullOrEmpty(marker));
    }

    /// <summary>Asks one of the older services, which answer in XML.</summary>
    public async Task<XDocument?> AskXmlAsync(string url, string ofService, string region, string scope, CancellationToken ct)
    {
        using var response = await SendAsync(HttpMethod.Get, new Uri(url), ofService, region, scope, null, null, ct);
        if (!response.IsSuccessStatusCode) return null;
        try
        {
            return XDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        }
        catch (System.Xml.XmlException)
        {
            api.Missed(scope, $"{new Uri(url).Host} did not answer with data");
            return null;
        }
    }

    public Uri Endpoint(string region) => IsStandIn
        ? WebDavStoreConnector.ValidateAndNormaliseEndpoint(_settings.EndpointUrl)
        : new Uri($"https://{service}.{region}.amazonaws.com/");

    /// <summary>
    /// Everyone who can take one of these actions on a resource, from their own policies and from the
    /// policy on the resource. For a key, its own policy also says whether other policies count.
    /// </summary>
    public List<AccessGrant> Readers(LiveInventory found, IReadOnlyList<string> actions, string resource, string? resourcePolicy, string target, bool policyDecides = false)
    {
        var statements = AwsPolicy.Parse(resourcePolicy ?? string.Empty).Where(s => actions.Any(s.AppliesToAction) && (s.Resources.Count == 0 || s.AppliesToResource(resource))).ToList();
        var denied = statements.Where(static s => !s.Allow && !s.HasCondition).ToList();
        var allowed = statements.Where(static s => s.Allow).ToList();
        var grants = new Dictionary<string, AccessGrant>(StringComparer.Ordinal);
        bool IsDenied(string principal) => denied.Exists(d => d.AnyPrincipal || d.AwsPrincipals.Contains(principal));

        if (!policyDecides || allowed.Exists(s => s.AwsPrincipals.Any(p => AwsPolicy.IsAccountRoot(p) && (Id is null || AwsPolicy.AccountOf(p) == Id))))
        {
            foreach (var (who, policy) in _iam.Allowed(actions, resource).Where(g => !IsDenied(g.Who.Id)))
            {
                foreach (var member in who.MemberIds ?? [])
                {
                    if (_iam.Principals.TryGetValue(member, out var known)) found.Know(known);
                }

                grants[who.Id] = found.Grant(who, "iam-policy", target, summary: $"The IAM policy {policy} lets {who.DisplayName} read it");
            }
        }

        foreach (var statement in allowed)
        {
            if (statement.AnyPrincipal)
            {
                var who = statement.ScopedByCondition ? new PrincipalRecord("aws:limited", "Callers who meet a condition in the policy on it", "group") : AnyAccount;
                if (!denied.Exists(static d => d.AnyPrincipal)) grants[who.Id] = found.Grant(who, statement.ScopedByCondition ? "resource-policy" : "aws-any-account", target);
            }

            foreach (var principal in statement.AwsPrincipals)
            {
                var isOutside = AwsPolicy.AccountOf(principal) is { } account && Id is not null && account != Id;

                // Naming its own account only passes the decision on to IAM.
                if (IsDenied(principal) || (!isOutside && AwsPolicy.IsAccountRoot(principal))) continue;
                var who = _iam.Principals.GetValueOrDefault(principal) ?? new PrincipalRecord(principal, isOutside ? $"Another AWS account ({principal})" : principal, isOutside ? "aws-account" : "role", External: isOutside);
                grants.TryAdd(who.Id, found.Grant(who, isOutside ? "cross-account-policy" : "resource-policy", target));
            }
        }

        // Most things in an account have the same readers, so they share one list.
        var key = string.Join('\n', grants.Values.Select(static g => $"{g.PrincipalId}|{g.Mechanism}").Order(StringComparer.Ordinal));
        if (!_shared.TryGetValue(key, out var list)) _shared[key] = list = [.. grants.Values];
        return list;
    }

    /// <summary>Writes tags out, and returns the highest protective marking among them.</summary>
    public static string? AppendTags(StringBuilder text, IEnumerable<(string? Key, string? Value)> tags)
    {
        string? label = null;
        foreach (var (key, value) in tags)
        {
            if (string.IsNullOrWhiteSpace(key) || string.IsNullOrWhiteSpace(value)) continue;
            text.Append("TAG_").Append(Key(key)).Append('=').Append(value.ReplaceLineEndings(" ")).Append('\n');
            if (PspfLevels.TryParseLabel(value) is { } marking && PspfLevels.Rank(marking) > PspfLevels.Rank(label)) label = marking;
        }

        return label;
    }

    /// <summary>Turns a name such as "OwnerTfn" into OWNER_TFN, so that its words can be told apart.</summary>
    public static string Key(string name)
    {
        var text = new StringBuilder();
        for (var i = 0; i < name.Length; i++)
        {
            if (!char.IsLetterOrDigit(name[i]))
            {
                if (text.Length > 0 && text[^1] != '_') text.Append('_');
                continue;
            }

            if (i > 0 && char.IsUpper(name[i]) && char.IsLower(name[i - 1])) text.Append('_');
            text.Append(char.ToUpperInvariant(name[i]));
        }

        return text.ToString().Trim('_');
    }

    /// <summary>AWS writes times as seconds, with a fraction.</summary>
    public static string? Time(JsonElement item, string property) =>
        item.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.Number ? DateTimeOffset.FromUnixTimeMilliseconds((long)(value.GetDouble() * 1000)).ToString("O") : null;

    /// <summary>Writes the parts of a question as JSON, leaving out any that are null.</summary>
    public static string Body(params (string Name, object? Value)[] parts)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            foreach (var (name, value) in parts)
            {
                if (value is null) continue;
                writer.WritePropertyName(name);
                if (value is int number) writer.WriteNumberValue(number);
                else if (value is bool flag) writer.WriteBooleanValue(flag);
                else if (value is JsonElement json) json.WriteTo(writer);
                else writer.WriteStringValue(value.ToString());
            }

            writer.WriteEndObject();
        }

        return Encoding.UTF8.GetString(stream.ToArray());
    }

    private async Task<HttpResponseMessage> SendAsync(HttpMethod method, Uri uri, string ofService, string region, string scope, string? body, string? action, CancellationToken ct)
    {
        var signIn = await credentials.GetAsync(client, _settings, Home, ct);
        var bytes = body is null ? [] : Encoding.UTF8.GetBytes(body);
        return await RetryHelper.SendWithRetryAsync(
            client,
            () =>
            {
                var request = new HttpRequestMessage(method, uri).ForCoverage(scope);
                if (body is not null) request.Content = new ByteArrayContent(bytes) { Headers = { ContentType = new MediaTypeHeaderValue($"application/x-amz-json-{jsonVersion}") } };
                if (action is not null) request.Headers.TryAddWithoutValidation("X-Amz-Target", action);
                AwsSigV4Signer.SignRequest(request, signIn, region, ofService, bytes);
                return request;
            },
            cancellationToken: ct);
    }

    private static string? ReasonIn(string text)
    {
        try
        {
            using var doc = JsonDocument.Parse(text);
            return (doc.RootElement.Text("__type") ?? doc.RootElement.Text("code"))?.Split('#')[^1];
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
