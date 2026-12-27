using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Riffle.Core.Models;

namespace Riffle.Engine;

/// <summary>
/// Opt-in, SSRF-hardened, HMAC-SHA256 signed alerts to a webhook.
/// Emits strictly masked finding summaries (zero plaintext PII or secrets) and disables
/// automatic redirects so downstream 302 responses cannot pivot into cloud metadata services.
/// </summary>
public static partial class WebhookAlertDispatcher
{
    /// <summary>Ways an address can carry the right to use it, after the question mark.</summary>
    private static readonly string[] SecretParts = ["sig", "signature", "token", "access_token", "key", "api_key", "apikey", "code", "secret", "password"];

    /// <summary>
    /// What is wrong with the setting for where alerts go, or null. It is an address, or the name of an
    /// environment variable that holds one. Anyone who can see the policy can see an address in it, so one
    /// that works like a password has to be in a variable.
    /// </summary>
    public static string? SettingProblem(string setting)
    {
        if (IsValidEnvVarName(setting)) return null;
        if (!ValidateWebhookUrl(setting, out var address, out var error)) return error;
        var parts = address!.Query.TrimStart('?').Split('&').Select(static p => p.Split('=')[0]);
        var isSecret = address.Host.StartsWith("hooks.slack", StringComparison.OrdinalIgnoreCase) ||
                       address.Host.EndsWith(".webhook.office.com", StringComparison.OrdinalIgnoreCase) ||
                       parts.Any(static p => SecretParts.Contains(p, StringComparer.OrdinalIgnoreCase));
        return isSecret ? "Anyone who has this address can post to it, so it was not saved. Put it in an environment variable on the server, such as RIFFLE_ALERT_URL, and enter that name here." : null;
    }

    private static bool TryFindAddress(string? setting, out Uri? address, out string? error)
    {
        if (!IsValidEnvVarName(setting)) return ValidateWebhookUrl(setting, out address, out error);
        address = null;
        var value = Environment.GetEnvironmentVariable(setting!.Trim());
        if (string.IsNullOrWhiteSpace(value))
        {
            error = $"The alert was not sent, because {setting.Trim()} is not set on the server.";
            return false;
        }

        if (ValidateWebhookUrl(value, out address, out _)) return (error = null) is null;
        error = $"The alert was not sent, because {setting.Trim()} does not hold an https address that alerts can go to.";
        return false;
    }

    public static bool ValidateWebhookUrl(string? rawUrl, out Uri? uri, out string? error)
    {
        uri = null;
        error = null;

        if (string.IsNullOrWhiteSpace(rawUrl))
        {
            error = "No address is set for alerts.";
            return false;
        }

        var trimmed = rawUrl.Trim();
        if (trimmed.Length > 1024)
        {
            error = "The address for alerts is longer than 1,024 characters.";
            return false;
        }

        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var parsed))
        {
            error = "The address for alerts has to be a whole address, such as https://siem.example.gov.au/hooks/riffle.";
            return false;
        }

        if (!string.IsNullOrEmpty(parsed.UserInfo))
        {
            error = "The address for alerts must not have a user name or password in it.";
            return false;
        }

        var host = parsed.DnsSafeHost;
        var isLoopback = host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
                         host.Equals("127.0.0.1", StringComparison.Ordinal) ||
                         host.Equals("::1", StringComparison.Ordinal);

        if (parsed.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase))
        {
            // HTTPS permitted (after metadata/link-local host check below)
        }
        else if (parsed.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase) && isLoopback)
        {
            // Plain HTTP allowed strictly for local loopback receivers/sidecars
        }
        else
        {
            error = "The address for alerts must use HTTPS, unless it is on this server.";
            return false;
        }

        if (IsBlockedMetadataOrLinkLocalHost(host))
        {
            error = $"Alerts cannot be sent to {host}, which is an internal address of a cloud provider.";
            return false;
        }

        uri = parsed;
        return true;
    }

    public static bool IsValidEnvVarName(string? name) =>
        !string.IsNullOrWhiteSpace(name) && EnvVarNameRegex().IsMatch(name.Trim());

    public static string ComputeHmacSha256Signature(string secret, string payloadJson)
    {
        var keyBytes = Encoding.UTF8.GetBytes(secret);
        var dataBytes = Encoding.UTF8.GetBytes(payloadJson);
        var hash = HMACSHA256.HashData(keyBytes, dataBytes);
        return $"sha256={Convert.ToHexString(hash).ToLowerInvariant()}";
    }

    /// <param name="problems">Sources that could be read before and cannot be now.</param>
    public static WebhookAlertPayload BuildScanAlertPayload(
        string workspaceId,
        ScanRecord scan,
        IReadOnlyList<FindingRecord> triggeringFindings,
        int exposureDriftCount,
        IReadOnlyList<string> problems)
    {
        var summaries = triggeringFindings
            .OrderByDescending(static f => f.RiskScore)
            .Take(25)
            .Select(static f => new WebhookAlertFindingSummary(
                Id: f.Id,
                Title: f.Title,
                Severity: f.Severity,
                RiskScore: f.RiskScore,
                Category: f.Category,
                ConnectorType: f.ConnectorType,
                RepositoryName: f.RepositoryName,
                AssetPath: f.AssetPath,
                PspfLevel: f.PspfLevel,
                DataClasses: f.DataClasses,
                Exposures: f.Exposures,
                ComplianceControls: f.ComplianceControls.Select(static c => c.ControlId).ToList(),
                MaskedSamples: f.MaskedSamples.Take(3).Select(static s => $"{s.RuleId}={s.MaskedValue}").ToList()))
            .ToList();

        var eventType = summaries.Count > 0 ? AlertEvents.Findings : problems.Count > 0 ? AlertEvents.SourceProblem : AlertEvents.AccessChanged;

        return new WebhookAlertPayload(
            SchemaVersion: "riffle.webhook.v1",
            EventType: eventType,
            Timestamp: DateTimeOffset.UtcNow.ToString("O"),
            WorkspaceId: workspaceId,
            ScanId: scan.Id,
            PostureScore: scan.PostureScore,
            NewFindingsCount: scan.NewFindingsCount,
            ExposureDriftCount: exposureDriftCount,
            TriggeringFindings: summaries,
            SovereigntyNote: "Every value in this alert is masked.",
            TriggeringFindingsCount: triggeringFindings.Count,
            Problems: problems);
    }

    public static WebhookAlertPayload BuildFailureAlertPayload(string workspaceId, ScanRecord scan, string reason, int currentPostureScore) =>
        new(
            SchemaVersion: "riffle.webhook.v1",
            EventType: AlertEvents.ScanFailed,
            Timestamp: DateTimeOffset.UtcNow.ToString("O"),
            WorkspaceId: workspaceId,
            ScanId: scan.Id,
            PostureScore: currentPostureScore,
            NewFindingsCount: 0,
            ExposureDriftCount: 0,
            TriggeringFindings: [],
            SovereigntyNote: "The scan did not finish, so this says nothing about what it would have found.",
            TriggeringFindingsCount: 0,
            Problems: [reason]);

    public static WebhookAlertPayload BuildTestAlertPayload(string workspaceId, int currentPostureScore) =>
        new(
            SchemaVersion: "riffle.webhook.v1",
            EventType: AlertEvents.Test,
            Timestamp: DateTimeOffset.UtcNow.ToString("O"),
            WorkspaceId: workspaceId,
            ScanId: null,
            PostureScore: currentPostureScore,
            NewFindingsCount: 0,
            ExposureDriftCount: 0,
            TriggeringFindings: [],
            SovereigntyNote: "This is a test. It holds no findings.",
            TriggeringFindingsCount: 0,
            Problems: []);

    public static async Task<WebhookDispatchResult> DispatchAsync(
        WorkspaceScanPolicy policy,
        WebhookAlertPayload payload,
        HttpMessageHandler? httpHandler = null,
        CancellationToken cancellationToken = default)
    {
        if (!TryFindAddress(policy.AlertWebhookUrl, out var targetUri, out var validationError))
        {
            return new WebhookDispatchResult(
                Delivered: false,
                StatusCode: null,
                Message: validationError ?? "The address for alerts is not valid.",
                EventType: payload.EventType,
                AlertFindingCount: payload.TriggeringFindingsCount,
                Signed: false);
        }

        var bodyJson = AlertMessage.Body(payload, policy.AlertFormat);

        string? signature = null;
        if (IsValidEnvVarName(policy.AlertSecretEnvVar))
        {
            var secret = Environment.GetEnvironmentVariable(policy.AlertSecretEnvVar!.Trim());
            if (!string.IsNullOrWhiteSpace(secret))
            {
                signature = ComputeHmacSha256Signature(secret, bodyJson);
            }
        }

        var what = payload.ScanId is null ? "a test alert" : "an alert";
        var unsigned = signature is null && !string.IsNullOrWhiteSpace(policy.AlertSecretEnvVar) ? $" It was not signed, because {policy.AlertSecretEnvVar} is not set on the server." : string.Empty;

        HttpClient client;
        var disposeClient = true;
        if (httpHandler is not null)
        {
            client = new HttpClient(httpHandler, disposeHandler: false);
        }
        else
        {
            var handler = new HttpClientHandler
            {
                AllowAutoRedirect = false,
            };
            client = new HttpClient(handler, disposeHandler: true);
        }

        client.Timeout = TimeSpan.FromSeconds(8);

        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, targetUri!)
            {
                Content = new StringContent(bodyJson, Encoding.UTF8, "application/json"),
            };
            req.Headers.TryAddWithoutValidation("User-Agent", "Riffle/0.1.0");
            req.Headers.TryAddWithoutValidation("X-Riffle-Event", payload.EventType);
            req.Headers.TryAddWithoutValidation("X-Riffle-Workspace", payload.WorkspaceId);
            if (signature is not null)
            {
                req.Headers.TryAddWithoutValidation("X-Riffle-Signature-256", signature);
            }

            using var resp = await client.SendAsync(req, cancellationToken);
            var statusCode = (int)resp.StatusCode;
            var ok = resp.IsSuccessStatusCode;
            var msg = ok
                ? $"Sent {what} to {targetUri!.Host}.{unsigned}"
                : $"{targetUri!.Host} refused {what} (HTTP {statusCode}).{unsigned}";

            return new WebhookDispatchResult(
                Delivered: ok,
                StatusCode: statusCode,
                Message: msg,
                EventType: payload.EventType,
                AlertFindingCount: payload.TriggeringFindingsCount,
                Signed: signature is not null);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            return new WebhookDispatchResult(
                Delivered: false,
                StatusCode: null,
                Message: $"The alert could not be sent. {ex.Message}",
                EventType: payload.EventType,
                AlertFindingCount: payload.TriggeringFindingsCount,
                Signed: signature is not null);
        }
        finally
        {
            if (disposeClient) client.Dispose();
        }
    }

    private static bool IsBlockedMetadataOrLinkLocalHost(string host)
    {
        if (host.Equals("metadata.google.internal", StringComparison.OrdinalIgnoreCase) ||
            host.Equals("metadata", StringComparison.OrdinalIgnoreCase) ||
            host.Equals("instance-data", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (IPAddress.TryParse(host, out var ip))
        {
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();

            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                var bytes = ip.GetAddressBytes();
                // Block 169.254.0.0/16 (AWS/Azure/GCP IMDS & link-local) and 0.0.0.0/8
                if ((bytes[0] == 169 && bytes[1] == 254) || bytes[0] == 0)
                {
                    return true;
                }
            }
            else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                if (ip.IsIPv6LinkLocal ||
                    host.Equals("fd00:ec2::254", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        return false;
    }

    [GeneratedRegex(@"^[A-Za-z_][A-Za-z0-9_]{0,63}$", RegexOptions.CultureInvariant)]
    private static partial Regex EnvVarNameRegex();
}
