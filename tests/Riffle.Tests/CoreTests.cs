using System.Text.Json;
using Riffle.Classifiers;
using Riffle.Core;
using Riffle.Core.Compliance;
using Riffle.Core.Concurrency;
using Riffle.Core.Models;
using Riffle.Core.Security;
using Riffle.Core.Serialization;
using Xunit;

namespace Riffle.Tests;

public sealed class CoreTests
{
    [Fact]
    public void Words_ReadAsSentencesInTheReadersTimeZone()
    {
        Assert.Equal("1 entry", Words.Count(1, "entry", "entries"));
        Assert.Equal("1,200 items", Words.Count(1200, "item"));
        var eastern = TimeZoneInfo.CreateCustomTimeZone("test", TimeSpan.FromHours(11), "test", "test");
        Assert.Equal("26 December 2026, 4:39 pm (UTC+11:00)", Words.Moment("2026-12-26T05:39:00Z", eastern));
        Assert.Equal("26 December 2026, 5:39 am (UTC)", Words.Moment("2026-12-26T05:39:00Z", TimeZoneInfo.Utc));
        Assert.Equal("Not known", Words.Moment(null));
    }

    [Fact]
    public void MaskSensitiveValue_NeverLeaksPlaintextOrPrivateKeys()
    {
        Assert.Equal("[REDACTED]", SecurityHelpers.MaskSensitiveValue("12345678"));
        Assert.Equal("12****89", SecurityHelpers.MaskSensitiveValue("123456789"));
        Assert.Equal("AKIA****MPLE", SecurityHelpers.MaskSensitiveValue("AKIAIOSFODNN7EXAMPLE"));
        Assert.Equal(
            "[REDACTED PRIVATE KEY]",
            SecurityHelpers.MaskSensitiveValue("-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----"));
        Assert.Equal(
            "[REDACTED AZURE CREDENTIAL]",
            SecurityHelpers.MaskSensitiveValue("DefaultEndpointsProtocol=https;AccountKey=secret123"));
    }

    [Fact]
    public void AHashOfAnIdentifierIsNeverStored()
    {
        const string tfn = "123456782";
        var same = SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.AuTfn, tfn);
        Assert.Equal(same, SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.AuTfn, tfn));
        Assert.NotEqual(same, SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.AuTfn, "876543210"));

        // Nine digits can all be tried in seconds, so anything worked out from the value alone gives it away.
        Assert.NotEqual(same, SecurityHelpers.Sha256Hex($"riffle-hit:v1:{ClassifierRuleIds.AuTfn}:{tfn}")[..16]);

        var result = AustralianClassifierEngine.ClassifyText($"tfn: {tfn}", "staff.txt");
        Assert.NotEmpty(Assert.Single(result.Hits).ValueFingerprint);
        var json = JsonSerializer.Serialize(result, RiffleJsonContext.Default.ClassificationResult);
        Assert.DoesNotContain("ingerprint", json, StringComparison.Ordinal);
        Assert.Equal("12****82", Assert.Single(JsonSerializer.Deserialize(json, RiffleJsonContext.Default.ClassificationResult)!.Hits).MaskedValue);
    }

    [Fact]
    public void CsvAndHtmlHelpers_NeutraliseFormulasAndEscapeTags()
    {
        Assert.Equal("'=CMD|' /C calc'!A0", SecurityHelpers.NeutralizeSpreadsheetFormula("=CMD|' /C calc'!A0"));
        Assert.Equal("'+SUM(A1:A2)", SecurityHelpers.NeutralizeSpreadsheetFormula("+SUM(A1:A2)"));
        Assert.Equal("safe-value", SecurityHelpers.NeutralizeSpreadsheetFormula("safe-value"));

        var csv = SecurityHelpers.FormatCsv(
            ["Asset", "Notes"],
            [["=EVIL()", "Contains \"quotes\", commas, and\nnewlines"]]);
        Assert.Equal("Asset,Notes\n'=EVIL(),\"Contains \"\"quotes\"\", commas, and\nnewlines\"", csv);

        Assert.Equal(
            "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt; &amp; &#39;ok&#39;",
            SecurityHelpers.EscapeHtml("<script>alert(\"xss\")</script> & 'ok'"));
    }

    [Fact]
    public async Task BoundedConcurrency_PreservesOrderUnderConcurrencyLimit()
    {
        var active = 0;
        var peak = 0;
        var results = await BoundedConcurrency.MapAsync(
            [1, 2, 3, 4, 5, 6],
            maxConcurrency: 2,
            async (item, _, ct) =>
            {
                var current = Interlocked.Increment(ref active);
                Interlocked.Exchange(ref peak, Math.Max(peak, current));
                await Task.Delay((7 - item) * 10, ct);
                Interlocked.Decrement(ref active);
                return item * 10;
            });

        Assert.Equal([10, 20, 30, 40, 50, 60], results);
        Assert.True(peak <= 2);
    }

    [Fact]
    public void SourceGeneratedJsonContext_RoundTripsCamelCaseWithoutReflection()
    {
        var health = new HealthResponse(
            "ok",
            "Riffle Sovereign DSPM",
            "0.2.0",
            ".NET 11 Native AOT",
            new SovereigntyPosture(true, false, false, "Customer-controlled local storage"),
            false,
            "2026-12-25T05:00:00Z");

        var json = JsonSerializer.Serialize(health, RiffleJsonContext.Default.HealthResponse);
        Assert.Contains("\"outboundTelemetryEnabled\":false", json);
        var roundTrip = JsonSerializer.Deserialize(json, RiffleJsonContext.Default.HealthResponse);
        Assert.NotNull(roundTrip);
        Assert.Equal(health.Runtime, roundTrip!.Runtime);
    }
}
