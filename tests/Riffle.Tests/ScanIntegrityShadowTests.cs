using Riffle.Classifiers;
using Riffle.Core.Models;
using Riffle.Engine;
using Xunit;

namespace Riffle.Tests;

public sealed class ScanIntegrityShadowTests
{
    private static bool LooksUnmanaged(string repository, string path)
    {
        var classification = AustralianClassifierEngine.ClassifyText("Tax file number (TFN): 865 414 088");
        var asset = new DiscoveredAsset("a", "uri", "s", ConnectorTypes.AwsS3, "r", repository, Path.GetFileName(path), path, "text/plain", 10, DateTimeOffset.UtcNow.ToString("O"), []);
        return ShadowDataDetector.DetectForAsset(asset, null, classification, 1, [], DateTimeOffset.UtcNow).Any(static s => s.Type == "unmanaged-location");
    }

    [Theory]
    [InlineData("s3://agency-staging", "payroll.csv")]
    [InlineData("Records", "/Temp/payroll.csv")]
    [InlineData("Records", "/HR/payroll_old.csv")]
    [InlineData("Records", "/HR/PayrollExport2026.csv")]
    [InlineData("Records", "/HR/payroll - Copy (2).csv")]
    [InlineData("Records", "/HR/payroll.csv.bak")]
    public void TemporaryAndCopiedFiles_AreFlagged(string repository, string path) => Assert.True(LooksUnmanaged(repository, path));

    [Theory]
    [InlineData("Records", "/Templates/leave-form.docx")]
    [InlineData("Household Support", "/2026/applicants.csv")]
    [InlineData("Records", "/Policy/threshold-review.docx")]
    [InlineData("Copyright", "/licences/exporters.csv")]
    [InlineData("Gold Coast Office", "/miscellany/holders.csv")]
    public void OrdinaryNames_AreNotFlagged(string repository, string path) => Assert.False(LooksUnmanaged(repository, path));
}
