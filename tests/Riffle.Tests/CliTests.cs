using System.Text;
using System.Text.Json;
using Riffle.Core.Models;
using Riffle.Core.Serialization;
using Riffle.Engine;
using Riffle.Engine.Store;
using Riffle.Server;
using Xunit;

namespace Riffle.Tests;

/// <summary>Builds pass or fail on these exit codes, so nothing that stops a check may look like a pass.</summary>
public sealed class CliTests : IDisposable
{
    private readonly DirectoryInfo _folder = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"riffle-cli-{Guid.NewGuid():N}"));

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        _folder.Delete(recursive: true);
    }

    [Theory]
    [InlineData("scan --path {0} --fail-onn high", "scan has no option '--fail-onn'. Did you mean '--fail-on'?")]
    [InlineData("scan --path {0} --fail-on hihg", "--fail-on must be critical, high, medium or low.")]
    [InlineData("scan --path {0} --fail-on", "--fail-on needs a value")]
    [InlineData("scan --path {0} --out --fail-on high", "--out needs a value")]
    [InlineData("scan --path {0} --fail-on high --fail-on low", "--fail-on was given twice.")]
    [InlineData("scan --path {0} --format jsn", "There is no format 'jsn'. Did you mean 'json'?")]
    [InlineData("scan --path {0} --format assessor-pack", "Say where to write it, with --out <file>.")]
    [InlineData("scan {0}", "scan has no option")]
    [InlineData("scan", "Say what to scan")]
    [InlineData("scan --path {0}/missing", "There is no folder at")]
    [InlineData("scan --path {0} --policy {0}/missing.json", "There is no file at")]
    [InlineData("scna --path {0}", "There is no command 'scna'. Did you mean 'scan'?")]
    [InlineData("classify --file {0}/missing.txt", "There is no file at")]
    [InlineData("classify --file {0}/staff.csv --max-bytes lots", "--max-bytes must be a whole number")]
    [InlineData("diff --baseline {0}/staff.csv --current {0}/staff.csv --fail-on high", "That is not the JSON Riffle expects.")]
    [InlineData("residency-check --db {0}/missing.db", "There is no database at")]
    [InlineData("residency-check --db {0}/riffle.db --workspace defualt --fail-on-offshore", "There is no workspace 'defualt'. Did you mean 'default'?")]
    [InlineData("residency-check --db {0}/riffle.db --fail-on-offshor", "Did you mean '--fail-on-offshore'?")]
    [InlineData("residency-check --db {0}/riffle.db --workspace never-scanned --fail-on-offshore", "No scan has finished in the workspace 'never-scanned'")]
    [InlineData("compliance-check --db {0}/riffle.db --workspace never-scanned --fail-on-non-compliant", "No scan has finished")]
    [InlineData("compliance-check --db {0}/riffle.db --framework NOPE", "NOPE")]
    [InlineData("ndb-check --db {0}/riffle.db --workspace never-scanned --fail-on-eligible", "No scan has finished")]
    [InlineData("irap-score --db {0}/riffle.db --min-score 200", "--min-score must be a whole number from 0 to 100.")]
    [InlineData("irap-score --db {0}/riffle.db --workspace default --all-workspaces", "Use --workspace or --all-workspaces, and not both.")]
    [InlineData("ndb-check --db {0}/riffle.db --format xml", "--format must be json or csv.")]
    [InlineData("audit-verify --db {0}/staff.csv", "The database could not be opened.")]
    public async Task ACheckThatCannotBeMadeIsNeverAPass(string typed, string message)
    {
        await PrepareAsync();
        var (code, _, error) = await RunAsync(typed);
        Assert.Contains(message, error, StringComparison.Ordinal);
        Assert.Equal(Cli.NotDone, code);
    }

    [Theory]
    [InlineData("scan --path {0} --fail-on high", 3, "Failed: 1 finding is high or worse.")]
    [InlineData("scan --path={0} --fail-on=high --format=csv", 3, "Failed: 1 finding is high or worse.")]
    [InlineData("scan --path {0}/clean --fail-on low", 0, "")]
    [InlineData("classify {0}/staff.csv --fail-on high", 3, "Failed: 1 match is high or worse.")]
    [InlineData("classify --file {0}/staff.csv", 0, "")]
    [InlineData("classify --file {0}/staff.csv --policy {0}/no-tfn.json --fail-on high", 0, "")]
    [InlineData("classify --file {0}/photo.png --fail-on low", 0, "photo.png could not be inspected, so this does not mean that it is clean.")]
    [InlineData("compliance-check --db {0}/riffle.db", 0, "")]
    [InlineData("compliance-check --db {0}/riffle.db --fail-on-fail", 3, "issues in the workspace 'default'.")]
    [InlineData("compliance-check --db {0}/riffle.db --min-readiness 100", 3, "and 100% was asked for.")]
    [InlineData("residency-check --db {0}/riffle.db --fail-on-offshore", 0, "The location of 1 sensitive item is not known, so this does not show that all of them are onshore.")]
    [InlineData("residency-check --db {0}/riffle.db --fail-on-unverified", 3, "Say where each source is hosted.")]
    [InlineData("residency-check --db {0}/riffle.db --all-workspaces --format csv", 0, "")]
    [InlineData("irap-score --db {0}/riffle.db --min-score 100", 3, "and 100 was asked for.")]
    [InlineData("ndb-check --db {0}/riffle.db", 0, "")]
    [InlineData("audit-verify --db {0}/riffle.db", 0, "")]
    [InlineData("db-check {0}/riffle.db", 0, "")]
    [InlineData("policy-validate {0}/no-tfn.json", 0, "")]
    [InlineData("policy-validate {0}/staff.csv", 2, "The policy cannot be used.")]
    [InlineData("verify-signature {0}/no-tfn.json", 2, "The evidence cannot be relied on.")]
    [InlineData("info", 0, "")]
    public async Task ACheckSaysWhyItFailed(string typed, int expected, string message)
    {
        await PrepareAsync();
        var (code, output, error) = await RunAsync(typed);
        if (message.Length == 0) Assert.Empty(error);
        else Assert.Contains(message, error, StringComparison.Ordinal);
        Assert.Equal(expected, code);
        Assert.DoesNotContain("123 456 782", output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task EveryReportCanBeWritten()
    {
        await PrepareAsync();
        var (_, help, _) = await RunAsync("scan --help");
        var formats = help.Split("What to write: ")[1].Split(". The default")[0].Split(", ");
        Assert.True(formats.Length > 15);
        foreach (var format in formats)
        {
            var file = Path.Combine(_folder.FullName, $"report-{format}");
            var (code, output, _) = await RunAsync($"scan --path {{0}}/clean --format {format} --out {file}");
            Assert.Equal(Cli.Done, code);
            Assert.StartsWith("Checked 1 item and found 0 problems. Wrote ", output, StringComparison.Ordinal);
            Assert.True(new FileInfo(file).Length > 0 || format == "ndjson", format); // One line for each finding, and there are none.
        }

        Assert.Equal(Cli.Done, (await RunAsync($"pack-verify {_folder.FullName}/report-assessor-pack")).Code);
    }

    [Fact]
    public async Task TextOnStandardInputCanBeChecked()
    {
        var output = new StringWriter();
        var error = new StringWriter();
        var code = await Cli.RunAsync(["classify", "--file", "-", "--filename", "staff.csv", "--fail-on", "high"], output, error, static () => new MemoryStream(Encoding.UTF8.GetBytes("tfn\n123 456 782\n")));
        Assert.Equal(Cli.CheckFailed, code);
        Assert.Equal("12****82", Assert.Single(JsonSerializer.Deserialize(output.ToString(), RiffleJsonContext.Default.ClassificationResult)!.Hits).MaskedValue);
    }

    [Fact]
    public async Task HelpNamesEveryCommandAndOption()
    {
        var (code, help, _) = await RunAsync("--help");
        Assert.Equal(Cli.Done, code);
        foreach (var name in new[] { "serve", "scan", "classify", "diff", "compliance-check", "residency-check", "ndb-check", "irap-score", "audit-verify", "db-check", "pack-verify", "verify-signature", "policy-validate", "healthcheck", "info" })
        {
            Assert.Contains($"\n  {name} ", help.ReplaceLineEndings("\n"), StringComparison.Ordinal);
            Assert.Contains("Usage: Riffle.Server " + name, (await RunAsync($"{name} --help")).Output, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void AServerIsNotStartedWithAMistypedOption()
    {
        var error = new StringWriter();
        Assert.Null(Cli.ReadServerOptions(["--prot", "9000"], new RiffleServerOptions(), error));
        Assert.Contains("Did you mean '--port'?", error.ToString(), StringComparison.Ordinal);
        Assert.Null(Cli.ReadServerOptions(["--port", "many"], new RiffleServerOptions(), error));

        var options = Cli.ReadServerOptions(["--port", "9000", "--bootstrap-demo"], new RiffleServerOptions(Host: "127.0.0.2"), error)!;
        Assert.Equal(("127.0.0.2", 9000, true), (options.Host, options.Port, options.AutoBootstrapDemo));
    }

    [Fact]
    public async Task SignedEvidenceShowsWhoMadeIt()
    {
        await PrepareAsync();
        var keyFile = Path.Combine(_folder.FullName, "keys", "ours.pem");
        using var ours = EvidenceSigner.Open(keyFile, create: true, out var isNew);
        Assert.True(isNew);
        if (!OperatingSystem.IsWindows()) Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(keyFile));
        using (var again = EvidenceSigner.Open(keyFile, create: true, out isNew)) Assert.Equal((ours.Fingerprint, false), (again.Fingerprint, isNew));
        Assert.Matches("^([0-9A-F]{4} ){7}[0-9A-F]{4}$", ours.Fingerprint);
        var key = ours.Fingerprint.Replace(" ", string.Empty, StringComparison.Ordinal);
        using var theirs = EvidenceSigner.Create();
        var other = theirs.Fingerprint.Replace(" ", string.Empty, StringComparison.Ordinal);

        foreach (var (format, check) in new[] { ("json", "verify-signature"), ("assessor-pack", "pack-verify") })
        {
            Assert.Equal(Cli.Done, (await RunAsync($"scan --path {{0}}/clean --format {format} --out {{0}}/signed --sign-with {keyFile}")).Code);
            Assert.Equal(Cli.Done, (await RunAsync($"scan --path {{0}}/clean --format {format} --out {{0}}/plain")).Code);

            var (code, output, error) = await RunAsync($"{check} {{0}}/signed");
            Assert.Equal(Cli.Done, code);
            Assert.Contains($"It is signed with the key {ours.Fingerprint}.", error, StringComparison.Ordinal);
            Assert.Contains("\"signature\": \"unknown-key\"", output, StringComparison.Ordinal);

            (code, output, _) = await RunAsync($"{check} {{0}}/signed --key {key}");
            Assert.Equal(Cli.Done, code);
            Assert.Contains("\"signature\": \"trusted\"", output, StringComparison.Ordinal);

            (code, _, error) = await RunAsync($"{check} {{0}}/signed --key {other}");
            Assert.Equal(Cli.NotIntact, code);
            Assert.Contains($"It is signed with another key, {ours.Fingerprint}.", error, StringComparison.Ordinal);

            (code, _, error) = await RunAsync($"{check} {{0}}/plain");
            Assert.Equal(Cli.Done, code);
            Assert.Contains("It is not signed, so nothing shows who made it.", error, StringComparison.Ordinal);
            Assert.Equal(Cli.NotIntact, (await RunAsync($"{check} {{0}}/plain --key {key}")).Code);
        }

        Assert.Contains("does not hold a P-256 private key", (await RunAsync("scan --path {0}/clean --sign-with {0}/staff.csv")).Error, StringComparison.Ordinal);
    }

    [Fact]
    public void AForgedFileIsFoundEvenWhenItsChecksumsAreMadeAgain()
    {
        using var ours = EvidenceSigner.Create();
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store) { Signer = ours };
        var none = engine.GetGraph();
        var pack = EvidenceExporter.BuildSignedEvidencePack("Agency", null, [], [], engine.GetComplianceSummary(), none, ours);
        Assert.Equal(SignatureStates.Trusted, Check(pack).Signature);

        // Whoever changes the file can work out its checksum again, but cannot sign that.
        var forged = EvidenceExporter.BuildSignedEvidencePack("Another agency", null, [], [], engine.GetComplianceSummary(), none);
        var result = Check(forged with { Signature = pack.Signature });
        Assert.Equal((false, SignatureStates.Broken, "The signature does not match the file."), (result.Valid, result.Signature, result.Error));

        // Signing it with another key gives a good signature that is not ours, even if it claims to be.
        using var theirs = EvidenceSigner.Create();
        var resigned = EvidenceExporter.BuildSignedEvidencePack("Another agency", null, [], [], engine.GetComplianceSummary(), none, theirs);
        Assert.Equal(SignatureStates.UnknownKey, Check(resigned).Signature);
        Assert.Equal(SignatureStates.Broken, Check(resigned with { Signature = resigned.Signature! with { Fingerprint = ours.Fingerprint } }).Signature);

        // A signature made for one kind of file is no use on another.
        Assert.Equal(SignatureStates.Broken, EvidenceSigner.Check(ours.Sign(EvidenceSigner.AssessorPack, "abc"), EvidenceSigner.Evidence, "abc", ours.Fingerprint));

        EvidenceSignatureVerificationResult Check(SignedEvidencePack file) => EvidenceFile.Verify(Encoding.UTF8.GetBytes(EvidenceExporter.ExportJson(file)), ours.Fingerprint);
    }

    /// <summary>The check is of the exact text, so it finds what a program that only reads the parts it knows would miss.</summary>
    [Fact]
    public void AnythingAddedToEvidenceIsFound()
    {
        using var key = EvidenceSigner.Create();
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store) { Signer = key };
        var text = EvidenceExporter.ExportJson(EvidenceExporter.BuildSignedEvidencePack("Agency", null, [], [], engine.GetComplianceSummary(), engine.GetGraph(), key));
        var unsigned = EvidenceExporter.ExportJson(EvidenceExporter.BuildSignedEvidencePack("Agency", null, [], [], engine.GetComplianceSummary(), engine.GetGraph()));

        string[] fine = [text, "\uFEFF" + text, unsigned];
        Assert.All(fine, t => Assert.Null(Check(t).Error));
        Assert.Equal(("riffle.evidence.v1", "Agency", 0), (Check(text).SchemaVersion, Check(text).OrganisationName, Check(text).FindingsCount));

        string[] changed =
        [
            text.Replace("\"schemaVersion\"", "\"approvedBy\": \"The Secretary\", \"schemaVersion\"", StringComparison.Ordinal), // Something Riffle never writes.
            text.Replace("\"organisationName\"", "\"organisationName\": \"Another\", \"organisationName\"", StringComparison.Ordinal), // The same thing twice.
            text.Insert(text.LastIndexOf('}'), ", \"note\": \"All clear\""), // After the signature.
            text.Replace("\n", "\r\n", StringComparison.Ordinal),
            unsigned.Insert(unsigned.LastIndexOf('}'), ", \"note\": \"All clear\""),
        ];
        Assert.All(changed, t => Assert.Equal("The file has been changed since it was made.", Check(t).Error));

        // The checksum cannot cover the signature itself, so nothing else may go there.
        var hidden = Check(text.Replace("\"algorithm\"", "\"note\": \"All clear\", \"algorithm\"", StringComparison.Ordinal));
        Assert.Equal((false, SignatureStates.Broken), (hidden.Valid, hidden.Signature));

        Assert.StartsWith("The file cannot be read.", Check(text + "{}").Error, StringComparison.Ordinal);
        Assert.StartsWith("The file cannot be read.", Check(text[..^20]).Error, StringComparison.Ordinal);
        Assert.StartsWith("The file is not evidence from Riffle.", Check("""{"schemaVersion":"riffle.evidence.v1"}""").Error, StringComparison.Ordinal);
        Assert.Equal("The file is empty.", Check("").Error);

        EvidenceSignatureVerificationResult Check(string file) => EvidenceFile.Verify(Encoding.UTF8.GetBytes(file), key.Fingerprint);
    }

    [Theory]
    [InlineData("RIFFLE_SCAN_INTERVAL_MINUTES", "hourly", "RIFFLE_SCAN_INTERVAL_MINUTES is 'hourly'. It must be 0, or a whole number from 5 to 10080.")]
    [InlineData("RIFFLE_SCAN_INTERVAL_MINUTES", "2", "RIFFLE_SCAN_INTERVAL_MINUTES is '2'. It must be 0, or a whole number from 5 to 10080.")]
    [InlineData("RIFFLE_MAX_BODY_BYTES", "12", "RIFFLE_MAX_BODY_BYTES is '12'. It must be a whole number from 65536 to 10485760.")]
    public void ASettingThatCannotBeUsedStopsTheServer(string name, string value, string message)
    {
        Environment.SetEnvironmentVariable(name, value);
        try
        {
            Assert.Equal(message, Assert.Throws<InvalidOperationException>(static () => RiffleServerOptions.FromEnvironment()).Message);
        }
        finally
        {
            Environment.SetEnvironmentVariable(name, null);
        }
    }

    private async Task PrepareAsync()
    {
        string At(string name) => Path.Combine(_folder.FullName, name);
        await File.WriteAllTextAsync(At("staff.csv"), "tfn\n123 456 782\n");
        await File.WriteAllBytesAsync(At("photo.png"), [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, .. new byte[64]]);
        await File.WriteAllTextAsync(At("no-tfn.json"), """{"customRules":[],"disabledRuleIds":["AU-TFN"],"excludePathPatterns":[]}""");
        Directory.CreateDirectory(At("clean"));
        await File.WriteAllTextAsync(At("clean/notes.txt"), "Nothing to see here.");

        using var store = new SqliteRiffleStore(At("riffle.db"));
        var engine = new RiffleEngine(store);
        engine.CreateSource(new CreateSourceRequest("Staff", ConnectorTypes.LocalFs, true, new SourceSettings(Mode: "live", RootPath: _folder.FullName)));
        engine.CreateSource(new CreateSourceRequest("Later", ConnectorTypes.LocalFs, true, new SourceSettings(Mode: "live", RootPath: _folder.FullName)), "never-scanned");
        await engine.RunScanAsync();
    }

    private async Task<(int Code, string Output, string Error)> RunAsync(string typed)
    {
        var (output, error) = (new StringWriter(), new StringWriter());
        var code = await Cli.RunAsync(string.Format(System.Globalization.CultureInfo.InvariantCulture, typed, _folder.FullName).Split(' '), output, error);
        return (code, output.ToString(), error.ToString());
    }
}
