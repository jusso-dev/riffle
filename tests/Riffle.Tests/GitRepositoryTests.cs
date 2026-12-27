using System.Diagnostics;
using System.Text;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

/// <summary>What Riffle finds in the history of a real repository, and what it refuses to do for one.</summary>
public sealed class GitRepositoryTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"riffle-git-{Guid.NewGuid():N}");
    private readonly GitRepositoryConnector _connector = new();

    public GitRepositoryTests()
    {
        Directory.CreateDirectory(_root);
        Git("init", "-q", "-b", "main");
        Git("config", "user.email", "jo@example.gov.au");
        Git("config", "user.name", "Jo | Bloggs");
        Git("config", "commit.gpgsign", "false");
    }

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private string Git(params string[] args) => GitIn(_root, args);

    private static string GitIn(string folder, params string[] args)
    {
        var start = new ProcessStartInfo("git") { RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = folder };
        foreach (var arg in args) start.ArgumentList.Add(arg);
        using var process = Process.Start(start)!;
        var output = process.StandardOutput.ReadToEnd();
        var problem = process.StandardError.ReadToEnd();
        process.WaitForExit();
        return process.ExitCode == 0 ? output.Trim() : throw new InvalidOperationException($"git {string.Join(' ', args)}: {problem}");
    }

    private void Commit(string message, params (string Path, string? Text)[] files)
    {
        foreach (var (path, text) in files)
        {
            var full = Path.Combine(_root, path);
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            if (text is null) File.Delete(full);
            else File.WriteAllText(full, text);
        }

        Git("add", "-A");
        Git("commit", "-q", "-m", message);
    }

    private ConnectorContext Context(string? root = null, CoverageRecorder? coverage = null, SourceSettings? settings = null) =>
        new(new DataSourceConfig("src", "Code", ConnectorTypes.GitRepo, true, (settings ?? new SourceSettings()) with { RootPath = root ?? _root }, "2026-01-01", "2026-01-01"), Coverage: coverage);

    private async Task<string> ReadAsync(ConnectorInventory inventory, Func<DiscoveredAsset, bool> which) =>
        Encoding.UTF8.GetString(await _connector.ReadAssetSampleAsync(Context(), inventory.Assets.Single(which), 10_000));

    [Fact]
    public async Task EveryVersionOnEveryBranch_IsFoundOnce()
    {
        Commit("first", ("vendor/config.env", "one"), ("bin/run.sh", "echo"), ("odd ü \"name\".txt", "x"));
        Git("checkout", "-q", "-b", "side");
        Commit("on a branch", ("side.env", "from the side"));
        Git("checkout", "-q", "main");
        Commit("changed", ("vendor/config.env", "two"));
        Git("branch", "-q", "again");

        var inventory = await _connector.DiscoverAsync(Context());

        Assert.Equal(["bin/run.sh", "odd ü \"name\".txt", "vendor/config.env"], inventory.Assets.Where(static a => a.Metadata!["gitHistoricalCommit"] == "false").Select(static a => a.Path).Order(StringComparer.Ordinal));
        var earlier = inventory.Assets.Where(static a => a.Metadata!["gitHistoricalCommit"] == "true").ToList();
        Assert.Equal(["config.env", "side.env"], earlier.Select(static a => a.Name).Order(StringComparer.Ordinal));
        Assert.All(inventory.Assets, static a => Assert.Equal("Jo | Bloggs", a.OwnerDisplayName));
        Assert.All(inventory.Assets, static a => Assert.True(DateTimeOffset.TryParse(a.LastModifiedAt, out _)));
        Assert.Equal("one", await ReadAsync(inventory, static a => a.Name == "config.env" && a.Metadata!["gitHistoricalCommit"] == "true"));
        Assert.Equal("true", earlier.Single(static a => a.Name == "side.env").Metadata!["gitDeletedFromHead"]);
    }

    [Fact]
    public async Task SomethingWrittenOnlyInAMerge_IsFound()
    {
        Commit("first", ("app.env", "a\n"));
        Git("checkout", "-q", "-b", "side");
        Commit("side", ("app.env", "b\n"));
        Git("checkout", "-q", "main");
        Commit("main", ("app.env", "c\n"));
        Assert.ThrowsAny<InvalidOperationException>(() => Git("merge", "side"));
        Commit("merged by hand", ("app.env", "password only in the merge\n"));
        Commit("cleaned up", ("app.env", "clean\n"));

        var inventory = await _connector.DiscoverAsync(Context());

        var versions = new List<string>();
        foreach (var asset in inventory.Assets) versions.Add(Encoding.UTF8.GetString(await _connector.ReadAssetSampleAsync(Context(), asset, 1000)).Trim());
        Assert.Equal(["a", "b", "c", "clean", "password only in the merge"], versions.Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task HistoryThatWasNotSearched_IsStated()
    {
        for (var i = 0; i < 4; i++) Commit($"change {i}", ("app.env", $"version {i}"));
        var recorder = new CoverageRecorder();

        var limited = await _connector.DiscoverAsync(Context(coverage: recorder, settings: new SourceSettings(MaxCommits: 2)));

        Assert.Equal(2, limited.Assets.Count);
        Assert.Contains("latest 2 of 4 commits", Assert.Single(recorder.Summarise()).Detail, StringComparison.Ordinal);

        var shallow = $"{_root}-shallow";
        try
        {
            GitIn(Path.GetTempPath(), "clone", "-q", "--depth", "1", new Uri(_root).AbsoluteUri, shallow);
            var other = new CoverageRecorder();
            await _connector.DiscoverAsync(Context(shallow, other));
            Assert.Contains("only its latest commits", Assert.Single(other.Summarise()).Detail, StringComparison.Ordinal);
        }
        finally
        {
            if (Directory.Exists(shallow)) Directory.Delete(shallow, recursive: true);
        }
    }

    [Fact]
    public async Task SettingsInsideTheRepository_CannotRunAProgram()
    {
        if (OperatingSystem.IsWindows()) return;
        var proof = Path.Combine(_root, "ran");
        var signer = Script("signer.sh", "cat > /dev/null; echo '[GNUPG:] SIG_CREATED ' >&2; printf -- '-----BEGIN PGP SIGNATURE-----\\n\\nabc\\n-----END PGP SIGNATURE-----\\n'");
        var hostile = Script("hostile.sh", $"touch '{proof}'");
        Commit("first", ("app.env", "one"));
        Git("config", "gpg.program", signer);
        File.WriteAllText(Path.Combine(_root, "app.env"), "two");
        Git("commit", "-q", "-a", "-S", "-m", "signed");
        Git("config", "gpg.program", hostile);
        Git("config", "log.showSignature", "true");
        Git("config", "core.fsmonitor", hostile);
        Git("config", "core.pager", hostile);

        // The trap works when Git is run without precautions.
        Git("log", "-1");
        Assert.True(File.Exists(proof));
        File.Delete(proof);

        var inventory = await _connector.DiscoverAsync(Context());
        await _connector.ReadAssetSampleAsync(Context(), inventory.Assets[0], 1000);

        Assert.False(File.Exists(proof));

        string Script(string name, string body)
        {
            // Kept in the Git folder, so it is not itself one of the files.
            var path = Path.Combine(_root, ".git", name);
            File.WriteAllText(path, $"#!/bin/sh\n{body}\n");
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            return path;
        }
    }

    [Fact]
    public async Task WhatCannotBeRead_IsNotTakenForAnEmptyFile()
    {
        Commit("first", ("big.csv", "version https://git-lfs.github.com/spec/v1\noid sha256:abc\nsize 12345\n"), ("app.env", "secret"));
        var blob = Git("rev-parse", "HEAD:app.env");
        var engine = new RiffleEngine(new InMemoryRiffleStore());
        engine.CreateSource(new CreateSourceRequest("Code", ConnectorTypes.GitRepo, true, new SourceSettings(RootPath: _root)));
        var stored = Path.Combine(_root, ".git", "objects", blob[..2], blob[2..]);
        File.SetAttributes(stored, FileAttributes.Normal);
        File.Delete(stored);

        var scan = await engine.RunScanAsync();

        Assert.Equal(2, scan.Assets.Count);
        Assert.All(scan.Assets, static a => Assert.Equal(InspectionStatuses.Unreadable, a.InspectionStatus));
    }

    [Theory]
    [InlineData("--upload-pack=evil")]
    [InlineData("a..b")]
    [InlineData("no-such-branch")]
    public async Task BranchThatIsNotOne_IsRefused(string branch)
    {
        Commit("first", ("app.env", "one"));

        Assert.False((await _connector.TestConnectionAsync(Context(settings: new SourceSettings(Branch: branch)))).Ok);
        await Assert.ThrowsAnyAsync<Exception>(() => _connector.DiscoverAsync(Context(settings: new SourceSettings(Branch: branch))));
    }
}
