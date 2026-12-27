using System.Text;
using Riffle.Connectors;
using Riffle.Core.Concurrency;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

/// <summary>A server with little memory reads large files a few at a time, and never gives up the scan for one of them.</summary>
public sealed class MemoryTests
{
    private const long Megabyte = 1024 * 1024;

    [Fact]
    public async Task Gate_LetsInOnlyWhatFitsAndInTurn()
    {
        var gate = new MemoryGate(100);
        var first = await gate.EnterAsync(60);
        var large = gate.EnterAsync(1_000); // More than there is, so it waits to be alone.
        var small = gate.EnterAsync(10); // It would fit, but large files would never get a turn if small ones went ahead.
        Assert.False(large.IsCompleted || small.IsCompleted);

        first.Dispose();
        first.Dispose(); // Giving it back twice makes no more room.
        var alone = await large.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.False(small.IsCompleted);

        alone.Dispose();
        (await small.WaitAsync(TimeSpan.FromSeconds(5))).Dispose();
        (await gate.EnterAsync(100).WaitAsync(TimeSpan.FromSeconds(5))).Dispose(); // All of the room is back, and no more.
    }

    [Fact]
    public async Task Gate_GivesBackTheRoomOfSomethingThatWasCancelled()
    {
        var gate = new MemoryGate(100);
        var first = await gate.EnterAsync(100);
        using var cancelled = new CancellationTokenSource();
        var waiting = gate.EnterAsync(80, cancelled.Token);
        await cancelled.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting);

        first.Dispose();
        (await gate.EnterAsync(100).WaitAsync(TimeSpan.FromSeconds(5))).Dispose();
    }

    [Theory]
    [InlineData(400, 160)]
    [InlineData(768, 307)] // What .NET uses of a container with 1 GB.
    [InlineData(65_536, 1_024)]
    [InlineData(100, 128)]
    public void Budget_FitsTheComputer(long available, long expected) => Assert.Equal(expected, MemoryGate.BudgetFor(available * Megabyte) / Megabyte);

    [Fact]
    public async Task RunningOutOfMemoryOnAFile_IsTriedAgainAloneAndNeverEndsTheScan()
    {
        var tries = new Dictionary<string, int>(StringComparer.Ordinal);
        var root = Directory.CreateTempSubdirectory("riffle-memory-");
        try
        {
            foreach (var name in new[] { "once.txt", "always.txt", "fine.txt" }) await File.WriteAllTextAsync(Path.Combine(root.FullName, name), $"TFN 123 456 782 in {name}");
            var engine = new RiffleEngine(new InMemoryRiffleStore())
            {
                Classifier = (bytes, name, type, options) =>
                {
                    int count;
                    lock (tries) count = tries[name] = tries.GetValueOrDefault(name) + 1;
                    return name == "always.txt" || (name == "once.txt" && count == 1) ? throw new OutOfMemoryException() : Classifiers.AustralianClassifierEngine.ClassifyBuffer(bytes, name, type, options);
                },
            };
            engine.CreateSource(new CreateSourceRequest("Share", ConnectorTypes.LocalFs, true, new SourceSettings(Mode: "live", RootPath: root.FullName)));

            var scan = await engine.RunScanAsync();

            Assert.Equal(["fine.txt", "once.txt"], scan.Assets.Where(static a => a.InspectionStatus is null).Select(static a => a.Name).Order());
            Assert.Equal((2, 2, 1), (tries["once.txt"], tries["always.txt"], tries["fine.txt"]));
            Assert.EndsWith("always.txt': there was not enough memory to check it", Assert.Single(scan.Scan.Warnings, static w => w.Contains("Could not read", StringComparison.Ordinal)), StringComparison.Ordinal);
        }
        finally
        {
            root.Delete(recursive: true);
        }
    }

    [Fact]
    public void Copies_AreRecognisedWhateverTheirLineEndings()
    {
        static string? Key(string text, long? wholeSize = null) => ShadowDataDetector.ComputeDuplicateKey(Encoding.UTF8.GetBytes(text), "text/plain", "a.txt", wholeSize);

        Assert.Equal(Key("one\ntwo\n\nthree"), Key("\r\none\r\ntwo\r\rthree\r\n  "));
        Assert.NotEqual(Key("one\ntwo"), Key("one two"));
        Assert.Null(Key(" \r\n"));

        // Two logs that start alike are not copies, unless they are also the same size.
        Assert.NotEqual(Key("same start", 5_000_000), Key("same start", 6_000_000));
        Assert.Equal(Key("same start", 5_000_000), Key("same start", 5_000_000));
    }

    /// <summary>Neither of these shows in a test, because tests do not run the way the published program does.</summary>
    [Fact]
    public void PublishedProgram_IsNotMadeSlowOrLargeByMistake()
    {
        var root = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(root, "Riffle.slnx"))) root = Path.GetDirectoryName(root)!;

        // The name of this setting is easy to get wrong, and then nothing happens.
        Assert.Contains("<ServerGarbageCollection>false</ServerGarbageCollection>", File.ReadAllText(Path.Combine(root, "src", "Riffle.Server", "Riffle.Server.csproj")), StringComparison.Ordinal);

        // Without language data this goes letter by letter. Over a whole file, use QuickSearch.
        var slow = Directory.GetFiles(Path.Combine(root, "src", "Riffle.Classifiers"), "*.cs")
            .SelectMany(static f => File.ReadLines(f).Where(static l => System.Text.RegularExpressions.Regex.IsMatch(l, @"\b(?:text|normalised|norm|html|xml)\.(?:Contains|IndexOf)\([^)]*OrdinalIgnoreCase")).Select(l => $"{Path.GetFileName(f)}: {l.Trim()}"));
        Assert.Empty(slow);
    }

    [Fact]
    public void QuickSearch_FindsAWordWhateverItsCapitals()
    {
        var text = $"{new string('x', 5_000)} The PASSword is here, and passWORD again";

        Assert.True(Classifiers.QuickSearch.Holds(text, "Password"));
        Assert.False(Classifiers.QuickSearch.Holds(text, "Passwords"));
        Assert.Equal(5_005, Classifiers.QuickSearch.Find(text, "password"));
        Assert.Equal(text.LastIndexOf("passWORD", StringComparison.Ordinal), Classifiers.QuickSearch.Find(text, "password", 5_006));
        Assert.Equal(-1, Classifiers.QuickSearch.Find(text, "password", text.Length - 5));
    }
}
