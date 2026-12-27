using System.IO.Compression;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

/// <summary>
/// Opens a database that an earlier version saved, with its sample data scanned and two findings triaged. What
/// people decided has to outlive every upgrade.
/// </summary>
public sealed class UpgradeTests
{
    [Fact]
    public async Task DatabaseOfAnEarlierVersion_KeepsEveryDecision()
    {
        var path = Path.Combine(Path.GetTempPath(), $"riffle-upgrade-{Guid.NewGuid():N}.db");
        try
        {
            var saved = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "Upgrade", "riffle-20261226.db.gz"));
            await using (var from = new GZipStream(File.OpenRead(saved), CompressionMode.Decompress))
            await using (var to = File.Create(path)) await from.CopyToAsync(to);

            using var store = new SqliteRiffleStore(path);
            var engine = new RiffleEngine(store);
            var before = store.ListFindings().ToDictionary(static f => f.Id);
            Assert.Equal(11, before.Count);
            Assert.Equal(("mina", "Asked the owner."), before.Values.Where(static f => f.Status == FindingStatuses.InReview).Select(static f => (f.Assignee, f.Notes)).Single());
            Assert.NotEmpty(Spreadsheets.Findings([.. before.Values], FindingSlaPolicy.Default())); // Nothing new is needed to export them.
            Assert.True(store.VerifyAuditChain());

            // The first scan checks everything again, because the rules have changed. Its shared drive is not on this computer.
            await engine.RunScanAsync();

            var after = store.ListFindings().ToDictionary(static f => f.Id);
            foreach (var (id, finding) in before)
            {
                Assert.True(after.TryGetValue(id, out var now), $"'{finding.Title}' is gone.");
                Assert.Equal((finding.Status, finding.Assignee, finding.Notes, finding.AcceptedUntil, finding.FirstSeenAt), (now.Status, now.Assignee, now.Notes, now.AcceptedUntil, now.FirstSeenAt));
            }

            Assert.True(store.VerifyAuditChain());
        }
        finally
        {
            foreach (var file in new[] { path, $"{path}-wal", $"{path}-shm" }) File.Delete(file);
        }
    }
}
