using System.Text;
using Riffle.Connectors;
using Riffle.Core.Models;
using Xunit;

namespace Riffle.Tests;

public sealed class RowSampleTests
{
    private static DiscoveredAsset Table(string? held = null) =>
        new("i", "u", "s", ConnectorTypes.MySql, "r", "R", "hr.staff", "/", DiscoveredAsset.RowsType, 0, string.Empty, [], Metadata: held is null ? [] : new() { [DiscoveredAsset.RowsHeldKey] = held });

    [Fact]
    public void AllTheRows_AreTheWholeTable()
    {
        var table = Table("2");
        var sample = new RowSample(table, wanted: 2, maxBytes: 100);
        sample.Add("{1}");
        sample.Add("{2}");

        Assert.Equal("{1}\n{2}\n", Encoding.UTF8.GetString(sample.Finish(isPart: false)));
        Assert.False(table.Metadata!.ContainsKey(DiscoveredAsset.SampledKey));
    }

    [Fact]
    public void OneRowMoreThanIsWanted_ShowsThatThereAreMore()
    {
        var table = Table("9000");
        var sample = new RowSample(table, wanted: 2, maxBytes: 100);
        foreach (var row in new[] { "{1}", "{2}", "{3}" }) sample.Add(row);

        Assert.Equal("{1}\n{2}\n", Encoding.UTF8.GetString(sample.Finish(isPart: false)));
        Assert.Equal((2, 9_000), table.Rows);
    }

    [Fact]
    public void RowsThatFillTheRoom_AreSaidToBeAPart()
    {
        var table = Table("9000");
        var sample = new RowSample(table, wanted: 100, maxBytes: 10);
        sample.Add(new string('a', 8));
        Assert.False(sample.IsFull);
        sample.Add(new string('b', 8));
        Assert.True(sample.IsFull);

        Assert.Equal(10, sample.Finish(isPart: false).Length);
        Assert.True(table.Metadata!.ContainsKey(DiscoveredAsset.SampledKey));
    }

    [Fact]
    public void EmptyTable_IsNotTheSameAsNoAnswer() => Assert.Equal("\n"u8.ToArray(), new RowSample(Table(), 10, 100).Finish(isPart: false));

    [Fact]
    public void RowThatWasCut_MakesTheTableAPart()
    {
        var table = Table();
        var sample = new RowSample(table, 10, 100);
        sample.Add("{1}", isCut: true);
        sample.Finish(isPart: false);
        Assert.True(table.Metadata!.ContainsKey(DiscoveredAsset.SampledKey));
    }
}
