using System.Text;
using Riffle.Classifiers;
using Riffle.Core.Models;
using Xunit;

namespace Riffle.Tests;

/// <summary>What mail programs wrap around a message: signatures, encryption, and Outlook's "winmail.dat".</summary>
public sealed class ClassifierMailWrapperTests
{
    private static byte[] Sample(string name) => File.ReadAllBytes(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "Documents", name)));

    private static ClassificationResult Classify(byte[] content, string name) => AustralianClassifierEngine.ClassifyBuffer(content, name);

    [Theory]
    [InlineData("signed.eml", 1)]
    [InlineData("detached.eml", 1)]
    [InlineData("pay.csv.p7m", 2)]
    public void SignedMessage_IsReadWithNothingLeftOver(string name, int numbers)
    {
        var result = Classify(Sample(name), name);
        Assert.Equal(numbers, result.CountsByRule[ClassifierRuleIds.AuTfn]);
        Assert.Empty(result.Warnings);
        Assert.False(result.Truncated);
    }

    [Fact]
    public void EncryptedMessage_IsSaidToBeUnread()
    {
        var result = Classify(Sample("encrypted.eml"), "encrypted.eml");
        Assert.True(result.Truncated);
        Assert.Equal(["smime.p7m: The message is encrypted for the person it was sent to, so it was not read"], result.Warnings);
    }

    // ─── winmail.dat ─────────────────────────────────────────────────────────

    private static byte[] Part(int level, uint kind, byte[] content) => [(byte)level, .. BitConverter.GetBytes(kind), .. BitConverter.GetBytes(content.Length), .. content, .. BitConverter.GetBytes((ushort)content.Sum(static b => b))];

    private static byte[] Padded(byte[] content) => [.. BitConverter.GetBytes(content.Length), .. content, .. new byte[(4 - (content.Length % 4)) % 4]];

    private static byte[] Property(int type, int id, byte[] value) => [.. BitConverter.GetBytes((ushort)type), .. BitConverter.GetBytes((ushort)id), .. value];

    private static byte[] Wide(int id, string text) => Property(0x1F, id, [1, 0, 0, 0, .. Padded(Encoding.Unicode.GetBytes(text + "\0"))]);

    private static byte[] Properties(params byte[][] items) => [.. BitConverter.GetBytes(items.Length), .. items.SelectMany(static i => i)];

    private static byte[] Winmail(params byte[][] parts) => [0x78, 0x9F, 0x3E, 0x22, 1, 0, .. parts.SelectMany(static p => p)];

    private static byte[] Message()
    {
        var inner = Winmail(Part(1, 0x00069003, Properties(Wide(0x0037, "Earlier"), Wide(0x1000, "TFN 459 599 230"))));
        return Winmail(
            Part(1, 0x00089006, [0, 0, 1, 0]),
            Part(1, 0x00069003, Properties(
                Property(0x03, 0x0017, [1, 0, 0, 0]),
                Property(0x1E, 0x8001, [.. new byte[16], 1, 0, 0, 0, .. Padded(Encoding.Unicode.GetBytes("Odd\0")), 1, 0, 0, 0, .. Padded("x\0"u8.ToArray())]), // With a name of its own.
                Property(0x1003, 0x6001, [2, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0]),
                Wide(0x0037, "Pay for June"),
                Wide(0x1000, "Medicare 2428 77813 2"))),
            Part(2, 0x00069002, new byte[14]),
            Part(2, 0x00018010, "PAY~1.CSV\0"u8.ToArray()),
            Part(2, 0x0006800F, "name,tax file number\nCasey,123456782\n"u8.ToArray()),
            Part(2, 0x00069005, Properties(Wide(0x3707, "Pay for everyone.csv"))),
            Part(2, 0x00069002, new byte[14]),
            Part(2, 0x00069005, Properties(Wide(0x3001, "Earlier"), Property(0x0D, 0x3701, [1, 0, 0, 0, .. Padded([.. new byte[16], .. inner])]))));
    }

    [Fact]
    public void Winmail_IsReadWithItsAttachments()
    {
        var result = Classify(Message(), "winmail.dat");
        Assert.Equal((2, 1), (result.CountsByRule[ClassifierRuleIds.AuTfn], result.CountsByRule[ClassifierRuleIds.AuMedicare]));
        Assert.Contains(result.FoundIn!, static f => f.Name == "Pay for everyone.csv");
        Assert.Contains(result.FoundIn!, static f => f.Name == "Earlier");
        Assert.False(result.Truncated);

        // Cut short, it says so.
        Assert.True(Classify(Message()[..^30], "winmail.dat").Truncated);
    }

    [Fact]
    public void DamagedWrappers_AreReadAsFarAsTheyGo()
    {
        var random = new Random(5);
        (string Name, byte[] Content)[] files = [("winmail.dat", Message()), ("pay.csv.p7m", Sample("pay.csv.p7m"))];
        for (var i = 0; i < 4_000; i++)
        {
            var (name, whole) = files[i % files.Length];
            var data = whole.ToArray();
            for (var n = random.Next(1, 10); n > 0; n--) data[random.Next(data.Length)] = (byte)random.Next(256);
            Assert.Null(Record.Exception(() => DocumentExtractor.ExtractContent(data, name, null, DocumentExtractor.DefaultMaxBytes, new ReadingAllowance())));
        }
    }
}
