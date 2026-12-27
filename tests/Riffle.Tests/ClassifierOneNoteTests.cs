using System.Text;
using Riffle.Classifiers;
using Riffle.Core.Models;
using Xunit;

namespace Riffle.Tests;

/// <summary>
/// Sections of a OneNote notebook. These are written by the test from [MS-ONESTORE], and the reader was also checked
/// by hand against files that OneNote 2016 and Microsoft 365 wrote.
/// </summary>
public sealed class ClassifierOneNoteTests
{
    private const string TfnLine = "Tax file number: 123 456 782";

    private static ClassificationResult Classify(byte[] file, string name = "Notes.one") => AustralianClassifierEngine.ClassifyBuffer(file, name);

    /// <summary>Writes a section the way OneNote on a computer does: lists that point to pages, and pages that point to their text.</summary>
    private sealed class SectionBuilder
    {
        private readonly MemoryStream _file = new();
        private readonly List<byte[]> _root = [Node(0x04, 0, 0, 0, Id(0))];
        private int _pages;

        public SectionBuilder()
        {
            _file.SetLength(1024);
            _file.Position = 1024;
        }

        private static byte[] Id(int page) => [.. new byte[16], .. BitConverter.GetBytes(page)];

        private static byte[] Node(int id, int refersTo, int placeForm, int lengthForm, params byte[][] parts)
        {
            var body = parts.SelectMany(static p => p).ToArray();
            return [.. BitConverter.GetBytes((uint)(id | ((body.Length + 4) << 10) | (placeForm << 23) | (lengthForm << 25) | (refersTo << 27) | (1 << 31))), .. body];
        }

        private long Write(byte[] data)
        {
            _file.Position = (_file.Position + 7) / 8 * 8;
            var at = _file.Position;
            _file.Write(data);
            return at;
        }

        /// <summary>A list in two parts, as long ones are.</summary>
        private (long At, int Length) WriteList(List<byte[]> nodes)
        {
            byte[] Fragment(IEnumerable<byte[]> some, long next, int nextLength) =>
                [.. BitConverter.GetBytes(0xA4567AB1F5F7F4C4), .. new byte[8], .. some.SelectMany(static n => n), .. new byte[8], .. BitConverter.GetBytes(next), .. BitConverter.GetBytes(nextLength), .. BitConverter.GetBytes(0x8BC215C38233BA4B)];
            var second = Fragment(nodes.Skip(1), -1, 0);
            var at = Write(second);
            var first = Fragment(nodes.Take(1), at, second.Length);
            return (Write(first), first.Length);
        }

        public static byte[] Properties(params (int Property, object Value)[] properties) =>
        [
            .. BitConverter.GetBytes((ushort)(properties.Length + 2)), .. BitConverter.GetBytes(0x08001C04), .. BitConverter.GetBytes(0x14001CFE),
            .. properties.SelectMany(static p => BitConverter.GetBytes(0x1C000000 | p.Property)), .. new byte[4],
            .. properties.SelectMany(static p => (p.Property == 0x3498 ? Encoding.Latin1 : Encoding.Unicode).GetBytes((string)p.Value) is var text ? (byte[])[.. BitConverter.GetBytes(text.Length), .. text] : []),
        ];

        public SectionBuilder AddPage(string title, bool isLocked, params byte[][] sets)
        {
            List<byte[]> nodes = [Node(0xA4, 0, 0, 0)];
            if (isLocked) nodes.Add(Node(0x7C, 0, 0, 0));
            foreach (var set in sets.Append(Properties((0x1CF3, title))))
            {
                var padded = set.Concat(new byte[(8 - (set.Length % 8)) % 8]).ToArray();
                nodes.Add(Node(0xA4, 1, 2, 3, BitConverter.GetBytes((ushort)(Write(padded) / 8)), BitConverter.GetBytes((ushort)(padded.Length / 8))));
            }

            var (at, length) = WriteList(nodes);
            _root.Add(Node(0x08, 2, 1, 0, BitConverter.GetBytes((uint)at), BitConverter.GetBytes(length), Id(_pages++)));
            return this;
        }

        public SectionBuilder Attach(string ending, byte[] content)
        {
            var id = new Guid(_pages, 2, 3, 4, 5, 6, 7, 8, 9, 10, (byte)_root.Count);
            byte[] Name(string text) => [.. BitConverter.GetBytes(text.Length), .. Encoding.Unicode.GetBytes(text)];
            byte[] held = [.. new byte[16], .. BitConverter.GetBytes((long)content.Length), .. new byte[12], .. content, .. new byte[16]];
            _root.Add(Node(0x72, 0, 0, 0, new byte[9], Name($"<ifndf>{{{id}}}"), Name(ending)));
            _root.Add(Node(0x94, 1, 0, 1, BitConverter.GetBytes(Write(held)), BitConverter.GetBytes((long)held.Length), id.ToByteArray()));
            return this;
        }

        public byte[] Build()
        {
            var (at, length) = WriteList(_root);
            var file = _file.ToArray();
            new Guid("7B5C52E4-D88C-4DA7-AEB1-5378D02996D3").TryWriteBytes(file);
            BitConverter.GetBytes(at).CopyTo(file, 172);
            BitConverter.GetBytes(length).CopyTo(file, 180);
            return file;
        }
    }

    private static byte[] Text(string text) => SectionBuilder.Properties((0x1C22, text + "\0"));

    private static SectionBuilder Notebook() => new SectionBuilder()
        .AddPage("The section", false, SectionBuilder.Properties((0x1CF3, "Payroll")))
        .AddPage("Payroll", false, SectionBuilder.Properties((0x3498, TfnLine)), Text("Medicare card number: 2428 77910 1"), Text("Medicare card number: 2428 77910 1"))
        .AddPage("Handover", false, Text("Call Casey."), SectionBuilder.Properties((0x1D9C, "staff.csv")), SectionBuilder.Properties((0x1D9C, "missing.docx")))
        .Attach(".csv", Encoding.UTF8.GetBytes("name,tfn\nCasey,865 414 088\n"))
        .Attach(".png", [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, .. new byte[64]]);

    [Fact]
    public void EveryPage_IsReadWithWhatIsAttached()
    {
        var result = Classify(Notebook().Build());

        Assert.Equal("onenote", result.FormatInspected);
        Assert.Equal(2, result.CountsByRule[ClassifierRuleIds.AuTfn]);
        Assert.Equal(["Page 'Payroll'", "staff.csv"], result.FoundIn!.Select(static p => p.Name));
        Assert.True(result.Truncated);
        Assert.Equal(["One file attached to a page was not opened", "Riffle does not open pictures, sound or programs, and one was attached"], result.Warnings);
    }

    /// <summary>Microsoft 365 packs a section in another way, but each piece of text looks the same.</summary>
    [Fact]
    public void SectionWithoutItsLists_IsStillRead()
    {
        var file = Notebook().Build();
        file.AsSpan(172, 12).Clear();

        var result = Classify(file);

        Assert.Equal(1, result.CountsByRule[ClassifierRuleIds.AuTfn]);
        Assert.Null(result.FoundIn); // There is no telling which page it was.
        Assert.Contains("2 files attached to pages were not opened", result.Warnings);
    }

    [Fact]
    public void SectionThatCannotBeRead_IsNeverCalledClean()
    {
        var locked = Classify(new SectionBuilder().AddPage("Section", false).AddPage("Locked", true).Build());
        Assert.True(locked.Truncated);
        Assert.Equal(["The OneNote section, or a part of it, is protected with a password and was not read"], locked.Warnings);

        var empty = Classify(new SectionBuilder().AddPage(string.Empty, false).Build());
        Assert.False(DocumentExtractor.CouldInspect(empty.FormatInspected));
        Assert.Equal(["Riffle found no text in the OneNote section, which may be empty, damaged or protected with a password"], empty.Warnings);

        // The list of sections in each notebook has nothing in it to miss.
        var contents = new SectionBuilder().AddPage(string.Empty, false).Build();
        new Guid("43FF2FA1-EFD9-4C76-9EE2-10EA5722765F").TryWriteBytes(contents);
        Assert.Null(Classify(contents, "Open Notebook.onetoc2").Warnings.FirstOrDefault());
        Assert.True(DocumentExtractor.CouldInspect(Classify(contents, "Open Notebook.onetoc2").FormatInspected));
    }

    [Fact]
    public void DamagedSection_NeverFailsOrHangs()
    {
        var file = Notebook().Build();
        var random = new Random(7);
        for (var round = 0; round < 3_000; round++)
        {
            var damaged = file.ToArray();
            for (var i = 0; i < 1 + (round % 6); i++) damaged[random.Next(100, file.Length)] = (byte)random.Next(256);
            Assert.NotEqual("binary-skipped", DocumentExtractor.Extract(damaged, "Notes.one").Format);
        }
    }
}
