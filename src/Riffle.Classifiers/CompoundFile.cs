using System.Buffers.Binary;
using System.Text;

namespace Riffle.Classifiers;

/// <summary>
/// Reads the container used by Office 97 to 2003 files, Outlook messages, and password-protected
/// modern Office files. It is a small file system of storages and streams.
/// </summary>
internal sealed class CompoundFile
{
    private const int EndOfChain = -2;
    private const int MaxEntries = 20_000;
    private const int MaxStreamBytes = 32 * 1024 * 1024;

    private readonly byte[] _data;
    private readonly int _sectorSize;
    private readonly List<int> _fat = [];
    private readonly List<int> _miniFat = [];
    private readonly byte[] _miniStream;
    private readonly uint _miniCutoff;
    private readonly Dictionary<string, (int Start, long Size)> _streams = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// How much more to read. The streams of a real file add up to no more than its size, so one that goes
    /// on giving is damaged, or was made to use up all the memory there is.
    /// </summary>
    private long _left;

    private CompoundFile(byte[] data)
    {
        _data = data;
        _left = 1024 * 1024 + (4L * data.Length);
        _sectorSize = 1 << Math.Clamp((int)BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(30)), 7, 16);
        _miniCutoff = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(56));

        var fatSectors = new List<int>();
        for (var i = 0; i < 109; i++) fatSectors.Add(Int(76 + i * 4));
        var difat = Int(68);
        var seen = new HashSet<int>();
        while (difat >= 0 && seen.Add(difat))
        {
            var at = SectorOffset(difat);
            if (at + _sectorSize > data.Length) break;
            for (var i = 0; i < _sectorSize / 4 - 1; i++) fatSectors.Add(Int(at + i * 4));
            difat = Int(at + _sectorSize - 4);
        }

        foreach (var sector in fatSectors.Where(static s => s >= 0).Distinct()) AppendSector(_fat, sector);
        foreach (var sector in Chain(Int(60), _fat).Distinct()) AppendSector(_miniFat, sector);

        var directory = ReadSectors(Int(48), MaxEntries * 128);
        _miniStream = directory.Length >= 128 ? ReadSectors(BinaryPrimitives.ReadInt32LittleEndian(directory.AsSpan(116)), MaxStreamBytes) : [];
        if (directory.Length >= 128) Walk(directory, BinaryPrimitives.ReadInt32LittleEndian(directory.AsSpan(76)), string.Empty, []);
    }

    public static bool IsMatch(ReadOnlySpan<byte> data) => data.Length >= 512 && data.StartsWith((ReadOnlySpan<byte>)[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);

    public static CompoundFile? TryOpen(byte[] data)
    {
        try
        {
            return IsMatch(data) ? new CompoundFile(data) : null;
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    /// <summary>The same file, seen from one of its folders.</summary>
    private CompoundFile(CompoundFile whole, string folder)
    {
        (_data, _left, _sectorSize, _miniCutoff, _miniStream, _fat, _miniFat) = (whole._data, whole._left, whole._sectorSize, whole._miniCutoff, whole._miniStream, whole._fat, whole._miniFat);
        foreach (var (path, stream) in whole._streams)
        {
            if (path.StartsWith(folder, StringComparison.OrdinalIgnoreCase)) _streams[path[folder.Length..]] = stream;
        }
    }

    /// <summary>The streams that say what kind of document a file or a folder in it holds.</summary>
    private static readonly HashSet<string> DocumentStreams = new(StringComparer.OrdinalIgnoreCase) { "WordDocument", "Workbook", "Book", "PowerPoint Document", "Package", "\u0001Ole10Native", "CONTENTS" };

    /// <summary>Documents placed in this one, each in a folder of its own. Those inside them are left for later.</summary>
    public IEnumerable<CompoundFile> Embedded()
    {
        var folders = _streams.Keys.Where(static p => p.LastIndexOf('/') is >= 0 and var slash && DocumentStreams.Contains(p[(slash + 1)..])).Select(static p => p[..(p.LastIndexOf('/') + 1)]).Distinct().Order(StringComparer.Ordinal);
        string? last = null;
        foreach (var folder in folders)
        {
            if (last is not null && folder.StartsWith(last, StringComparison.Ordinal)) continue;
            last = folder;
            yield return new CompoundFile(this, folder);
        }
    }

    /// <summary>Full paths of every stream, separated by "/".</summary>
    public IEnumerable<string> Streams => _streams.Keys;

    public bool Has(string path) => _streams.ContainsKey(path);

    public byte[] Read(string path)
    {
        if (_left <= 0 || !_streams.TryGetValue(path, out var stream)) return [];
        var size = (int)Math.Min(stream.Size, MaxStreamBytes);
        byte[] content;
        if (stream.Size < _miniCutoff)
        {
            using var output = new MemoryStream(size);
            foreach (var sector in Chain(stream.Start, _miniFat))
            {
                var at = sector * 64;
                if (at >= _miniStream.Length || output.Length >= size) break;
                output.Write(_miniStream, at, Math.Min(64, _miniStream.Length - at));
            }

            content = output.ToArray();
        }
        else
        {
            content = ReadSectors(stream.Start, size);
        }

        _left -= content.Length;
        return content.Length > size ? content[..size] : content;
    }

    private void Walk(byte[] directory, int id, string path, HashSet<int> visited)
    {
        var pending = new Stack<(int Id, string Path)>([(id, path)]);
        while (pending.TryPop(out var next))
        {
            var at = (long)next.Id * 128;
            if (next.Id < 0 || at + 128 > directory.Length || !visited.Add(next.Id)) continue;
            var entry = directory.AsSpan((int)at, 128);
            var nameBytes = Math.Clamp(BinaryPrimitives.ReadUInt16LittleEndian(entry[64..]) - 2, 0, 62);
            var name = next.Path + Encoding.Unicode.GetString(entry[..nameBytes]);
            pending.Push((BinaryPrimitives.ReadInt32LittleEndian(entry[68..]), next.Path));
            pending.Push((BinaryPrimitives.ReadInt32LittleEndian(entry[72..]), next.Path));
            if (entry[66] == 1) pending.Push((BinaryPrimitives.ReadInt32LittleEndian(entry[76..]), name + "/"));
            else if (entry[66] == 2) _streams[name] = (BinaryPrimitives.ReadInt32LittleEndian(entry[116..]), BinaryPrimitives.ReadUInt32LittleEndian(entry[120..]));
        }
    }

    private int Int(int at) => at + 4 <= _data.Length ? BinaryPrimitives.ReadInt32LittleEndian(_data.AsSpan(at)) : EndOfChain;

    private int SectorOffset(int sector) => (int)Math.Min(int.MaxValue - 65536L, (sector + 1L) * _sectorSize);

    private void AppendSector(List<int> table, int sector)
    {
        var at = SectorOffset(sector);
        if (at >= _data.Length) return;
        for (var i = 0; i < _sectorSize / 4; i++) table.Add(Int(at + i * 4));
    }

    private static IEnumerable<int> Chain(int start, List<int> table)
    {
        var steps = 0;
        for (var sector = start; sector >= 0 && sector < table.Count && steps++ <= table.Count; sector = table[sector]) yield return sector;
    }

    private byte[] ReadSectors(int start, int limit)
    {
        using var output = new MemoryStream();
        foreach (var sector in Chain(start, _fat))
        {
            var at = SectorOffset(sector);
            if (at >= _data.Length || output.Length >= limit) break;
            output.Write(_data, at, Math.Min(_sectorSize, _data.Length - at));
        }

        return output.ToArray();
    }
}
