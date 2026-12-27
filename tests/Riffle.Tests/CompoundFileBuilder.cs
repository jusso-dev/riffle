using System.Text;

namespace Riffle.Tests;

/// <summary>Writes the container format of Outlook and older Office files, with every stream in full sectors.</summary>
internal static class CompoundFileBuilder
{
    private const int Sector = 512;

    public static byte[] Build(Dictionary<string, byte[]> streams)
    {
        var entries = new List<(string Name, byte Type, int Child, int Next, byte[]? Data)> { ("Root Entry", 5, -1, -1, null) };
        int AddChain(IEnumerable<(string Name, byte Type, int Child, byte[]? Data)> items)
        {
            var first = -1;
            var previous = -1;
            foreach (var item in items)
            {
                entries.Add((item.Name, item.Type, item.Child, -1, item.Data));
                var id = entries.Count - 1;
                if (previous >= 0) entries[previous] = entries[previous] with { Next = id };
                else first = id;
                previous = id;
            }

            return first;
        }

        // A folder is a name with "/" after it, and can have others in it.
        int AddFolder(string path)
        {
            var names = streams.Keys.Where(k => k.StartsWith(path, StringComparison.Ordinal)).Select(k => k[path.Length..].Split('/')).Select(static p => (Name: p[0], IsFolder: p.Length > 1)).Distinct().ToList();
            return AddChain([.. names.Select(n => (n.Name, (byte)(n.IsFolder ? 1 : 2), n.IsFolder ? AddFolder($"{path}{n.Name}/") : -1, n.IsFolder ? null : (byte[]?)streams[path + n.Name]))]);
        }

        entries[0] = entries[0] with { Child = AddFolder(string.Empty) };

        var fat = new List<int>();
        var body = new MemoryStream();
        int Store(byte[] data)
        {
            var count = Math.Max(1, (data.Length + Sector - 1) / Sector);
            var start = fat.Count;
            for (var i = 0; i < count; i++) fat.Add(i == count - 1 ? -2 : fat.Count + 1);
            body.Write(data);
            body.Write(new byte[count * Sector - data.Length]);
            return start;
        }

        using var directory = new MemoryStream();
        foreach (var entry in entries)
        {
            var record = new byte[128];
            Encoding.Unicode.GetBytes(entry.Name).CopyTo(record, 0);
            BitConverter.GetBytes((ushort)((entry.Name.Length + 1) * 2)).CopyTo(record, 64);
            record[66] = entry.Type;
            BitConverter.GetBytes(-1).CopyTo(record, 68);
            BitConverter.GetBytes(entry.Next).CopyTo(record, 72);
            BitConverter.GetBytes(entry.Child).CopyTo(record, 76);
            BitConverter.GetBytes(entry.Data is null ? -2 : Store(entry.Data)).CopyTo(record, 116);
            BitConverter.GetBytes(entry.Data?.Length ?? 0).CopyTo(record, 120);
            directory.Write(record);
        }

        var directoryStart = Store(directory.ToArray());
        var fatSectors = 1;
        while ((fat.Count + fatSectors) * 4 > fatSectors * Sector) fatSectors++;
        var fatStart = fat.Count;
        for (var i = 0; i < fatSectors; i++) fat.Add(-3);
        while (fat.Count % (Sector / 4) != 0) fat.Add(-1);

        var header = new byte[Sector];
        new byte[] { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 }.CopyTo(header, 0);
        BitConverter.GetBytes((ushort)9).CopyTo(header, 30);
        BitConverter.GetBytes((ushort)6).CopyTo(header, 32);
        BitConverter.GetBytes(directoryStart).CopyTo(header, 48);
        BitConverter.GetBytes(0).CopyTo(header, 56); // No stream is small enough for the mini stream.
        BitConverter.GetBytes(-2).CopyTo(header, 60);
        BitConverter.GetBytes(-2).CopyTo(header, 68);
        for (var i = 0; i < 109; i++) BitConverter.GetBytes(i < fatSectors ? fatStart + i : -1).CopyTo(header, 76 + i * 4);
        return [.. header, .. body.ToArray(), .. fat.SelectMany(BitConverter.GetBytes)];
    }
}
