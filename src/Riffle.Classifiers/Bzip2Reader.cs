namespace Riffle.Classifiers;

/// <summary>Reads .bz2 files. Each block of up to 900 KB was sorted so that like letters stand together, and is put back in order here.</summary>
internal static class Bzip2Reader
{
    private const long BlockStart = 0x314159265359;
    private const long End = 0x177245385090;
    private const int LongestCode = 20;
    private const int CodesPerTable = 50;

    public static bool IsMatch(ReadOnlySpan<byte> data) => data.Length > 10 && data[0] == 'B' && data[1] == 'Z' && data[2] == 'h' && data[3] is >= (byte)'1' and <= (byte)'9' && data[4] == 0x31 && data[5] == 0x41 && data[6] == 0x59;

    public static byte[] Unpack(ReadOnlyMemory<byte> file, int limit, out bool cut)
    {
        var output = new List<byte>(Math.Min(limit, file.Length * 4));
        var bits = new Bits(file);
        cut = false;

        // Files can be joined one after another.
        while (bits.Left >= 80 && bits.Read(16) == 0x425A && bits.Read(8) == 'h')
        {
            var largest = (bits.Read(8) - '0') * 100_000;
            if (largest is < 100_000 or > 900_000) break;
            while (true)
            {
                var mark = ((long)bits.Read(24) << 24) | (uint)bits.Read(24);
                bits.Read(16);
                bits.Read(16); // A checksum.
                if (mark == End) break;
                if (mark != BlockStart) throw Damaged();
                if (!Block(bits, largest, output, limit))
                {
                    cut = true;
                    return [.. output];
                }
            }

            bits.SkipToByte();
        }

        return [.. output];
    }

    private static InvalidDataException Damaged() => new("The BZIP2 file is damaged.");

    private static bool Block(Bits bits, int largest, List<byte> output, int limit)
    {
        if (bits.Read(1) != 0) throw Damaged(); // An old way of mixing up the data that no program has used for decades.
        var first = bits.Read(24);

        // The letters that the block uses.
        var groups = bits.Read(16);
        var letters = new List<byte>();
        for (var g = 0; g < 16; g++)
        {
            if ((groups & (0x8000 >> g)) == 0) continue;
            var used = bits.Read(16);
            for (var i = 0; i < 16; i++) if ((used & (0x8000 >> i)) != 0) letters.Add((byte)((g * 16) + i));
        }

        var tableCount = bits.Read(3);
        var selectors = new byte[bits.Read(15)];
        if (letters.Count == 0 || tableCount is < 2 or > 6 || selectors.Length == 0) throw Damaged();
        var recent = Enumerable.Range(0, tableCount).Select(static i => (byte)i).ToList();
        for (var i = 0; i < selectors.Length; i++)
        {
            var back = 0;
            while (bits.Read(1) == 1) if (++back >= tableCount) throw Damaged();
            selectors[i] = ToFront(recent, back);
        }

        var tables = Enumerable.Range(0, tableCount).Select(_ => new Codes(bits, letters.Count + 2)).ToList();

        // The letters in sorted order. Runs of the latest letter are written as numbers in base two.
        var sorted = new byte[largest];
        var count = 0;
        var counts = new int[256];
        var latest = letters;
        var end = letters.Count + 1;
        var (run, weight) = (0, 1);
        for (var read = 0; ; read++)
        {
            if (read / CodesPerTable >= selectors.Length) throw Damaged();
            var symbol = tables[selectors[read / CodesPerTable]].Read(bits);
            if (symbol <= 1)
            {
                run += weight << symbol;
                weight <<= 1;
                if (run > largest) throw Damaged();
                continue;
            }

            if (run > 0)
            {
                if (run > largest - count) throw Damaged();
                sorted.AsSpan(count, run).Fill(latest[0]);
                counts[latest[0]] += run;
                count += run;
                (run, weight) = (0, 1);
            }

            if (symbol == end) break;
            if (count >= largest) throw Damaged();
            var letter = ToFront(latest, symbol - 1);
            sorted[count++] = letter;
            counts[letter]++;
        }

        if (count == 0) return true;
        if (first >= count) throw Damaged();

        // Each letter says where the one after it is.
        var starts = new int[256];
        for (var i = 1; i < 256; i++) starts[i] = starts[i - 1] + counts[i - 1];
        var next = new int[count];
        for (var i = 0; i < count; i++) next[starts[sorted[i]]++] = i;

        var (at, same, last) = (next[first], 0, -1);
        for (var i = 0; i < count; i++, at = next[at])
        {
            var letter = sorted[at];
            if (same == 4)
            {
                // Four of the same letter are followed by how many more there are.
                for (var more = Math.Min(letter, limit - output.Count); more > 0; more--) output.Add((byte)last);
                (same, last) = (0, -1);
            }
            else
            {
                output.Add(letter);
                same = letter == last ? same + 1 : 1;
                last = letter;
            }

            if (output.Count >= limit) return false;
        }

        return true;
    }

    private static byte ToFront(List<byte> list, int index)
    {
        if (index >= list.Count) throw Damaged();
        var value = list[index];
        list.RemoveAt(index);
        list.Insert(0, value);
        return value;
    }

    /// <summary>One of the sets of codes that a block is written in. The most common letters have the shortest.</summary>
    private sealed class Codes
    {
        private readonly int[] _limit = new int[LongestCode + 2], _base = new int[LongestCode + 2];
        private readonly int[] _symbols;

        public Codes(Bits bits, int symbols)
        {
            var lengths = new int[symbols];
            var length = bits.Read(5);
            for (var i = 0; i < symbols; i++)
            {
                while (true)
                {
                    if (length is < 1 or > LongestCode) throw Damaged();
                    if (bits.Read(1) == 0) break;
                    length += bits.Read(1) == 0 ? 1 : -1;
                }

                lengths[i] = length;
            }

            _symbols = [.. Enumerable.Range(0, symbols).OrderBy(i => lengths[i])];
            var (code, index) = (0, 0);
            for (var l = 1; l <= LongestCode; l++)
            {
                var ofLength = lengths.Count(n => n == l);
                _base[l] = index - code;
                code += ofLength;
                index += ofLength;
                _limit[l] = code;
                code <<= 1;
            }
        }

        public int Read(Bits bits)
        {
            var code = 0;
            for (var length = 1; length <= LongestCode; length++)
            {
                code = (code << 1) | bits.Read(1);
                if (code < _limit[length] && code + _base[length] is >= 0 and var index && index < _symbols.Length) return _symbols[index];
            }

            throw Damaged();
        }
    }

    private sealed class Bits(ReadOnlyMemory<byte> data)
    {
        private long _at;

        public long Left => (data.Length * 8L) - _at;

        public int Read(int count)
        {
            if (Left < count) throw Damaged();
            var value = 0;
            var span = data.Span;
            while (count > 0)
            {
                var offset = (int)(_at & 7);
                var taken = Math.Min(8 - offset, count);
                value = (value << taken) | ((span[(int)(_at >> 3)] >> (8 - offset - taken)) & ((1 << taken) - 1));
                _at += taken;
                count -= taken;
            }

            return value;
        }

        public void SkipToByte() => _at = (_at + 7) & ~7L;
    }
}
