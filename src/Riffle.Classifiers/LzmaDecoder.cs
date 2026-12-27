using System.Buffers.Binary;

namespace Riffle.Classifiers;

/// <summary>
/// Undoes LZMA and LZMA2, the compression of .7z and .xz files. What is unpacked is kept in one block, which also serves
/// as the text that later parts repeat, so nothing is unpacked past a limit.
/// </summary>
internal sealed class LzmaDecoder
{
    private const int ModelBits = 11;
    private const int MoveBits = 5;
    private const int Even = 1 << (ModelBits - 1);
    private const int States = 12;
    private const int ShortestMatch = 2;

    private readonly byte[] _input;
    private readonly int _limit;
    private byte[] _output;
    private int _at;
    private int _start;

    // The chances that the coder has learnt so far. A set for each kind of choice it makes.
    private ushort[] _literal = [];
    private readonly ushort[] _isMatch = new ushort[States << 4], _isRepeatedLong = new ushort[States << 4];
    private readonly ushort[] _isRepeated = new ushort[States], _isRepeated0 = new ushort[States], _isRepeated1 = new ushort[States], _isRepeated2 = new ushort[States];
    private readonly ushort[] _slots = new ushort[4 << 6], _distances = new ushort[128], _align = new ushort[16];
    private readonly Lengths _matchLengths = new(), _repeatedLengths = new();
    private int _literalContext, _literalPosition, _position;
    private int _state, _last0, _last1, _last2, _last3;
    private uint _range, _code;

    private sealed class Lengths
    {
        public ushort[] Choice { get; } = new ushort[2];

        public ushort[] Low { get; } = new ushort[16 << 3];

        public ushort[] Middle { get; } = new ushort[16 << 3];

        public ushort[] High { get; } = new ushort[256];

        public void Reset()
        {
            foreach (var chances in new[] { Choice, Low, Middle, High }) Array.Fill(chances, (ushort)Even);
        }
    }

    private LzmaDecoder(ReadOnlyMemory<byte> input, int limit)
    {
        (_input, _limit) = (input.ToArray(), limit);
        _output = new byte[Math.Min(limit, Math.Max(4096, input.Length * 2))];
    }

    private int Count { get; set; }

    private bool IsFull => Count >= _limit;

    /// <summary>Unpacks LZMA as a .7z file holds it, which keeps how it was packed somewhere else.</summary>
    /// <param name="settings">Five bytes that say how it was packed.</param>
    /// <param name="size">How much there is to unpack.</param>
    /// <param name="limit">Where to stop.</param>
    public static byte[] Lzma(ReadOnlyMemory<byte> packed, ReadOnlySpan<byte> settings, long size, int limit, out bool cut)
    {
        if (settings.Length < 5) throw Damaged();
        var decoder = new LzmaDecoder(packed, (int)Math.Min(size, limit));
        decoder.SetUp(settings[0]);
        decoder.StartRange();
        decoder.Run(decoder._limit);
        cut = decoder.Count < size;
        return decoder.Result();
    }

    /// <summary>Unpacks LZMA2, which is LZMA in parts that each say how long they are.</summary>
    /// <param name="read">How much of the packed data it took.</param>
    public static byte[] Lzma2(ReadOnlyMemory<byte> packed, int limit, out bool cut, out int read)
    {
        var decoder = new LzmaDecoder(packed, limit);
        cut = !decoder.RunParts();
        read = decoder._at;
        return decoder.Result();
    }

    private byte[] Result() => Count == _output.Length ? _output : _output[..Count];

    private static InvalidDataException Damaged() => new("The compressed data is damaged.");

    // ─── LZMA2 ───────────────────────────────────────────────────────────────

    /// <returns>False when it stopped before the end.</returns>
    private bool RunParts()
    {
        while (true)
        {
            var control = Next();
            if (control == 0) return true;
            if (IsFull) return false;
            if (control < 0x80)
            {
                if (control > 2) throw Damaged();
                var length = ((Next() << 8) | Next()) + 1;
                if (control == 1) _start = Count;
                if (length > _input.Length - _at) throw Damaged();
                var taken = Math.Min(length, _limit - Count);
                Grow(Count + taken);
                _input.AsSpan(_at, taken).CopyTo(_output.AsSpan(Count));
                Count += taken;
                _at += length;
                if (taken < length) return false;
                continue;
            }

            var size = (((control & 0x1F) << 16) | (Next() << 8) | Next()) + 1;
            var packed = ((Next() << 8) | Next()) + 1;
            var reset = (control >> 5) & 3;
            if (reset == 3) _start = Count;
            if (reset >= 2) SetUp(Next());
            else if (reset == 1) ResetChances();
            if (_literal.Length == 0) throw Damaged();

            var end = _at + packed;
            var whole = (long)Count + size;
            StartRange();
            if (!Run((int)Math.Min(_limit, whole))) throw Damaged();
            if (whole > _limit) return false;
            _at = end;
        }
    }

    // ─── LZMA ────────────────────────────────────────────────────────────────

    private void SetUp(int settings)
    {
        if (settings >= 9 * 5 * 5) throw Damaged();
        _literalContext = settings % 9;
        _literalPosition = settings / 9 % 5;
        _position = settings / 45;
        _literal = new ushort[0x300 << (_literalContext + _literalPosition)];
        ResetChances();
    }

    private void ResetChances()
    {
        foreach (var chances in new[] { _literal, _isMatch, _isRepeatedLong, _isRepeated, _isRepeated0, _isRepeated1, _isRepeated2, _slots, _distances, _align }) Array.Fill(chances, (ushort)Even);
        _matchLengths.Reset();
        _repeatedLengths.Reset();
        (_state, _last0, _last1, _last2, _last3) = (0, 0, 0, 0, 0);
    }

    private void StartRange()
    {
        Next();
        _range = uint.MaxValue;
        _code = 0;
        for (var i = 0; i < 4; i++) _code = (_code << 8) | Next();
    }

    /// <returns>False when the data says that it ends before the amount asked for.</returns>
    private bool Run(int until)
    {
        while (Count < until)
        {
            var place = (Count - _start) & ((1 << _position) - 1);
            if (Bit(ref _isMatch[(_state << 4) + place]) == 0)
            {
                Literal();
                continue;
            }

            int length;
            if (Bit(ref _isRepeated[_state]) == 0)
            {
                (_last3, _last2, _last1) = (_last2, _last1, _last0);
                length = Length(_matchLengths, place);
                _state = _state < 7 ? 7 : 10;
                _last0 = Distance(length);
                if (_last0 == -1) return false;
            }
            else
            {
                if (Count == _start) throw Damaged();
                if (Bit(ref _isRepeated0[_state]) == 0)
                {
                    if (Bit(ref _isRepeatedLong[(_state << 4) + place]) == 0)
                    {
                        _state = _state < 7 ? 9 : 11;
                        Repeat(1, until);
                        continue;
                    }
                }
                else if (Bit(ref _isRepeated1[_state]) == 0)
                {
                    (_last0, _last1) = (_last1, _last0);
                }
                else if (Bit(ref _isRepeated2[_state]) == 0)
                {
                    (_last0, _last1, _last2) = (_last2, _last0, _last1);
                }
                else
                {
                    (_last0, _last1, _last2, _last3) = (_last3, _last0, _last1, _last2);
                }

                length = Length(_repeatedLengths, place);
                _state = _state < 7 ? 8 : 11;
            }

            Repeat(length + ShortestMatch, until);
        }

        return true;
    }

    private void Literal()
    {
        var before = Count > _start ? _output[Count - 1] : 0;
        var set = 0x300 * ((((Count - _start) & ((1 << _literalPosition) - 1)) << _literalContext) + (before >> (8 - _literalContext)));
        var symbol = 1;
        if (_state >= 7)
        {
            // Right after a repeat, the byte is not the one that would have gone on repeating.
            if (_last0 < 0 || _last0 >= Count - _start) throw Damaged();
            int match = _output[Count - _last0 - 1];
            do
            {
                var expected = (match >> 7) & 1;
                match <<= 1;
                var bit = Bit(ref _literal[set + ((1 + expected) << 8) + symbol]);
                symbol = (symbol << 1) | bit;
                if (expected != bit) break;
            }
            while (symbol < 0x100);
        }

        while (symbol < 0x100) symbol = (symbol << 1) | Bit(ref _literal[set + symbol]);
        Grow(Count + 1);
        _output[Count++] = (byte)symbol;
        _state = _state < 4 ? 0 : _state < 10 ? _state - 3 : _state - 6;
    }

    private int Length(Lengths lengths, int place)
    {
        if (Bit(ref lengths.Choice[0]) == 0) return Tree(lengths.Low, place << 3, 3);
        if (Bit(ref lengths.Choice[1]) == 0) return 8 + Tree(lengths.Middle, place << 3, 3);
        return 16 + Tree(lengths.High, 0, 8);
    }

    private int Distance(int length)
    {
        var slot = Tree(_slots, Math.Min(length, 3) << 6, 6);
        if (slot < 4) return slot;
        var bits = (slot >> 1) - 1;
        var distance = (uint)(2 | (slot & 1)) << bits;
        if (slot < 14) return (int)distance + ReverseTree(_distances, (int)distance - slot, bits);
        for (var i = bits - 5; i >= 0; i--)
        {
            _range >>= 1;
            _code -= _range;
            var isLow = 0u - (_code >> 31);
            _code += _range & isLow;
            Refill();
            distance += (isLow + 1) << (i + 4);
        }

        return (int)(distance + (uint)ReverseTree(_align, 0, 4));
    }

    private void Repeat(int length, int until)
    {
        if (_last0 < 0 || _last0 >= Count - _start) throw Damaged();
        length = Math.Min(length, until - Count);
        Grow(Count + length);
        for (var from = Count - _last0 - 1; length > 0; length--) _output[Count++] = _output[from++];
    }

    // ─── Bits ────────────────────────────────────────────────────────────────

    private int Tree(ushort[] chances, int from, int bits)
    {
        var symbol = 1;
        for (var i = 0; i < bits; i++) symbol = (symbol << 1) | Bit(ref chances[from + symbol]);
        return symbol - (1 << bits);
    }

    private int ReverseTree(ushort[] chances, int from, int bits)
    {
        var (symbol, value) = (1, 0);
        for (var i = 0; i < bits; i++)
        {
            var bit = Bit(ref chances[from + symbol]);
            symbol = (symbol << 1) | bit;
            value |= bit << i;
        }

        return value;
    }

    private int Bit(ref ushort chance)
    {
        var bound = (_range >> ModelBits) * chance;
        int bit;
        if (_code < bound)
        {
            _range = bound;
            chance += (ushort)(((1 << ModelBits) - chance) >> MoveBits);
            bit = 0;
        }
        else
        {
            _range -= bound;
            _code -= bound;
            chance -= (ushort)(chance >> MoveBits);
            bit = 1;
        }

        Refill();
        return bit;
    }

    private void Refill()
    {
        if (_range >= 1u << 24) return;
        _range <<= 8;
        _code = (_code << 8) | Next();
    }

    private byte Next() => _at < _input.Length ? _input[_at++] : throw Damaged();

    private void Grow(int size)
    {
        if (size > _output.Length) Array.Resize(ref _output, (int)Math.Min(_limit, Math.Max(size, _output.Length * 2L)));
    }
}

/// <summary>Reads .xz files, which hold LZMA2 in blocks.</summary>
internal static class XzReader
{
    private const int Lzma2 = 0x21;

    public static bool IsMatch(ReadOnlySpan<byte> data) => data.StartsWith((ReadOnlySpan<byte>)[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]);

    public static byte[] Unpack(ReadOnlyMemory<byte> file, int limit, out bool cut)
    {
        var data = file.Span;
        using var output = new MemoryStream();
        cut = false;
        for (var at = 0; at + 12 <= data.Length && IsMatch(data[at..]);)
        {
            var check = (data[at + 7] & 0x0F) switch { 0 => 0, 1 => 4, 4 => 8, 10 => 32, _ => throw new InvalidDataException("The XZ file is of a newer kind.") };
            at += 12;
            while (at < data.Length && data[at] != 0)
            {
                // The header says how the block was packed. Anything else was meant for programs, such as a filter for their code.
                var next = at + ((data[at] + 1) * 4);
                if (next > data.Length) throw new InvalidDataException("The XZ file stops part of the way.");
                var flags = data[at + 1];
                var field = at + 2;
                if ((flags & 0x40) != 0) Number(data, ref field);
                if ((flags & 0x80) != 0) Number(data, ref field);
                if ((flags & 3) != 0 || Number(data, ref field) != Lzma2) throw new InvalidDataException("The XZ file was packed in a way that Riffle does not know.");
                output.Write(LzmaDecoder.Lzma2(file[next..], (int)Math.Max(0, limit - output.Length), out cut, out var read));
                if (cut) return output.ToArray();
                at = ((next + read + 3) & ~3) + check;
            }

            // A list of the blocks and a footer follow the last one. Files can then be joined one after another.
            if (at >= data.Length) throw new InvalidDataException("The XZ file stops part of the way.");
            at++;
            for (var left = 2 * Number(data, ref at); left > 0; left--) Number(data, ref at);
            at = ((at + 3) & ~3) + 4 + 12;
            while (at + 4 <= data.Length && BinaryPrimitives.ReadInt32LittleEndian(data[at..]) == 0) at += 4;
        }

        return output.ToArray();
    }

    private static long Number(ReadOnlySpan<byte> data, ref int at)
    {
        long value = 0;
        for (var shift = 0; shift < 63 && at < data.Length; shift += 7)
        {
            var next = data[at++];
            value |= (long)(next & 0x7F) << shift;
            if ((next & 0x80) == 0) return value;
        }

        throw new InvalidDataException("The XZ file is damaged.");
    }
}
