namespace Riffle.Classifiers;

/// <summary>
/// How much may still be read from one file, counting everything packed inside it. Files inside files share
/// one allowance, so an archive made to unpack without end costs no more than a large document.
/// </summary>
internal sealed class ReadingAllowance
{
    /// <summary>How far in Riffle goes, such as a document in an archive attached to an archived email.</summary>
    public const int MaxDepth = 4;

    private sealed class Totals
    {
        public int Files;
        public int Bytes;
        public int Characters = 8 * 1024 * 1024;
        public int Pictures = 40;
        public IPictureReader? PictureReader;
    }

    private readonly Totals _left;
    private readonly int _depth;

    /// <param name="pictures">Reads the text in pictures. Without one, they are left unread.</param>
    public ReadingAllowance(int files = 1_000, int bytes = 64 * 1024 * 1024, IPictureReader? pictures = null)
        : this(new Totals { Files = files, Bytes = bytes, PictureReader = pictures }, 0) { }

    private ReadingAllowance(Totals left, int depth)
    {
        _left = left;
        _depth = depth;
    }

    /// <summary>True when what is packed inside this file is too deep to open.</summary>
    public bool IsDeepest => _depth >= MaxDepth;

    /// <summary>True when there is nothing left to read another file with.</summary>
    public bool IsSpent => _left.Files <= 0 || _left.Bytes <= 0 || _left.Characters <= 0;

    public int Characters => _left.Characters;

    public int Bytes => _left.Bytes;

    /// <summary>The same allowance, one file further in.</summary>
    public ReadingAllowance Inside() => new(_left, _depth + 1);

    /// <summary>Counts one more file. False when there is nothing left to read it with.</summary>
    public bool TryOpenAnother() => !IsSpent && _left.Files-- > 0;

    /// <summary>True when Riffle was told to read the text in pictures.</summary>
    public bool ReadsPictures => _left.PictureReader is not null;

    /// <summary>The text in a picture, or null when it was not read. Each one takes seconds, so there is a limit for one file.</summary>
    public string? ReadPicture(ReadOnlyMemory<byte> picture)
    {
        if (_left.PictureReader is not { } reader || !PictureFile.CanRead(picture.Span, out var isTooSmall)) return null;
        if (isTooSmall) return string.Empty;
        return _left.Pictures-- > 0 ? reader.Read(picture) : null;
    }

    public void SpendBytes(int bytes) => _left.Bytes -= bytes;

    public void SpendCharacters(int characters) => _left.Characters -= characters;
}

/// <summary>Stops after so many bytes, because a small compressed file can unpack to something enormous.</summary>
internal sealed class CappedStream(Stream inner, int limit) : Stream
{
    private int _left = limit;

    /// <summary>How much has been read so far.</summary>
    public int Taken { get; private set; }

    /// <summary>True when there was more to read than the limit allows.</summary>
    public bool WasCut { get; private set; }

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override int Read(Span<byte> buffer)
    {
        if (buffer.Length == 0) return 0;
        if (_left == 0)
        {
            WasCut |= inner.ReadByte() >= 0;
            return 0;
        }

        var read = inner.Read(buffer[..Math.Min(buffer.Length, _left)]);
        _left -= read;
        Taken += read;
        return read;
    }

    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override void Flush() { }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
