using System.Text;

namespace Riffle.Classifiers;

internal sealed record PdfAttachment(string Name, byte[] Content);

/// <summary>What could be read from a PDF, and whether anything stood in the way.</summary>
internal sealed record PdfText(
    IReadOnlyList<(string Source, string Text, string Rows, string Place)> Sections,
    IReadOnlyList<PdfAttachment> Attachments,
    bool NeedsPassword,
    bool LooksScanned,
    int PicturePages,
    IReadOnlyList<(int Page, Func<byte[]?> File)> Pictures,
    int Pages,
    bool Truncated,
    IReadOnlyList<byte[]> LooseContent);

/// <summary>
/// Reads the text of a PDF page by page, in the order it is drawn, along with form fields, comments,
/// and attachments. Positions are followed closely enough to keep table cells and lines apart.
/// </summary>
internal sealed class PdfTextReader
{
    private const int MaxPages = 1_000;
    private const int MaxFormDepth = 12;
    private const int MaxAttachments = 20;

    /// <summary>A scan can have a page number or a stamp typed over it. A page of its own has more to say than this.</summary>
    private const int FewestCharactersOfAPage = 50;

    private readonly PdfDocument _document;
    private readonly int _maxCharacters;
    private readonly Dictionary<object, PdfFont> _fonts = new(ReferenceEqualityComparer.Instance);
    private int _characters;
    private int _images;
    private int _picturePages;
    private readonly List<(int Page, Func<byte[]?> File)> _pictures = [];

    private PdfTextReader(PdfDocument document, int maxCharacters)
    {
        _document = document;
        _maxCharacters = maxCharacters;
    }

    public static PdfText Read(byte[] data, int maxCharacters)
    {
        var document = new PdfDocument(data);
        return document.NeedsPassword
            ? new PdfText([], [], NeedsPassword: true, LooksScanned: false, PicturePages: 0, Pictures: [], Pages: 0, Truncated: false, LooseContent: [])
            : new PdfTextReader(document, maxCharacters).Read();
    }

    private PdfText Read()
    {
        var sections = new List<(string, string, string, string)>();
        var tables = new PdfTables();
        var pages = FindPages();
        var number = 0;
        foreach (var (page, resources) in pages.Take(MaxPages))
        {
            number++;
            if (_characters >= _maxCharacters) break;
            var canvas = new Canvas();
            Interpret(PageContent(page), resources, Matrix.Identity, canvas, 0);
            var text = canvas.ToString();
            if (canvas.Pictures > AreaOf(page) * 0.4 && text.Count(static c => !char.IsWhiteSpace(c)) < FewestCharactersOfAPage)
            {
                _picturePages++;
                foreach (var picture in canvas.Items) _pictures.Add((number, () => PdfPicture.AsFile(_document, picture)));
            }

            if (string.IsNullOrWhiteSpace(text)) continue;
            _characters += text.Length;
            sections.Add(($"pdf:page {number}", text, tables.Read(canvas.Pieces), $"Page {number:N0}"));
        }

        // Unreadable fonts and scans both leave pages that show content but yield almost no text.
        var looksScanned = pages.Count > 0 && _characters < pages.Count * 8 && (_images > 0 || _fonts.Values.Any(static f => f.UnmappedCodes > 0));
        var attachments = new List<PdfAttachment>();
        var details = ReadObjects(attachments);
        if (details.Length > 0) sections.Add(("pdf:fields", details, TableText.FromTabbedText(details), "Form fields and comments"));
        return new PdfText(sections, attachments, false, looksScanned, _picturePages, _pictures, number, _characters >= _maxCharacters || pages.Count > MaxPages, pages.Count == 0 ? FindLooseContent() : []);
    }

    /// <summary>The size of a page, in square points. Most are A4 or close to it.</summary>
    private double AreaOf(Dictionary<string, object?> page) =>
        _document.Resolve(page.GetValueOrDefault("MediaBox")) is List<object?> { Count: 4 } box && box.Select(_document.Resolve).ToList() is [double left, double bottom, double right, double top] && Math.Abs((right - left) * (top - bottom)) is > 0 and var area
            ? area
            : 595 * 842;

    /// <summary>Drawing commands from a file so damaged that its pages cannot be found.</summary>
    private List<byte[]> FindLooseContent() =>
        _document.ObjectNumbers
            .Select(number => _document.Resolve(new PdfReference(number)))
            .OfType<PdfStream>()
            .Select(_document.Decode)
            .Where(static content => content.AsSpan().IndexOf("Tj"u8) >= 0 || content.AsSpan().IndexOf("TJ"u8) >= 0)
            .ToList();

    private List<(Dictionary<string, object?> Page, Dictionary<string, object?>? Resources)> FindPages()
    {
        var pages = new List<(Dictionary<string, object?>, Dictionary<string, object?>?)>();
        var visited = new HashSet<object>(ReferenceEqualityComparer.Instance);

        void Walk(object? node, Dictionary<string, object?>? inherited)
        {
            if (_document.Resolve(node) is not Dictionary<string, object?> map || !visited.Add(map) || pages.Count > MaxPages) return;
            var resources = _document.Dictionary(map, "Resources") ?? inherited;
            if (_document.Resolve(map.GetValueOrDefault("Kids")) is List<object?> kids)
            {
                foreach (var kid in kids) Walk(kid, resources);
            }
            else if (_document.Name(map, "Type") is "Page" or null)
            {
                pages.Add((map, resources));
            }
        }

        Walk(_document.Dictionary(_document.Resolve(_document.Trailer.GetValueOrDefault("Root")) as Dictionary<string, object?>, "Pages"), null);
        if (pages.Count > 0) return pages;

        // The page tree is missing, usually because the file is cut short. Take pages as they come.
        foreach (var number in _document.ObjectNumbers)
        {
            if (_document.Resolve(new PdfReference(number)) is Dictionary<string, object?> map && _document.Name(map, "Type") == "Page") pages.Add((map, _document.Dictionary(map, "Resources")));
        }

        return pages;
    }

    private byte[] PageContent(Dictionary<string, object?> page)
    {
        switch (_document.Resolve(page.GetValueOrDefault("Contents")))
        {
            case PdfStream single:
                return _document.Decode(single);
            case List<object?> parts:
                using (var joined = new MemoryStream())
                {
                    foreach (var part in parts)
                    {
                        if (_document.Resolve(part) is PdfStream stream) joined.Write(_document.Decode(stream));
                        joined.WriteByte((byte)'\n');
                    }

                    return joined.ToArray();
                }

            default:
                return [];
        }
    }

    private readonly record struct Matrix(double A, double B, double C, double D, double E, double F)
    {
        public static readonly Matrix Identity = new(1, 0, 0, 1, 0, 0);

        /// <summary>This transformation followed by another.</summary>
        public Matrix Then(Matrix m) => new(
            A * m.A + B * m.C, A * m.B + B * m.D,
            C * m.A + D * m.C, C * m.B + D * m.D,
            E * m.A + F * m.C + m.E, E * m.B + F * m.D + m.F);
    }

    /// <summary>Collects text, turning the gaps between runs into spaces, tabs, and line breaks.</summary>
    private sealed class Canvas
    {
        private readonly StringBuilder _text = new();
        private readonly List<(PlacedText Piece, (double, double) Direction)> _pieces = [];
        private double _x, _y;

        /// <summary>How much of the page its pictures cover, in square points. A scan can come in many strips.</summary>
        public double Pictures { get; private set; }

        /// <summary>The pictures that are large enough to be a scan, or a part of one.</summary>
        public List<PdfStream> Items { get; } = [];

        public void AddPicture(Matrix place, PdfStream? item = null)
        {
            const double Smallest = 20_000;
            const int Most = 12;
            var area = Math.Abs((place.A * place.D) - (place.B * place.C));
            Pictures += area;
            if (item is not null && area >= Smallest && Items.Count < Most) Items.Add(item);
        }

        /// <summary>Longer than any cell, so that a page made of one endless line is not put together again and again.</summary>
        private const int LongestPiece = 2_000;

        /// <summary>Each piece of text with its place. What is written in another direction than the rest is left out.</summary>
        public IEnumerable<PlacedText> Pieces =>
            _pieces.Count == 0 ? [] : _pieces.CountBy(static p => p.Direction).MaxBy(static d => d.Value).Key is var main ? _pieces.Where(p => p.Direction == main).Select(static p => p.Piece) : [];

        /// <param name="goesOn">True when this is drawn together with what came before, as the words of one cell are.</param>
        public void Add(string text, Matrix start, double advance, double size, bool goesOn)
        {
            if (text.Length == 0) return;
            var length = Math.Sqrt(start.A * start.A + start.B * start.B);
            var (dx, dy) = length > 0 ? (start.A / length, start.B / length) : (1d, 0d);
            size = Math.Max(0.1, Math.Abs(size));
            var (along, across) = (double.MaxValue, 0d);
            if (_text.Length > 0)
            {
                double gapX = start.E - _x, gapY = start.F - _y;
                along = gapX * dx + gapY * dy;
                across = Math.Abs(gapX * dy - gapY * dx);
                if (across > size * 0.5 || along < -size * 2) Break('\n');
                else if (along > size * 1.5) Break('\t');
                else if (along > size * 0.18) Break(' ');
            }

            _text.Append(text);
            MoveTo(start.E + dx * advance, start.F + dy * advance);

            var direction = (Math.Round(dx, 2), Math.Round(dy, 2));
            var (from, down) = (start.E * dx + start.F * dy, start.E * dy - start.F * dx);
            var isSameCell = _pieces.Count > 0 && _pieces[^1].Direction == direction && across < size * 0.1 && goesOn && Math.Abs(along) < size;
            if (isSameCell && _pieces[^1].Piece.Text.Length < LongestPiece) _pieces[^1] = (_pieces[^1].Piece with { Text = $"{_pieces[^1].Piece.Text}{(along > size * 0.18 ? " " : string.Empty)}{text}", To = from + advance }, direction);
            else _pieces.Add((new PlacedText(text, from, from + advance, down, size), direction));
        }

        /// <summary>Accounts for something drawn whose text is already known.</summary>
        public void Skip(Matrix start, double advance)
        {
            var length = Math.Sqrt(start.A * start.A + start.B * start.B);
            if (length > 0) MoveTo(start.E + start.A / length * advance, start.F + start.B / length * advance);
        }

        private void MoveTo(double x, double y) => (_x, _y) = (x, y);

        private void Break(char separator)
        {
            var last = _text[^1];
            if (last == '\n' || (separator == ' ' && char.IsWhiteSpace(last))) return;
            _text.Append(separator);
        }

        public override string ToString() => _text.ToString();
    }

    private sealed class State
    {
        public Matrix Transform = Matrix.Identity;
        public PdfFont? Font;
        public double Size = 1, CharacterSpacing, WordSpacing, Scale = 1, Leading, Rise;

        public State Copy() => (State)MemberwiseClone();
    }

    private void Interpret(byte[] content, Dictionary<string, object?>? resources, Matrix transform, Canvas canvas, int depth)
    {
        var state = new State { Transform = transform };
        var saved = new Stack<State>();
        Matrix line = Matrix.Identity, text = Matrix.Identity;
        var operands = new List<object?>();
        var lexer = new PdfLexer(content);

        // A tagged span can state the exact text its glyphs stand for, which is how ligatures and
        // substituted shapes are described. That text replaces whatever the glyphs map to.
        var spans = new Stack<bool>();
        string? stated = null;
        var statedShown = false;

        double Operand(int index) => index < operands.Count && operands[index] is double value ? value : 0;
        Matrix OperandMatrix() => new(Operand(0), Operand(1), Operand(2), Operand(3), Operand(4), Operand(5));

        void NextLine(double x, double y) => text = line = new Matrix(1, 0, 0, 1, x, y).Then(line);

        void Show(byte[] codes, bool goesOn = false)
        {
            if (state.Font is null) return;
            var (shown, width, spaces, count) = state.Font.Decode(codes);
            var advance = (width * state.Size + count * state.CharacterSpacing + spaces * state.WordSpacing) * state.Scale;
            var placed = new Matrix(1, 0, 0, 1, 0, state.Rise).Then(text).Then(state.Transform);
            var unit = Math.Sqrt(placed.A * placed.A + placed.B * placed.B);
            if (stated is not null && statedShown)
            {
                canvas.Skip(placed, advance * unit);
            }
            else
            {
                canvas.Add(stated ?? shown, placed, advance * unit, state.Size * Math.Sqrt(placed.C * placed.C + placed.D * placed.D), goesOn);
                statedShown = stated is not null;
            }

            text = new Matrix(1, 0, 0, 1, advance, 0).Then(text);
        }

        while (_characters < _maxCharacters && lexer.TryRead(out var token, allowReferences: false))
        {
            if (token is not PdfOperator { Value: var name })
            {
                if (operands.Count < 64) operands.Add(token);
                continue;
            }

            switch (name)
            {
                case "q": if (saved.Count < 256) saved.Push(state.Copy()); break;
                case "Q": if (saved.TryPop(out var previous)) state = previous; break;
                case "cm": state.Transform = OperandMatrix().Then(state.Transform); break;
                case "BT": text = line = Matrix.Identity; break;
                case "Tf":
                    state.Font = operands.Count > 0 && operands[0] is PdfName font ? FindFont(resources, font.Value) : null;
                    state.Size = Operand(1);
                    break;
                case "Tc": state.CharacterSpacing = Operand(0); break;
                case "Tw": state.WordSpacing = Operand(0); break;
                case "Tz": state.Scale = Operand(0) / 100; break;
                case "TL": state.Leading = Operand(0); break;
                case "Ts": state.Rise = Operand(0); break;
                case "Td": NextLine(Operand(0), Operand(1)); break;
                case "TD":
                    state.Leading = -Operand(1);
                    NextLine(Operand(0), Operand(1));
                    break;
                case "Tm": text = line = OperandMatrix(); break;
                case "T*": NextLine(0, -state.Leading); break;
                case "Tj" when operands.LastOrDefault() is byte[] shown: Show(shown); break;
                case "'" when operands.LastOrDefault() is byte[] shown:
                    NextLine(0, -state.Leading);
                    Show(shown);
                    break;
                case "\"" when operands.LastOrDefault() is byte[] shown:
                    (state.WordSpacing, state.CharacterSpacing) = (Operand(0), Operand(1));
                    NextLine(0, -state.Leading);
                    Show(shown);
                    break;
                case "TJ" when operands.LastOrDefault() is List<object?> pieces:
                    var isFirst = true;
                    foreach (var piece in pieces)
                    {
                        if (piece is byte[] run)
                        {
                            Show(run, goesOn: !isFirst);
                            isFirst = false;
                        }
                        else if (piece is double shift) text = new Matrix(1, 0, 0, 1, -shift / 1000 * state.Size * state.Scale, 0).Then(text);
                    }

                    break;
                case "Do" when operands.LastOrDefault() is PdfName target: Draw(target.Value, resources, state.Transform, canvas, depth); break;
                case "BMC" or "BDC" when spans.Count < 256:
                    var actual = stated is null && name == "BDC" ? ActualText(operands.LastOrDefault(), resources) : null;
                    spans.Push(actual is not null);
                    if (actual is not null) (stated, statedShown) = (actual, false);
                    break;
                case "EMC":
                    if (spans.TryPop(out var ended) && ended) stated = null;
                    break;
                case "BI":
                    _images++;
                    canvas.AddPicture(state.Transform);
                    SkipInlineImage(content, lexer);
                    break;
            }

            operands.Clear();
        }
    }

    private string? ActualText(object? properties, Dictionary<string, object?>? resources)
    {
        var map = properties switch
        {
            Dictionary<string, object?> direct => direct,
            PdfName named => _document.Dictionary(_document.Dictionary(resources, "Properties"), named.Value),
            _ => null,
        };
        return map is not null && _document.Resolve(map.GetValueOrDefault("ActualText")) is byte[] text ? DecodeText(text) : null;
    }

    private void Draw(string name, Dictionary<string, object?>? resources, Matrix transform, Canvas canvas, int depth)
    {
        if (_document.Resolve(_document.Dictionary(resources, "XObject")?.GetValueOrDefault(name)) is not PdfStream item) return;
        if (_document.Name(item.Dictionary, "Subtype") != "Form")
        {
            _images++;
            canvas.AddPicture(transform, item);
            return;
        }

        if (depth >= MaxFormDepth) return;
        if (_document.Resolve(item.Dictionary.GetValueOrDefault("Matrix")) is List<object?> { Count: 6 } m && m.Select(_document.Resolve).ToList() is var v && v.All(static n => n is double))
        {
            transform = new Matrix((double)v[0]!, (double)v[1]!, (double)v[2]!, (double)v[3]!, (double)v[4]!, (double)v[5]!).Then(transform);
        }

        Interpret(_document.Decode(item), _document.Dictionary(item.Dictionary, "Resources") ?? resources, transform, canvas, depth + 1);
    }

    /// <summary>Moves past image data embedded in the page, which would otherwise be read as commands.</summary>
    private static void SkipInlineImage(byte[] content, PdfLexer lexer)
    {
        while (lexer.TryRead(out var token, allowReferences: false) && token is not PdfOperator { Value: "ID" })
        {
        }

        for (var i = lexer.Position; i + 2 < content.Length; i++)
        {
            if (content[i] is 10 or 13 or 32 && content[i + 1] == 'E' && content[i + 2] == 'I' && (i + 3 == content.Length || content[i + 3] is 10 or 13 or 32))
            {
                lexer.Position = i + 3;
                return;
            }
        }

        lexer.Position = content.Length;
    }

    private PdfFont? FindFont(Dictionary<string, object?>? resources, string name)
    {
        if (_document.Dictionary(_document.Dictionary(resources, "Font"), name) is not { } font) return null;
        if (!_fonts.TryGetValue(font, out var known)) _fonts[font] = known = new PdfFont(_document, font);
        return known;
    }

    /// <summary>Form values, comments, and attached files, wherever they sit in the document.</summary>
    private string ReadObjects(List<PdfAttachment> attachments)
    {
        var lines = new StringBuilder();
        void AddLine(string? label, object? value)
        {
            if (_document.Resolve(value) is not byte[] raw || TextString(raw) is not { Length: > 0 } text || lines.Length > _maxCharacters) return;
            lines.Append(string.IsNullOrWhiteSpace(label) ? text : $"{label}: {text}").Append('\n');
        }

        string? Label(Dictionary<string, object?> field)
        {
            var map = field;
            for (var hops = 0; map is not null && hops < 8; hops++, map = _document.Dictionary(map, "Parent"))
            {
                if (_document.Resolve(map.GetValueOrDefault("TU")) is byte[] tooltip) return TextString(tooltip);
                if (_document.Resolve(map.GetValueOrDefault("T")) is byte[] name) return TextString(name);
            }

            return null;
        }

        foreach (var number in _document.ObjectNumbers)
        {
            if (_document.Resolve(new PdfReference(number)) is not Dictionary<string, object?> map) continue;
            if (map.ContainsKey("V") && (map.ContainsKey("FT") || map.ContainsKey("T") || map.ContainsKey("Parent"))) AddLine(Label(map), map["V"]);
            if (_document.Name(map, "Subtype") is { } subtype and not "Widget" && map.ContainsKey("Contents")) AddLine(subtype == "Link" ? null : "Comment", map["Contents"]);
            if (attachments.Count < MaxAttachments && _document.Dictionary(map, "EF") is { } files &&
                _document.Resolve(files.GetValueOrDefault("UF") ?? files.GetValueOrDefault("F")) is PdfStream file)
            {
                var name = (_document.Resolve(map.GetValueOrDefault("UF")) ?? _document.Resolve(map.GetValueOrDefault("F"))) as byte[];
                attachments.Add(new PdfAttachment(name is null ? "attachment.bin" : TextString(name), _document.Decode(file)));
            }
        }

        if (_document.Dictionary(_document.Trailer, "Info") is { } info)
        {
            foreach (var key in new[] { "Title", "Subject", "Author", "Keywords" }) AddLine(key, info.GetValueOrDefault(key));
        }

        return lines.ToString();
    }

    private static string TextString(byte[] raw) => DecodeText(raw).Trim();

    private static string DecodeText(byte[] raw) =>
        raw.Length >= 2 && raw[0] == 0xFE && raw[1] == 0xFF ? Encoding.BigEndianUnicode.GetString(raw, 2, raw.Length - 2)
            : raw.Length >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF ? Encoding.UTF8.GetString(raw, 3, raw.Length - 3)
            : Encoding.Latin1.GetString(raw);
}
