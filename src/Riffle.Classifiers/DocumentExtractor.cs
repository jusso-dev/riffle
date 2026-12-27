using System.Formats.Tar;
using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Riffle.Core;
using Riffle.Core.Models;

namespace Riffle.Classifiers;

/// <summary>A piece of text from a file.</summary>
/// <param name="Source">The kind of text, and a name that no other piece of the file has.</param>
/// <param name="Place">Which part of the file it came from, as a person would say it, such as "Page 4". Null for the main text.</param>
public sealed record ExtractedSegment(string Source, string Text, string? Place = null);

public sealed record ExtractionResult(
    string Format,
    int BytesInspected,
    bool Truncated,
    IReadOnlyList<ExtractedSegment> Segments,
    IReadOnlyList<MipLabelInfo> MipLabels,
    IReadOnlyList<string> Warnings);

/// <summary>
/// Extracts normalised text and Microsoft Purview MIP metadata from plain text,
/// UTF-16, CSV/TSV, JSON, HTML, XML, EML, OOXML (.docx/.xlsx/.pptx), and PDF
/// documents, while fast-skipping opaque binary media files.
/// </summary>
public static partial class DocumentExtractor
{
    public const int DefaultMaxBytes = 2 * 1024 * 1024;
    private const int MaxZipEntries = 128;
    private const int MaxSingleZipEntryBytes = 4 * 1024 * 1024;
    private const int MaxSharedStringBytes = 64 * 1024 * 1024;
    private const int LargestBinarySheet = 64 * 1024 * 1024;
    private const int RoomForASheet = 128 * 1024;

    /// <summary>The largest document or archive that is read whole.</summary>
    private const int MaxContainerBytes = 16 * 1024 * 1024;
    private const int MaxTotalExtractedTextChars = 2 * 1024 * 1024;

    /// <summary>Rows need no working out, so more of them can be read in the same time.</summary>
    private const int MaxDataFileChars = 8 * 1024 * 1024;

    /// <summary>
    /// False when a file was opened but its contents could not be examined, such as an image, a scan
    /// without a text layer, or a document that needs a password.
    /// </summary>
    public static bool CouldInspect(string format)
    {
        // What counts is the file inside one that was only made smaller.
        while (format.IndexOf(':', StringComparison.Ordinal) is > 0 and var end && format[..end] is "gzip" or "xz" or "bzip2" or "zstd") format = format[(end + 1)..];
        return !format.StartsWith("binary-skipped", StringComparison.Ordinal) &&
            !format.EndsWith(":password-protected", StringComparison.Ordinal) &&
            !format.EndsWith("nested-skipped", StringComparison.Ordinal) &&
            format is not ("pdf:no-text" or "unreadable" or "ole:unreadable");
    }

    /// <summary>
    /// Reads the text of a file. Files come from anywhere, so a damaged or hostile one is reported as
    /// unreadable and never stops the scan of everything else.
    /// </summary>
    public static ExtractionResult Extract(
        ReadOnlyMemory<byte> rawBytes,
        string filename,
        string? mimeType = null,
        int maxBytes = DefaultMaxBytes,
        IPictureReader? pictures = null) =>
        Extract(rawBytes, filename, mimeType, maxBytes, new ReadingAllowance(pictures: pictures));

    /// <summary>Reads the text of a file that was too large to fetch whole.</summary>
    public static ExtractionResult Extract(FileParts parts, string filename, int maxBytes = DefaultMaxBytes, IPictureReader? pictures = null)
    {
        if (LargeParquetFile.IsNamed(filename)) return ExtractDataFile(new ReadingAllowance(pictures: pictures), files => ParquetReader.Read(parts, MaxDataFileChars, files));

        var allowance = new ReadingAllowance(pictures: pictures);
        var results = LargeTextFile.Texts(parts, filename).Select(p => Extract(p.Text, p.Name, mimeType: null, maxBytes, allowance)).ToList();
        return results[0] with
        {
            BytesInspected = parts.Parts.Sum(static p => p.Data.Length),
            Truncated = true,
            Segments = NameApart([.. results.SelectMany(static r => r.Segments)]),
            Warnings = [$"Riffle read {Size(parts.Parts.Sum(static p => (long)p.Data.Length))} of its {Size(parts.Length)}: the start, and pieces from all through the rest", .. results.SelectMany(static r => r.Warnings).Distinct(StringComparer.Ordinal)],
        };
    }

    private static string Size(long bytes) => bytes switch
    {
        >= 1024 * 1024 * 1024 => $"{bytes / (1024d * 1024 * 1024):0.#} GB",
        >= 1024 * 1024 => $"{bytes / (1024d * 1024):0.#} MB",
        _ => $"{bytes / 1024d:0} KB",
    };

    /// <summary>True for text whose lines can be told apart a byte at a time. False for anything that Riffle opens in a way of its own.</summary>
    internal static bool IsPlainText(ReadOnlySpan<byte> start) =>
        !start.StartsWith((ReadOnlySpan<byte>)[0xFF, 0xFE]) && !start.StartsWith((ReadOnlySpan<byte>)[0xFE, 0xFF]) && start.IndexOf((byte)0) < 0 && !TryIdentifyBinaryMagic(start, out _) && DecodeText(start) is not null;

    /// <summary>Reads the text of an Outlook file or an Access database that is too large to fetch, a piece at a time.</summary>
    /// <exception cref="RangedFile.FetchException">The source did not send a part of the file.</exception>
    public static ExtractionResult Extract(RangedFile file, IPictureReader? pictures = null)
    {
        var allowance = new ReadingAllowance(files: 4_000, bytes: 256 * 1024 * 1024, pictures);
        var result = AccessReader.IsMatch(file.Read(0, RangedFile.Start).Span) ? ExtractDataFile(allowance, files => AccessReader.Read(file, MaxDataFileChars, files)) : ExtractOutlookStore(file, allowance);
        return result with { Segments = NameApart(result.Segments) };
    }

    private static ExtractionResult Extract(ReadOnlyMemory<byte> rawBytes, string filename, string? mimeType, int maxBytes, ReadingAllowance allowance)
    {
        try
        {
            var before = allowance.Characters;
            var result = ExtractContent(rawBytes, filename, mimeType, maxBytes, allowance);

            // Files inside this one were counted when they were read.
            allowance.SpendCharacters(Math.Max(0, result.Segments.Sum(static s => s.Text.Length) - (before - allowance.Characters)));
            result = result with { Segments = NameApart(result.Segments) };

            var limit = SampleBytesFor(filename, maxBytes, mimeType);
            return rawBytes.Length <= limit || !CouldInspect(result.Format) ? result : result with
            {
                Truncated = true,
                Warnings = [$"The file is larger than {(limit >= 1024 * 1024 ? $"{limit / 1024 / 1024} MB" : $"{limit / 1024} KB")}, and only the start was read", .. result.Warnings],
            };
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return new ExtractionResult("unreadable", rawBytes.Length, false, [], [], [$"The file is damaged and could not be read ({ex.GetType().Name})"]);
        }
    }

    /// <summary>
    /// Gives parts that share a name, such as the sheets of a workbook, names of their own. Riffle settles
    /// overlapping matches by name and position, so a match in one could otherwise hide a match in another.
    /// </summary>
    private static List<ExtractedSegment> NameApart(IReadOnlyList<ExtractedSegment> segments)
    {
        var seen = new Dictionary<string, int>(StringComparer.Ordinal);
        return segments.Select(s => (seen[s.Source] = seen.GetValueOrDefault(s.Source) + 1) is var n and > 1 ? s with { Source = $"part {n}:{s.Source}" } : s).ToList();
    }

    internal static ExtractionResult ExtractContent(
        ReadOnlyMemory<byte> rawBytes,
        string filename,
        string? mimeType,
        int maxBytes,
        ReadingAllowance allowance)
    {
        // A table can be called anything, such as "hr.pdf", so what the source says it sent comes first.
        var ext = mimeType == DiscoveredAsset.RowsType ? ".jsonl" : Path.GetExtension(filename).ToLowerInvariant();
        var span = rawBytes.Span;
        var textLimit = maxBytes;
        maxBytes = SampleBytesFor(filename, maxBytes, mimeType);

        // 1. Check ZIP-based OOXML and OpenDocument (ODF) formats BEFORE slicing bytes (ZIP central directory lives at EOF)
        if (IsZipHeader(span) && OoxmlKind(ext) is not null)
        {
            return ExtractOoxml(rawBytes, ext, allowance);
        }

        if (IsZipHeader(span) && IsOpenDocument(ext))
        {
            return ExtractOpenDocument(rawBytes, ext, allowance);
        }

        // 1a. Office 97 to 2003 files, Outlook messages, and password-protected Office files
        if (CompoundFile.IsMatch(span))
        {
            return ExtractCompoundFile(rawBytes.ToArray(), allowance);
        }

        if (OutlookStore.IsMatch(span)) return ExtractOutlookStore(RangedFile.Whole(rawBytes), allowance);

        if (OneNoteReader.IsMatch(span)) return ExtractOneNote(rawBytes, allowance);

        // 1b. Archives. ReadingAllowance limits how much is unpacked, however they are nested.
        // Many kinds of file are a ZIP archive under another name, such as Visio drawings, e-books and Java programs.
        if (IsZipHeader(span))
        {
            if (allowance.IsDeepest) return TooDeep("zip", span.Length);
            if (OfficeKindInside(rawBytes) is { } document) return IsOpenDocument(document) ? ExtractOpenDocument(rawBytes, document, allowance) : ExtractOoxml(rawBytes, document, allowance);

            return ExtractZipArchive(rawBytes, textLimit, allowance.Inside());
        }

        if (IsGzipHeader(span))
        {
            if (allowance.IsDeepest) return TooDeep("gzip", span.Length);

            return ExtractGzipArchive(rawBytes, filename, textLimit, allowance.Inside());
        }

        if (TnefReader.IsMatch(span)) return ReadOutlookMessage(TnefReader.Read(span), "tnef", span.Length, allowance);
        if (SignedFile.IsMatch(span)) return allowance.IsDeepest ? TooDeep("smime", span.Length) : ExtractSigned(rawBytes, filename, textLimit, allowance);

        if (XzReader.IsMatch(span) || Bzip2Reader.IsMatch(span) || IsZstandardHeader(span))
        {
            return allowance.IsDeepest ? TooDeep("archive", span.Length) : ExtractCompressed(rawBytes, filename, textLimit, allowance.Inside());
        }

        if (SevenZipReader.IsMatch(span))
        {
            return allowance.IsDeepest ? TooDeep("7z", span.Length) : ExtractSevenZip(rawBytes, textLimit, allowance.Inside());
        }

        if (ext == ".tar")
        {
            if (allowance.IsDeepest) return TooDeep("tar", span.Length);

            return ExtractTar(ZipContainer.AsStream(rawBytes), "tar", span.Length, textLimit, allowance.Inside());
        }

        // 2. Check PDF before binary fast-skip
        if (IsPdfHeader(span) || ext == ".pdf" || string.Equals(mimeType, "application/pdf", StringComparison.OrdinalIgnoreCase))
        {
            var inspected = Math.Min(span.Length, Math.Max(maxBytes, MaxContainerBytes));
            return ExtractPdf(span[..inspected].ToArray(), truncated: span.Length > inspected, allowance);
        }

        // 2b. Sensitive binary keystore magic detection (KeePass .kdbx, Java KeyStore .jks, PKCS#12 .p12/.pfx)
        if (TryIdentifySensitiveBinaryKeystore(span, ext, out var keystoreKind))
        {
            return new ExtractionResult(
                Format: $"binary-keystore:{keystoreKind}",
                BytesInspected: Math.Min(span.Length, 128),
                Truncated: false,
                Segments: [new ExtractedSegment("keystore:binary-magic", $"RIFFLE_BINARY_KEYSTORE_DETECTED:{keystoreKind}")],
                MipLabels: [],
                Warnings: []);
        }

        // 2c. Tables kept as data files
        var rowLimit = Math.Clamp(allowance.Characters, 0, MaxDataFileChars);
        if (ParquetReader.IsMatch(span)) return ExtractDataFile(allowance, files => ParquetReader.Read(FileParts.Whole(rawBytes), rowLimit, files));
        if (AvroReader.IsMatch(span)) return ExtractDataFile(allowance, files => AvroReader.Read(rawBytes, rowLimit, files));
        if (SqliteReader.IsMatch(span)) return ExtractDataFile(allowance, files => SqliteReader.Read(rawBytes, rowLimit, files));
        if (AccessReader.IsMatch(span)) return ExtractDataFile(allowance, files => AccessReader.Read(RangedFile.Whole(rawBytes), rowLimit, files));

        // 2d. Pictures, when Riffle was told to read the text in them
        if (allowance.ReadsPictures && PictureFile.SizeOf(span).Width > 0)
        {
            return ExtractPicture(rawBytes, allowance);
        }

        // 3. Fast-skip known opaque binary formats (images, audio, video, executables)
        if (TryIdentifyBinaryMagic(span, out var binaryFormat))
        {
            return new ExtractionResult(
                Format: $"binary-skipped:{binaryFormat}",
                BytesInspected: Math.Min(span.Length, 64),
                Truncated: false,
                Segments: [],
                MipLabels: [],
                Warnings: [$"Riffle does not open files of this kind ({binaryFormat})"]);
        }

        var truncated = span.Length > maxBytes;
        var slice = truncated ? span[..maxBytes] : span;

        // 4. Decode the text, unless there is none
        if (DecodeText(slice) is not { } decoded)
        {
            return new ExtractionResult(
                Format: "binary-skipped:octet-stream",
                BytesInspected: Math.Min(slice.Length, 4096),
                Truncated: false,
                Segments: [],
                MipLabels: [],
                Warnings: ["The file does not hold text that Riffle can read. It may be compressed or encrypted"]);
        }

        var normalised = NormaliseUnicode(decoded);
        var result = ReadText(slice, normalised, ext, filename, mimeType, truncated, allowance);

        // These readers pass on everything, or pass on something that no longer looks like the file.
        if (result.Format is "text" or "json" or "jsonl" or "eml" or "mbox" or "rtf" || result.Segments is [{ Source: "body" }]) return result;
        var original = result.Format == "ipynb" ? normalised.Replace("\\n", "\n", StringComparison.Ordinal).Replace("\\\"", "\"", StringComparison.Ordinal) : normalised;
        var rest = LeftOut.Find(original, result.Segments.Where(static s => s.Source != "kv:pspf-comments"));
        return rest.Length == 0 ? result : result with { Segments = [.. result.Segments, new ExtractedSegment($"{result.Format}:other", rest)] };
    }

    private static ExtractionResult ReadText(
        ReadOnlySpan<byte> slice, string normalised, string ext, string filename, string? mimeType, bool truncated, ReadingAllowance allowance)
    {
        if (ext is ".csv" or ".tsv" or ".psv" ||
            string.Equals(mimeType, "text/csv", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(mimeType, "text/tab-separated-values", StringComparison.OrdinalIgnoreCase))
        {
            var delimiter = ext == ".tsv" ? '\t' : ext == ".psv" ? '|' : ',';
            return ExtractCsv(normalised, delimiter, slice.Length, truncated);
        }

        if (ext is ".html" or ".htm" || string.Equals(mimeType, "text/html", StringComparison.OrdinalIgnoreCase))
        {
            return ExtractHtml(normalised, slice.Length, truncated);
        }

        if (ext is ".ics" or ".vcf" ||
            string.Equals(mimeType, "text/calendar", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(mimeType, "text/vcard", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(mimeType, "text/x-vcard", StringComparison.OrdinalIgnoreCase))
        {
            var calFormat = ext == ".vcf" || string.Equals(mimeType, "text/vcard", StringComparison.OrdinalIgnoreCase) || string.Equals(mimeType, "text/x-vcard", StringComparison.OrdinalIgnoreCase)
                ? "vcf"
                : "ics";
            return ExtractCalendarOrVCard(normalised, calFormat, slice.Length, truncated);
        }

        if (ext is ".plist" or ".mobileconfig" ||
            string.Equals(mimeType, "application/x-plist", StringComparison.OrdinalIgnoreCase))
        {
            return ExtractPlist(normalised, slice.Length, truncated);
        }

        if (ext == ".reg" ||
            normalised.TrimStart().StartsWith("Windows Registry Editor Version", StringComparison.OrdinalIgnoreCase) ||
            normalised.TrimStart().StartsWith("REGEDIT4", StringComparison.OrdinalIgnoreCase))
        {
            return ExtractWindowsRegistry(normalised, slice.Length, truncated);
        }

        if (ext == ".ldif" ||
            string.Equals(mimeType, "application/ldif", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(mimeType, "text/x-ldif", StringComparison.OrdinalIgnoreCase))
        {
            return ExtractLdif(normalised, slice.Length, truncated);
        }

        if (ext is ".http" or ".rest")
        {
            return ExtractHttpRequestFile(normalised, slice.Length, truncated);
        }

        if (ext is ".service" or ".timer" or ".socket" or ".mount" or ".path")
        {
            return ExtractSystemdUnit(normalised, slice.Length, truncated);
        }

        var baseName = Path.GetFileName(filename);
        if (baseName.Equals("Dockerfile", StringComparison.OrdinalIgnoreCase) ||
            baseName.StartsWith("Dockerfile.", StringComparison.OrdinalIgnoreCase) ||
            baseName.Equals("Containerfile", StringComparison.OrdinalIgnoreCase) ||
            baseName.StartsWith("Containerfile.", StringComparison.OrdinalIgnoreCase) ||
            ext == ".dockerfile")
        {
            return ExtractDockerfile(normalised, slice.Length, truncated);
        }

        var isGitConfig = baseName.Equals(".gitconfig", StringComparison.OrdinalIgnoreCase) ||
                          baseName.Equals("gitconfig", StringComparison.OrdinalIgnoreCase) ||
                          ext == ".gitconfig" ||
                          (baseName.Equals("config", StringComparison.OrdinalIgnoreCase) &&
                           filename.Contains(".git", StringComparison.OrdinalIgnoreCase));
        var isSshConfig = baseName.Equals("ssh_config", StringComparison.OrdinalIgnoreCase) ||
                          ext == ".sshconfig" ||
                          (baseName.Equals("config", StringComparison.OrdinalIgnoreCase) &&
                           filename.Contains(".ssh", StringComparison.OrdinalIgnoreCase));
        if (isGitConfig || isSshConfig)
        {
            return ExtractGitOrSshConfig(normalised, isSshConfig, slice.Length, truncated);
        }

        if (ext is ".cron" or ".crontab" ||
            baseName.Equals("crontab", StringComparison.OrdinalIgnoreCase) ||
            baseName.StartsWith("crontab.", StringComparison.OrdinalIgnoreCase) ||
            filename.Contains("/cron.d/", StringComparison.OrdinalIgnoreCase))
        {
            return ExtractCrontab(normalised, slice.Length, truncated);
        }

        var isNginx = baseName.Equals("nginx.conf", StringComparison.OrdinalIgnoreCase) ||
                      ext == ".nginx" ||
                      (ext == ".conf" && filename.Contains("nginx", StringComparison.OrdinalIgnoreCase));
        var isApache = baseName.Equals(".htaccess", StringComparison.OrdinalIgnoreCase) ||
                       baseName.Equals("httpd.conf", StringComparison.OrdinalIgnoreCase) ||
                       baseName.Equals("apache2.conf", StringComparison.OrdinalIgnoreCase);
        if (isNginx || isApache)
        {
            return ExtractWebServerConfig(normalised, isApache, slice.Length, truncated);
        }

        if (ext is ".xml" or ".config" or ".csproj" or ".props" ||
            string.Equals(mimeType, "application/xml", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(mimeType, "text/xml", StringComparison.OrdinalIgnoreCase))
        {
            return ExtractXmlDocument(normalised, slice.Length, truncated);
        }

        if (ext == ".eml" || string.Equals(mimeType, "message/rfc822", StringComparison.OrdinalIgnoreCase))
        {
            return ExtractEml(Encoding.Latin1.GetString(slice), "eml", slice.Length, truncated, allowance);
        }

        if (ext == ".mbox" || string.Equals(mimeType, "application/mbox", StringComparison.OrdinalIgnoreCase))
        {
            return ExtractMbox(Encoding.Latin1.GetString(slice), slice.Length, truncated, allowance);
        }

        if (ext == ".rtf" ||
            string.Equals(mimeType, "application/rtf", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(mimeType, "text/rtf", StringComparison.OrdinalIgnoreCase) ||
            normalised.TrimStart().StartsWith(@"{\rtf", StringComparison.OrdinalIgnoreCase))
        {
            var raw = Encoding.Latin1.GetString(slice);
            var text = RtfReader.Read(raw, MaxTotalExtractedTextChars);
            var segments = WithTables("rtf:text", text);
            var (labels, warnings) = (new List<MipLabelInfo>(), new List<string>());
            var missed = AddAttachments(RtfReader.Objects(raw).Select(static (o, i) => ($"Embedded {(o.Name.Length > 0 ? o.Name : $"document {i + 1}")}", o.Content)), "rtf", allowance, segments, labels, warnings);
            return new ExtractionResult("rtf", slice.Length, truncated || missed || text.Length >= MaxTotalExtractedTextChars, segments, labels, warnings);
        }

        if (ext == ".ipynb")
        {
            return ExtractJupyterNotebook(normalised, slice.Length, truncated);
        }

        if (ext is ".jsonl" or ".ndjson")
        {
            return ExtractJsonLines(normalised, slice.Length, truncated);
        }

        if (ext is ".json" or ".tfstate" or ".har" or ".geojson" ||
            filename.EndsWith(".tfstate.backup", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(mimeType, "application/json", StringComparison.OrdinalIgnoreCase))
        {
            return ExtractJson(normalised, slice.Length, truncated);
        }

        var isEnvFile = baseName.Equals(".env", StringComparison.OrdinalIgnoreCase) ||
                        baseName.StartsWith(".env.", StringComparison.OrdinalIgnoreCase) ||
                        ext == ".env";
        var isPypirc = baseName.Equals(".pypirc", StringComparison.OrdinalIgnoreCase);

        if (isEnvFile || isPypirc || ext is ".yaml" or ".yml" or ".ini" or ".toml" or ".properties" or ".tfvars" or ".hcl" or ".tf" or ".conf" or ".cfg" or ".bicep" or ".bicepparam")
        {
            var kvFormat = isEnvFile
                ? "env"
                : isPypirc
                    ? "ini"
                    : (ext is ".yaml" or ".yml" ? "yaml" : ext.TrimStart('.'));
            return ExtractKeyValueDocument(normalised, kvFormat, slice.Length, truncated);
        }

        if (ext == ".sql" || string.Equals(mimeType, "application/sql", StringComparison.OrdinalIgnoreCase))
        {
            return ExtractSqlDump(normalised, slice.Length, truncated);
        }

        if (ext is ".md" or ".markdown" || string.Equals(mimeType, "text/markdown", StringComparison.OrdinalIgnoreCase))
        {
            return ExtractMarkdown(normalised, slice.Length, truncated);
        }

        if (ext is ".log" or ".out")
        {
            var log = ExtractLogfmt(normalised, slice.Length, truncated);
            return DelimitedText.Find(normalised) is { Length: > 0 } listed ? log with { Segments = [.. log.Segments, new ExtractedSegment("csv:rows", listed)] } : log;
        }

        // Any program can write a table to a text file, or a table can stand among other text.
        List<ExtractedSegment> found = [new("body", normalised)];
        var rows = DelimitedText.Find(normalised);
        if (rows.Length == 0) rows = TableText.FromTabbedText(normalised);
        if (rows.Length > 0) found.Add(new ExtractedSegment("csv:rows", rows));
        return new ExtractionResult("text", slice.Length, truncated, found, [], []);
    }

    /// <summary>
    /// Strip invisible zero-width obfuscation characters and normalise Unicode hyphens/spaces.
    /// </summary>
    public static string NormaliseUnicode(string input)
    {
        if (string.IsNullOrEmpty(input)) return string.Empty;

        var sb = new StringBuilder(input.Length);
        foreach (var ch in input)
        {
            // Strip zero-width joiners, bidi overrides, BOM, soft hyphen
            if (ch is (>= '\u200B' and <= '\u200F') or (>= '\u202A' and <= '\u202E') or '\uFEFF' or '\u00AD')
            {
                continue;
            }

            // Normalise Unicode dashes/hyphens to ASCII '-'
            if (ch is (>= '\u2010' and <= '\u2015') or '\u2212')
            {
                sb.Append('-');
                continue;
            }

            // Normalise non-breaking & narrow spaces to ASCII space
            if (ch is '\u00A0' or '\u2007' or '\u202F' or '\u2009')
            {
                sb.Append(' ');
                continue;
            }

            sb.Append(ch);
        }

        return sb.ToString();
    }

    /// <param name="usual">What separates the columns when the text does not show otherwise.</param>
    private static ExtractionResult ExtractCsv(string text, char usual, int bytesInspected, bool truncated)
    {
        var rows = DelimitedText.Read(text, usual);
        return new ExtractionResult(usual == '\t' ? "tsv" : "csv", bytesInspected, truncated, [rows.Length > 0 ? new ExtractedSegment("csv:rows", rows) : new ExtractedSegment("body", text)], [], []);
    }

    /// <summary>
    /// RFC 4180 quote-aware CSV/TSV parser supporting multi-line quoted fields.
    /// </summary>
    public static List<List<string>> ParseCsvRecords(string text, char delimiter)
    {
        var records = new List<List<string>>();
        var currentRow = new List<string>();
        var currentCell = new StringBuilder();
        var inQuotes = false;

        for (var i = 0; i < text.Length; i++)
        {
            var ch = text[i];
            if (inQuotes)
            {
                if (ch == '"')
                {
                    if (i + 1 < text.Length && text[i + 1] == '"')
                    {
                        currentCell.Append('"');
                        i++;
                    }
                    else
                    {
                        inQuotes = false;
                    }
                }
                else
                {
                    currentCell.Append(ch);
                }
            }
            else
            {
                if (ch == '"' && currentCell.Length == 0)
                {
                    inQuotes = true;
                }
                else if (ch == delimiter)
                {
                    currentRow.Add(currentCell.ToString());
                    currentCell.Clear();
                }
                else if (ch == '\n')
                {
                    currentRow.Add(currentCell.ToString());
                    currentCell.Clear();
                    records.Add(currentRow);
                    currentRow = [];
                }
                else
                {
                    currentCell.Append(ch);
                }
            }
        }

        if (currentCell.Length > 0 || currentRow.Count > 0)
        {
            currentRow.Add(currentCell.ToString());
            records.Add(currentRow);
        }

        return records;
    }

    public static List<string> ParseCsvRow(string line, char delimiter)
    {
        var parsed = ParseCsvRecords(line, delimiter);
        return parsed.Count > 0 ? parsed[0] : [string.Empty];
    }

    private static ExtractionResult TooDeep(string kind, int length) =>
        new($"{kind}:nested-skipped", Math.Min(length, 64), false, [], [], ["The archive is packed inside too many others, so it was not opened"]);

    /// <summary>What an archive holds, gathered one file at a time.</summary>
    private sealed class Unpacked(string kind, int maxBytes, ReadingAllowance allowance)
    {
        private readonly List<ExtractedSegment> _segments = [];
        private readonly List<MipLabelInfo> _labels = [];
        private readonly List<string> _warnings = [];
        private int _files;

        /// <summary>True when any file in the archive was not read in full, because then the archive cannot be called clean.</summary>
        public bool Missed { get; set; }

        /// <summary>Counts a file, or says that the rest were left.</summary>
        public bool TryNext()
        {
            if (allowance.TryOpenAnother())
            {
                _files++;
                return true;
            }

            Warn($"The {kind.ToUpperInvariant()} file holds more than Riffle unpacks from one file. The first {_files:N0} files were read, and the rest were not");
            return false;
        }

        public void Warn(string warning)
        {
            _warnings.Add(warning);
            Missed = true;
        }

        public void Add(string name, Func<int, (byte[] Content, bool Cut)> read)
        {
            var shortName = Path.GetFileName(name) is { Length: > 0 } last ? last : "entry.txt";
            var (content, cut) = read(Math.Min(SampleBytesFor(shortName, maxBytes), allowance.Bytes));
            allowance.SpendBytes(content.Length);

            var inner = Extract(content, shortName, mimeType: null, maxBytes, allowance);
            Missed |= cut || inner.Truncated || !CouldInspect(inner.Format);
            if (cut && CouldInspect(inner.Format)) Warn($"{name}: only the start was read");
            _labels.AddRange(inner.MipLabels);
            _warnings.AddRange(inner.Warnings.Select(w => $"{name}: {w}"));
            _segments.AddRange(Inside($"{kind}:{name}", inner.Segments, name));
        }

        public ExtractionResult Result(string format, int length) =>
            new(Missed && _segments.Count == 0 && _files == 0 ? "unreadable" : format, length, Missed, _segments, _labels, _warnings);
    }

    /// <summary>Whether the start of a file shows that it is a picture, a program or similar, so there is no need to unpack the rest.</summary>
    private static bool IsOpaque(ReadOnlySpan<byte> start) => TryIdentifyBinaryMagic(start, out _);

    private const int EnoughToIdentify = 128;

    /// <summary>True for a file whose name says that it holds no text, unless it is a picture and Riffle was told to read those.</summary>
    private static bool IsLeftUnopened(string filename, ReadingAllowance allowance) => MediaFiles.KindOf(filename) is not null && !(allowance.ReadsPictures && MediaFiles.IsReadablePicture(filename));

    /// <summary>True for a picture, when Riffle was told to read the text in them.</summary>
    private static bool IsPictureToRead(ReadOnlySpan<byte> start, ReadingAllowance allowance) =>
        allowance.ReadsPictures && TryIdentifyBinaryMagic(start, out var kind) && kind is "png" or "jpeg" or "gif" or "tiff";

    private static ExtractionResult ExtractZipArchive(ReadOnlyMemory<byte> rawBytes, int maxBytes, ReadingAllowance allowance)
    {
        var found = new Unpacked("zip", maxBytes, allowance);
        try
        {
            using var container = ZipContainer.Open(rawBytes);
            found.Missed = container.Salvaged;
            var files = container.Parts.Where(static p => !p.Name.EndsWith('/')).ToList();
            if (files.Count(static p => p.IsLocked) is > 0 and var locked)
            {
                found.Warn($"{(locked == files.Count ? "Its files need" : locked == 1 ? "One of its files needs" : $"{locked:N0} of its files need")} a password, so {(locked == 1 && files.Count > 1 ? "it was" : "they were")} not read");
            }

            foreach (var part in files.Where(static p => !p.IsLocked))
            {
                if (!found.TryNext()) break;
                found.Add(part.Name, limit =>
                {
                    var start = part.Read(Math.Min(EnoughToIdentify, limit), out var more);
                    if (!more || (IsOpaque(start) && !IsPictureToRead(start, allowance))) return (start, more);
                    return (part.Read(limit, out var cut), cut);
                });
            }
        }
        catch (InvalidDataException)
        {
            found.Warn("The ZIP file is damaged, so not all of it was read");
        }

        return found.Result("zip", rawBytes.Length);
    }

    private static ExtractionResult ExtractGzipArchive(ReadOnlyMemory<byte> rawBytes, string filename, int maxBytes, ReadingAllowance allowance)
    {
        var lower = filename.ToLowerInvariant();
        using var gzip = new GZipStream(ZipContainer.AsStream(rawBytes), CompressionMode.Decompress);
        if (lower.EndsWith(".tar.gz", StringComparison.Ordinal) || lower.EndsWith(".tgz", StringComparison.Ordinal))
        {
            return ExtractTar(gzip, "tar.gz", rawBytes.Length, maxBytes, allowance);
        }

        var name = lower.EndsWith(".gz", StringComparison.Ordinal) && filename.Length > 3 ? filename[..^3] : "payload.txt";
        var limit = Math.Min(SampleBytesFor(name, maxBytes), allowance.Bytes);
        byte[] content;
        bool cut;
        try
        {
            content = ReadBoundedStreamBytes(gzip, limit, out cut);
        }
        catch (InvalidDataException)
        {
            return new ExtractionResult("unreadable", rawBytes.Length, false, [], [], ["The GZIP file is damaged, so its contents were not read"]);
        }

        allowance.SpendBytes(content.Length);
        var inner = Extract(content, name, mimeType: null, maxBytes, allowance);
        return inner with
        {
            Format = $"gzip:{inner.Format}",
            BytesInspected = rawBytes.Length,
            Truncated = cut || inner.Truncated,
            Warnings = cut ? [$"The GZIP file holds more than {limit / 1024:N0} KB, and only the start was read", .. inner.Warnings] : inner.Warnings,
        };
    }

    private static bool IsZstandardHeader(ReadOnlySpan<byte> b) => b.StartsWith((ReadOnlySpan<byte>)[0x28, 0xB5, 0x2F, 0xFD]);

    /// <summary>One file, or a TAR archive of many, that was made smaller in one of the ways that are common on Linux.</summary>
    private static ExtractionResult ExtractCompressed(ReadOnlyMemory<byte> rawBytes, string filename, int maxBytes, ReadingAllowance allowance)
    {
        var ending = Path.GetExtension(filename).ToLowerInvariant();
        var name = ending is ".txz" or ".tbz" or ".tbz2" or ".tzst" ? Path.ChangeExtension(filename, ".tar") : ending is ".xz" or ".bz2" or ".zst" ? filename[..^ending.Length] : filename;
        var kind = XzReader.IsMatch(rawBytes.Span) ? "xz" : IsZstandardHeader(rawBytes.Span) ? "zstd" : "bzip2";
        var limit = Math.Max(0, name.EndsWith(".tar", StringComparison.OrdinalIgnoreCase) ? allowance.Bytes : Math.Min(SampleBytesFor(name, maxBytes), allowance.Bytes));
        byte[] content;
        bool cut;
        try
        {
            if (kind == "xz") content = XzReader.Unpack(rawBytes, limit, out cut);
            else if (kind == "bzip2") content = Bzip2Reader.Unpack(rawBytes, limit, out cut);
            else
            {
                using var stream = new ZstandardStream(ZipContainer.AsStream(rawBytes), CompressionMode.Decompress);
                content = ReadBoundedStreamBytes(stream, limit, out cut);
            }
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException)
        {
            return new ExtractionResult("unreadable", rawBytes.Length, false, [], [], [$"The {kind.ToUpperInvariant()} file is damaged, or packed in a way that Riffle does not know, so its contents were not read"]);
        }

        allowance.SpendBytes(content.Length);
        var inner = Extract(content, name, mimeType: null, maxBytes, allowance);
        return inner with
        {
            Format = $"{kind}:{inner.Format}",
            BytesInspected = rawBytes.Length,
            Truncated = cut || inner.Truncated,
            Warnings = cut ? [$"The file holds more than {limit / 1024:N0} KB once it is unpacked, and only the start was read", .. inner.Warnings] : inner.Warnings,
        };
    }

    private static ExtractionResult ExtractSevenZip(ReadOnlyMemory<byte> rawBytes, int maxBytes, ReadingAllowance allowance)
    {
        var found = new Unpacked("7z", maxBytes, allowance);
        var problems = new HashSet<string>(StringComparer.Ordinal);
        try
        {
            foreach (var (name, content, isCut) in SevenZipReader.Read(rawBytes, Math.Max(0, allowance.Bytes), p => problems.Add(p)))
            {
                if (content is null)
                {
                    found.Missed = true;
                    continue;
                }

                if (!found.TryNext()) break;
                found.Add(name, limit => (content[..Math.Min(limit, content.Length)], isCut || content.Length > limit));
            }
        }
        catch (InvalidDataException ex)
        {
            problems.Add(ex.Message);
        }

        foreach (var problem in problems) found.Warn(problem);
        return found.Result("7z", rawBytes.Length);
    }

    private static ExtractionResult ExtractTar(Stream content, string format, int length, int maxBytes, ReadingAllowance allowance)
    {
        // Moving past a file in a compressed archive unpacks it, so the whole archive has a limit as well.
        using var capped = new CappedStream(content, 4 * Math.Max(allowance.Bytes, MaxContainerBytes));
        var found = new Unpacked("tar", maxBytes, allowance);
        try
        {
            using var reader = new TarReader(capped, leaveOpen: false);
            while (reader.GetNextEntry(copyData: false) is { } entry)
            {
                if (entry.EntryType is not (TarEntryType.RegularFile or TarEntryType.V7RegularFile) || entry.DataStream is not { } data) continue;
                if (!found.TryNext()) break;
                found.Add(entry.Name, limit =>
                {
                    var start = new byte[Math.Min(EnoughToIdentify, limit)];
                    start = start[..data.ReadAtLeast(start, start.Length, throwOnEndOfStream: false)];
                    if (IsOpaque(start) && !IsPictureToRead(start, allowance)) return (start, true);
                    var rest = ReadBoundedStreamBytes(data, limit - start.Length, out var cut);
                    return ([.. start, .. rest], cut);
                });
            }
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or FormatException)
        {
            found.Warn(capped.WasCut
                ? "The TAR file unpacks to more than Riffle reads, and the rest was not read"
                : "The TAR file is damaged, so not all of it was read");
        }

        found.Missed |= capped.WasCut;
        return found.Result(format, length);
    }

    private static byte[] ReadBoundedStreamBytes(Stream stream, int maxBytes, out bool truncated)
    {
        using var ms = new MemoryStream();
        var buffer = new byte[16 * 1024];
        int read;
        while (ms.Length < maxBytes && (read = stream.Read(buffer, 0, (int)Math.Min(buffer.Length, maxBytes - ms.Length))) > 0)
        {
            ms.Write(buffer, 0, read);
        }

        truncated = ms.Length >= maxBytes && stream.ReadByte() != -1;
        return ms.ToArray();
    }

    private static ExtractionResult ExtractJson(string text, int bytesInspected, bool truncated)
    {
        try
        {
            using var doc = ParseJson(text, ref truncated);
            var sb = new StringBuilder();
            FlattenJsonElement(doc.RootElement, string.Empty, sb);
            truncated |= sb.Length >= MaxTotalExtractedTextChars;
            var flattened = sb.ToString();
            if (!string.IsNullOrWhiteSpace(flattened))
            {
                return new ExtractionResult("json", bytesInspected, truncated, [new ExtractedSegment("structured:kv", flattened)], [], []);
            }
        }
        catch (JsonException)
        {
            // Fall back to raw text body for truncated or non-standard JSON/JSONL files
        }

        return new ExtractionResult("json", bytesInspected, truncated, [new ExtractedSegment("body", text)], [], []);
    }

    /// <summary>Reads JSON. A file can stop part of the way, because it is too large or because it was never finished.</summary>
    private static JsonDocument ParseJson(string text, ref bool isCut)
    {
        try
        {
            if (!isCut) return JsonDocument.Parse(text);
        }
        catch (JsonException) when (CloseCutJson(text) is not null)
        {
            isCut = true;
        }

        return CloseCutJson(text) is { } closed ? JsonDocument.Parse(closed) : JsonDocument.Parse(text);
    }

    /// <summary>
    /// Closes the lists and objects left open where a large JSON file was cut, so that the values in the part
    /// that was read keep their names. Null when the text is not JSON.
    /// </summary>
    private static ReadOnlyMemory<byte>? CloseCutJson(string text)
    {
        var bytes = Encoding.UTF8.GetBytes(text);
        var reader = new Utf8JsonReader(bytes, isFinalBlock: false, state: default);
        var open = new Stack<byte>();
        var end = 0;
        try
        {
            while (reader.Read())
            {
                if (reader.TokenType == JsonTokenType.StartObject) open.Push((byte)'}');
                else if (reader.TokenType == JsonTokenType.StartArray) open.Push((byte)']');
                else if (reader.TokenType is JsonTokenType.EndObject or JsonTokenType.EndArray) open.Pop();

                // A name whose value was cut off is left out.
                if (reader.TokenType != JsonTokenType.PropertyName) end = (int)reader.BytesConsumed;
            }
        }
        catch (JsonException)
        {
            return null;
        }

        return (byte[])[.. bytes.AsSpan(0, end), .. open];
    }

    private static ExtractionResult ExtractJsonLines(string text, int bytesInspected, bool truncated)
    {
        var sb = new StringBuilder();
        var parsedLines = 0;
        var norm = text.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n');

        foreach (var rawLine in norm.Split('\n'))
        {
            if (sb.Length >= MaxTotalExtractedTextChars)
            {
                truncated = true;
                break;
            }

            var line = rawLine.Trim();
            if (line.Length == 0) continue;

            // Trying to read other text as JSON fails slowly, and a file can hold a million lines of it.
            if (line[0] is not ('{' or '[') || line[^1] is not ('}' or ']'))
            {
                sb.AppendLine(line);
                continue;
            }

            try
            {
                using var doc = JsonDocument.Parse(line);
                FlattenJsonElement(doc.RootElement, string.Empty, sb);
                parsedLines++;
            }
            catch (JsonException)
            {
                sb.AppendLine(line);
            }
        }

        if (parsedLines > 0 && sb.Length > 0)
        {
            return new ExtractionResult("jsonl", bytesInspected, truncated, [new ExtractedSegment("structured:kv", sb.ToString())], [], []);
        }

        return new ExtractionResult("jsonl", bytesInspected, truncated, [new ExtractedSegment("body", text)], [], []);
    }

    /// <summary>
    /// Extracts code/markdown cell sources and text outputs from Jupyter Notebooks (.ipynb),
    /// skipping base64 plot images (image/png, image/jpeg) so shadow data-science leaks are caught cleanly.
    /// </summary>
    private static ExtractionResult ExtractJupyterNotebook(string text, int bytesInspected, bool truncated)
    {
        try
        {
            using var doc = JsonDocument.Parse(text);
            if (doc.RootElement.ValueKind != JsonValueKind.Object ||
                !doc.RootElement.TryGetProperty("cells", out var cellsEl) ||
                cellsEl.ValueKind != JsonValueKind.Array)
            {
                return ExtractJson(text, bytesInspected, truncated);
            }

            var segments = new List<ExtractedSegment>();
            var totalChars = 0;
            var cellIndex = 0;

            foreach (var cell in cellsEl.EnumerateArray())
            {
                if (++cellIndex > 500 || totalChars >= MaxTotalExtractedTextChars)
                {
                    truncated = true;
                    break;
                }

                var cellType = cell.TryGetProperty("cell_type", out var ctEl) && ctEl.ValueKind == JsonValueKind.String
                    ? ctEl.GetString() ?? "code"
                    : "code";

                if (cell.TryGetProperty("source", out var srcEl))
                {
                    var srcText = ReadNotebookTextField(srcEl);
                    if (!string.IsNullOrWhiteSpace(srcText))
                    {
                        var normSrc = NormaliseUnicode(srcText);
                        totalChars += normSrc.Length;
                        segments.Add(new ExtractedSegment($"ipynb:cell-{cellIndex}:{cellType}", normSrc, $"Cell {cellIndex}"));
                    }
                }

                if (cell.TryGetProperty("outputs", out var outputsEl) && outputsEl.ValueKind == JsonValueKind.Array)
                {
                    var outBuilder = new StringBuilder();
                    foreach (var output in outputsEl.EnumerateArray())
                    {
                        if (output.TryGetProperty("text", out var textEl))
                        {
                            var streamText = ReadNotebookTextField(textEl);
                            if (!string.IsNullOrWhiteSpace(streamText)) outBuilder.AppendLine(streamText);
                        }

                        if (output.TryGetProperty("data", out var dataEl) && dataEl.ValueKind == JsonValueKind.Object)
                        {
                            if (dataEl.TryGetProperty("text/plain", out var plainEl))
                            {
                                var plain = ReadNotebookTextField(plainEl);
                                if (!string.IsNullOrWhiteSpace(plain)) outBuilder.AppendLine(plain);
                            }
                            else if (dataEl.TryGetProperty("text/html", out var htmlEl))
                            {
                                var html = ReadNotebookTextField(htmlEl);
                                if (!string.IsNullOrWhiteSpace(html)) outBuilder.AppendLine(HtmlReader.WithoutTags(html));
                            }
                        }

                        if (output.TryGetProperty("evalue", out var errEl) && errEl.ValueKind == JsonValueKind.String)
                        {
                            var ev = errEl.GetString();
                            if (!string.IsNullOrWhiteSpace(ev)) outBuilder.AppendLine(ev);
                        }
                    }

                    if (outBuilder.Length > 0)
                    {
                        var outText = NormaliseUnicode(outBuilder.ToString());
                        totalChars += outText.Length;
                        segments.Add(new ExtractedSegment($"ipynb:output-{cellIndex}", outText, $"Output of cell {cellIndex}"));
                    }
                }
            }

            if (segments.Count > 0)
            {
                return new ExtractionResult("ipynb", bytesInspected, truncated, segments, [], []);
            }
        }
        catch (JsonException)
        {
            // Fall back to raw text body if notebook JSON is truncated or malformed
        }

        return new ExtractionResult("ipynb", bytesInspected, truncated, [new ExtractedSegment("body", text)], [], []);
    }

    private static string ReadNotebookTextField(JsonElement el)
    {
        if (el.ValueKind == JsonValueKind.String)
        {
            return el.GetString() ?? string.Empty;
        }

        if (el.ValueKind == JsonValueKind.Array)
        {
            var sb = new StringBuilder();
            foreach (var item in el.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.String)
                {
                    sb.Append(item.GetString());
                }
            }

            return sb.ToString();
        }

        return string.Empty;
    }

    /// <summary>Where forms, health records and settings keep what a value means, most telling first.</summary>
    private static readonly string[] QuestionKeys = ["question", "label", "system", "text", "field", "fieldName", "name", "key", "title"];

    private static readonly HashSet<string> AnswerKeys = new(StringComparer.OrdinalIgnoreCase) { "value", "answer", "answers", "response", "val", "valueString", "valueInteger" };

    /// <summary>
    /// What an object such as {"question": "Your tax file number?", "answer": "..."} is about, so that the
    /// answer is read with its question. Health records name it by an address, which ends in the meaning.
    /// </summary>
    private static string? QuestionOf(JsonElement element)
    {
        if (!element.EnumerateObject().Any(static p => AnswerKeys.Contains(p.Name))) return null;
        foreach (var key in QuestionKeys)
        {
            if (!element.TryGetProperty(key, out var found) || found.ValueKind != JsonValueKind.String || found.GetString() is not { Length: > 0 and <= 200 } text) continue;
            return MeaningOf(text);
        }

        return null;
    }

    /// <summary>".../id/medicare-number" as "medicare number".</summary>
    private static string MeaningOf(string text)
    {
        if (text.StartsWith("http", StringComparison.OrdinalIgnoreCase))
        {
            var id = text.Find("/id/");
            text = id >= 0 ? text[(id + 4)..] : text[(text.TrimEnd('/').LastIndexOf('/') + 1)..];
        }

        return text.Replace('_', ' ').Replace('-', ' ').Replace('/', ' ').ReplaceLineEndings(" ");
    }

    private static void FlattenJsonElement(JsonElement element, string prefix, StringBuilder output)
    {
        if (output.Length >= MaxTotalExtractedTextChars) return;

        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                var question = QuestionOf(element);
                foreach (var prop in element.EnumerateObject())
                {
                    var cleanKey = question is not null && AnswerKeys.Contains(prop.Name) ? question : LooksLikeAValue(prop.Name) ? prop.Name : prop.Name.Replace('_', ' ');
                    var path = string.IsNullOrEmpty(prefix) ? cleanKey : $"{prefix} {cleanKey}";
                    FlattenJsonElement(prop.Value, path, output);
                }
                break;

            case JsonValueKind.Array:
                foreach (var item in element.EnumerateArray()) FlattenJsonElement(item, prefix, output);
                break;

            case JsonValueKind.String:
            {
                var val = element.GetString();
                if (string.IsNullOrWhiteSpace(val)) break;
                var safeVal = val.Contains("-----BEGIN ", StringComparison.Ordinal)
                    ? val
                    : val.Replace("\r\n", " ", StringComparison.Ordinal).Replace('\n', ' ').Replace('\r', ' ');
                output.Append(string.IsNullOrEmpty(prefix) ? "value" : prefix).Append(": ").AppendLine(safeVal);
                break;
            }

            case JsonValueKind.Number:
                output.Append(string.IsNullOrEmpty(prefix) ? "value" : prefix).Append(": ").AppendLine(element.GetRawText());
                break;

            case JsonValueKind.True or JsonValueKind.False or JsonValueKind.Null when prefix.Length > 0:
                output.AppendLine(prefix);
                break;
        }

        // A name can be the thing to find, as in a list of keys that says which are in use.
        if (prefix.Length > 0 && element.ValueKind is JsonValueKind.Object or JsonValueKind.Array && element.GetRawText().AsSpan(1).TrimStart() is ['}' or ']']) output.AppendLine(prefix);

        static bool LooksLikeAValue(string name) => name.Length >= 16 && name.Any(char.IsAsciiDigit);
    }

    /// <summary>
    /// Isolates YAML, .env, and .ini key-value entries onto structured lines with
    /// parent-section/indentation key propagation so adjacent unrelated keys (e.g. order_id next to tfn)
    /// never bleed context across lines, while keeping multi-line PEM/PGP blocks intact.
    /// </summary>
    private static ExtractionResult ExtractKeyValueDocument(string text, string format, int bytesInspected, bool truncated)
    {
        var norm = text.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n');
        var lines = norm.Split('\n');
        var sb = new StringBuilder(norm.Length + 64);
        var pspfComments = new StringBuilder();
        var yamlStack = new List<(int Indent, string Key)>();
        var inPemBlock = false;
        var currentIniSection = string.Empty;
        var isK8sSecretDoc = false;

        foreach (var rawLine in lines)
        {
            if (rawLine.Contains("-----BEGIN ", StringComparison.Ordinal))
            {
                inPemBlock = true;
                sb.AppendLine(rawLine);
                continue;
            }

            if (inPemBlock)
            {
                sb.AppendLine(rawLine);
                if (rawLine.Contains("-----END ", StringComparison.Ordinal))
                {
                    inPemBlock = false;
                }
                continue;
            }

            var trimmed = rawLine.Trim();
            if (trimmed.Length == 0) continue;
            if (trimmed.StartsWith('#') ||
                (format == "properties" && trimmed.StartsWith('!')) ||
                (format is "tfvars" or "hcl" or "tf" or "bicep" or "bicepparam" && (trimmed.StartsWith("//", StringComparison.Ordinal) || trimmed.StartsWith("/*", StringComparison.Ordinal))))
            {
                var uncommented = trimmed.TrimStart('#', '!', '/', '*', ' ');
                if (uncommented.Length > 0 &&
                    (uncommented.Contains("OFFICIAL", StringComparison.Ordinal) ||
                     uncommented.Contains("PROTECTED", StringComparison.Ordinal) ||
                     uncommented.Contains("SECRET", StringComparison.Ordinal) ||
                     uncommented.Contains("CABINET", StringComparison.Ordinal) ||
                     uncommented.Contains("AUSTEO", StringComparison.Ordinal) ||
                     uncommented.Contains("AGAO", StringComparison.Ordinal) ||
                     uncommented.Contains("SEC=", StringComparison.Ordinal)))
                {
                    pspfComments.AppendLine(uncommented);
                }

                continue;
            }

            if (format == "yaml" && trimmed is "---" or "...")
            {
                yamlStack.Clear();
                isK8sSecretDoc = false;
                continue;
            }

            if (format is "ini" or "toml" or "conf" or "cfg" && trimmed.StartsWith('[') && trimmed.EndsWith(']') && trimmed.Length > 2)
            {
                currentIniSection = trimmed.Trim('[', ']').Trim().Replace('.', ' ').Replace('_', ' ');
                continue;
            }

            if (format == "yaml")
            {
                var indent = 0;
                while (indent < rawLine.Length && rawLine[indent] == ' ') indent++;
                var isListItem = trimmed.StartsWith("- ", StringComparison.Ordinal);
                var content = isListItem ? trimmed[2..].TrimStart() : trimmed;

                // Docker Compose / CI YAML list env items: "- KEY=VALUE" (split on '=' before ':' so base64:/URLs stay intact)
                if (isListItem)
                {
                    var unquotedItem = content.Trim('"', '\'');
                    var eqIdx = unquotedItem.IndexOf('=');
                    if (eqIdx > 0 && IsYamlEnvKeyToken(unquotedItem[..eqIdx]))
                    {
                        while (yamlStack.Count > 0 && yamlStack[^1].Indent >= indent)
                        {
                            yamlStack.RemoveAt(yamlStack.Count - 1);
                        }

                        var envKey = unquotedItem[..eqIdx].Trim().Replace('_', ' ');
                        var envVal = unquotedItem[(eqIdx + 1)..].Trim().Trim('"', '\'');
                        var fullEnvKey = yamlStack.Count > 0
                            ? $"{string.Join(' ', yamlStack.Select(static x => x.Key))} {envKey}"
                            : envKey;
                        sb.Append(fullEnvKey).Append(": ").AppendLine(envVal);
                        continue;
                    }
                }

                var colonIdx = content.IndexOf(':', StringComparison.Ordinal);

                if (colonIdx > 0 && !content.Contains("://", StringComparison.Ordinal))
                {
                    var key = content[..colonIdx].Trim().Trim('"', '\'').Replace('_', ' ');
                    var val = content[(colonIdx + 1)..].Trim();

                    while (yamlStack.Count > 0 && yamlStack[^1].Indent >= indent)
                    {
                        yamlStack.RemoveAt(yamlStack.Count - 1);
                    }

                    if (yamlStack.Count == 0 &&
                        key.Equals("kind", StringComparison.OrdinalIgnoreCase) &&
                        val.Trim('"', '\'').Equals("Secret", StringComparison.OrdinalIgnoreCase))
                    {
                        isK8sSecretDoc = true;
                    }

                    if (val.Length == 0 || val is "|" or ">" or "|-" or ">-")
                    {
                        yamlStack.Add((indent, key));
                        continue;
                    }

                    var fullKey = yamlStack.Count > 0
                        ? $"{string.Join(' ', yamlStack.Select(static x => x.Key))} {key}"
                        : key;
                    var unquotedVal = val.Trim('"', '\'');

                    if (isK8sSecretDoc &&
                        yamlStack.Any(static x => x.Key.Equals("data", StringComparison.OrdinalIgnoreCase)) &&
                        TryDecodeK8sSecretBase64(unquotedVal, out var decodedSecret))
                    {
                        if (decodedSecret.Contains("-----BEGIN ", StringComparison.Ordinal))
                        {
                            sb.AppendLine(decodedSecret);
                        }
                        else
                        {
                            var safeDecoded = NormaliseUnicode(decodedSecret)
                                .Replace("\r\n", " ", StringComparison.Ordinal)
                                .Replace('\n', ' ')
                                .Replace('\r', ' ');
                            sb.Append(fullKey).Append(": ").AppendLine(safeDecoded);
                        }

                        continue;
                    }

                    sb.Append(fullKey).Append(": ").AppendLine(unquotedVal);
                    continue;
                }

                // Multi-line YAML scalar value under parent key
                if (yamlStack.Count > 0)
                {
                    var parentKey = string.Join(' ', yamlStack.Select(static x => x.Key));
                    sb.Append(parentKey).Append(": ").AppendLine(content.Trim('"', '\''));
                    continue;
                }

                sb.AppendLine(trimmed);
            }
            else
            {
                // .env or .ini: preserve '=' for connection strings/secrets while normalising key underscores
                var eqIdx = trimmed.IndexOf('=');
                if (eqIdx > 0)
                {
                    var rawKey = trimmed[..eqIdx].Trim();
                    if (rawKey.StartsWith("export ", StringComparison.OrdinalIgnoreCase))
                    {
                        rawKey = rawKey["export ".Length..].Trim();
                    }
                    else if (format is "bicep" or "bicepparam" && rawKey.StartsWith("param ", StringComparison.OrdinalIgnoreCase))
                    {
                        rawKey = rawKey["param ".Length..].Trim();
                    }
                    else if (format is "bicep" or "bicepparam" && rawKey.StartsWith("var ", StringComparison.OrdinalIgnoreCase))
                    {
                        rawKey = rawKey["var ".Length..].Trim();
                    }

                    var key = rawKey.Trim('"', '\'').Replace('_', ' ');
                    if (format == "properties")
                    {
                        key = key.Replace('.', ' ');
                    }

                    var val = trimmed[(eqIdx + 1)..].Trim();
                    if (format is "toml" or "tfvars" or "hcl" or "tf" or "bicep" or "bicepparam" && val.Length >= 2 &&
                        ((val[0] == '"' && val[^1] == '"') || (val[0] == '\'' && val[^1] == '\'')))
                    {
                        val = val[1..^1];
                    }
                    if (!string.IsNullOrEmpty(currentIniSection))
                    {
                        sb.Append(currentIniSection).Append(' ');
                    }

                    sb.Append(key).Append('=').AppendLine(val);
                }
                else
                {
                    sb.AppendLine(trimmed);
                }
            }
        }

        var output = sb.ToString();
        var segments = new List<ExtractedSegment>
        {
            string.IsNullOrWhiteSpace(output)
                ? new ExtractedSegment("body", text)
                : new ExtractedSegment("structured:kv", output),
        };
        if (pspfComments.Length > 0)
        {
            segments.Add(new ExtractedSegment("kv:pspf-comments", pspfComments.ToString()));
        }

        return new ExtractionResult(format, bytesInspected, truncated, segments, [], []);
    }

    private static bool TryDecodeK8sSecretBase64(string value, out string decoded)
    {
        decoded = string.Empty;
        if (string.IsNullOrWhiteSpace(value) || value.Length < 8 || value.Length > 65536)
        {
            return false;
        }

        // Kubernetes Secret data values are strict single-token base64 without spaces
        if (value.Contains(' ') || value.Contains("://", StringComparison.Ordinal))
        {
            return false;
        }

        try
        {
            var raw = Convert.FromBase64String(value);
            if (raw.Length == 0 || raw.Length > 49152) return false;

            var controlCount = 0;
            foreach (var b in raw)
            {
                if (b == 0) return false;
                if (b < 0x20 && b is not (byte)'\r' and not (byte)'\n' and not (byte)'\t')
                {
                    controlCount++;
                }
            }

            if (controlCount * 20 > raw.Length) return false;

            decoded = Encoding.UTF8.GetString(raw);
            return !string.IsNullOrWhiteSpace(decoded);
        }
        catch (FormatException)
        {
            return false;
        }
    }

    /// <summary>The rows of a database saved as SQL, then the comments, which may hold a protective marking.</summary>
    private static ExtractionResult ExtractSqlDump(string text, int bytesInspected, bool truncated)
    {
        var rows = SqlExportReader.ReadRows(text, MaxTotalExtractedTextChars, out var cut);
        if (rows.Length == 0) return new ExtractionResult("sql", bytesInspected, truncated, [new ExtractedSegment("body", text)], [], []);

        var segments = new List<ExtractedSegment> { new("csv:rows", rows) };
        var comments = string.Join('\n', text.Split('\n').Select(static l => l.Trim()).Where(static l => l.StartsWith("--", StringComparison.Ordinal)).Select(static l => l[2..].Trim()));
        if (comments.Trim().Length > 0) segments.Insert(0, new ExtractedSegment("sql:comments", comments));
        return new ExtractionResult("sql", bytesInspected, truncated || cut, segments, [], []);
    }

    /// <summary>Reads a saved email: its headers, its body, and the files attached to it.</summary>
    /// <param name="raw">The message with one character for each byte.</param>
    private static ExtractionResult ExtractEml(string raw, string label, int bytesInspected, bool truncated, ReadingAllowance allowance)
    {
        var mail = MimeReader.Read(raw);
        var segments = new List<ExtractedSegment>();
        var labels = new List<MipLabelInfo>();
        var warnings = new List<string>();
        truncated |= mail.Cut;
        if (mail.Headers.Trim().Length > 0) segments.Add(new ExtractedSegment($"{label}:headers", NormaliseUnicode(mail.Headers), Headers));

        foreach (var part in mail.Parts.Where(static p => !p.IsAttachment))
        {
            var text = NormaliseUnicode(part.Text());
            if (part.Type == "text/csv") segments.AddRange(ExtractCsv(text, ',', text.Length, false).Segments);
            else if (part.Type == "text/html") segments.AddRange(Inside($"{label}:html", ExtractHtml(text, text.Length, false).Segments));
            else segments.AddRange(WithTables($"{label}:body", text));
        }

        truncated |= AddAttachments(mail.Parts.Where(static p => p.IsAttachment).Select(static p => (p.Name.Length > 0 ? p.Name : $"attachment.{p.Type.Split('/')[^1]}", p.Content)), label, allowance, segments, labels, warnings);
        return new ExtractionResult("eml", bytesInspected, truncated, segments, labels, warnings);
    }

    /// <summary>
    /// Reads the files attached to an email or a PDF. True when any was not read in full, because then the
    /// message as a whole cannot be called clean.
    /// </summary>
    private static bool AddAttachments(
        IEnumerable<(string Name, byte[] Content)> attachments, string label, ReadingAllowance allowance, List<ExtractedSegment> segments, List<MipLabelInfo> labels, List<string> warnings, string? place = null)
    {
        return AddInner(attachments.Select(static a => (a.Name, a.Content.Length, (Func<ReadingAllowance, ExtractionResult>)(left => Extract(a.Content, a.Name, mimeType: null, DefaultMaxBytes, left)))), label, allowance, segments, labels, warnings, place);
    }

    /// <summary>Reads files that are inside another, and says which were not read.</summary>
    /// <returns>True when any was not read in full.</returns>
    private static bool AddInner(
        IEnumerable<(string Name, int Bytes, Func<ReadingAllowance, ExtractionResult> Read)> files, string label, ReadingAllowance allowance, List<ExtractedSegment> segments, List<MipLabelInfo> labels, List<string> warnings, string? place = null)
    {
        var missed = false;
        foreach (var (name, bytes, read) in files)
        {
            allowance.SpendBytes(bytes);
            if (allowance.IsDeepest || !allowance.TryOpenAnother())
            {
                warnings.Add($"The attachment '{name}' was not opened, because there are too many files inside this one");
                missed = true;
                continue;
            }

            var inner = read(allowance.Inside());
            missed |= inner.Truncated || !CouldInspect(inner.Format);
            labels.AddRange(inner.MipLabels);
            warnings.AddRange(inner.Warnings.Select(w => $"{name}: {w}"));
            segments.AddRange(Inside($"{label}:attachment {name}", inner.Segments, place is null ? name : $"{place} > {name}"));
        }

        return missed;
    }

    /// <summary>Says where segments came from.</summary>
    /// <param name="place">What a person would call the part they are in, unless it is the main one.</param>
    private static IEnumerable<ExtractedSegment> Inside(string source, IEnumerable<ExtractedSegment> segments, string? place = null) =>
        segments.Select(s => s with { Source = $"{source}:{s.Source}", Place = place is null ? s.Place : s.Place is null ? place : $"{place} > {s.Place}" });

    private static bool IsYamlEnvKeyToken(string token)
    {
        if (string.IsNullOrEmpty(token) || token.Length > 96) return false;
        var first = token[0];
        if (!((first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z') || first == '_')) return false;
        for (var i = 1; i < token.Length; i++)
        {
            var ch = token[i];
            if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch is '_' or '-' or '.'))
            {
                return false;
            }
        }
        return true;
    }

    /// <summary>
    /// Extracts RFC 4155 Unix mailbox (.mbox) archives by splitting individual "From " envelopes,
    /// unescaping mboxo/mboxrd ">From " lines, and delegating each message to ExtractEml so
    /// folded PSPF headers, quoted-printable bodies, and Base64 CSV attachments are classified
    /// per message with zero cross-message context bleed.
    /// </summary>
    private static ExtractionResult ExtractMbox(string raw, int bytesInspected, bool truncated, ReadingAllowance allowance)
    {
        var messages = new List<string>();
        var current = new StringBuilder();
        var sawEnvelope = false;
        foreach (var line in raw.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            if (IsMboxEnvelopeLine(line))
            {
                if (sawEnvelope && current.Length > 0)
                {
                    messages.Add(current.ToString());
                    current.Clear();
                }

                sawEnvelope = true;
                continue;
            }

            // A line of the message that starts with "From " is stored with a mark in front of it.
            current.Append(line.StartsWith(">From ", StringComparison.Ordinal) ? line[1..] : line).Append('\n');
        }

        if (current.Length > 0) messages.Add(current.ToString());

        var segments = new List<ExtractedSegment>();
        var labels = new List<MipLabelInfo>();
        var warnings = new List<string>();
        var total = 0;
        for (var i = 0; i < messages.Count; i++)
        {
            var message = ExtractEml(messages[i], "eml", messages[i].Length, false, allowance);
            total += message.Segments.Sum(static s => s.Text.Length);
            if (total > MaxTotalExtractedTextChars)
            {
                warnings.Add($"The mailbox holds {messages.Count} messages; the first {i} were read");
                truncated = true;
                break;
            }

            truncated |= message.Truncated;
            labels.AddRange(message.MipLabels);
            warnings.AddRange(message.Warnings);
            segments.AddRange(Inside($"mbox:msg[{i + 1}]", message.Segments, $"Message {i + 1:N0}"));
        }

        return new ExtractionResult("mbox", bytesInspected, truncated, segments, labels, warnings);
    }

    /// <summary>
    /// Reads the messages in an Outlook file, with the files attached to them. When there are more than Riffle
    /// reads from one file, it reads some from every part of it, so that old mail counts as much as new.
    /// </summary>
    private static ExtractionResult ExtractOutlookStore(RangedFile file, ReadingAllowance allowance)
    {
        var length = (int)Math.Min(int.MaxValue, file.Length);
        OutlookStore store;
        List<OutlookStore.Node> messages;
        try
        {
            store = OutlookStore.Open(file);
            messages = store.Messages();
        }
        catch (Exception ex) when (OutlookStore.IsDamage(ex))
        {
            return new ExtractionResult("unreadable", length, true, [], [], [ex is DataFileRows.UnreadableException ? ex.Message : "The Outlook file is damaged, so its messages were not read"]);
        }

        var read = new SortedDictionary<int, List<ExtractedSegment>>();
        var contacts = new SortedDictionary<int, string>();
        var labels = new List<MipLabelInfo>();
        var notes = new List<string>();
        var characters = allowance.Characters;
        var (damaged, cut, notOpened, leftOut, missed) = (0, 0, 0, 0, false);
        string? example = null;
        try
        {
            foreach (var i in SpreadOut(messages.Count))
            {
                if (characters <= 0 || allowance.Characters <= 0) break;
                try
                {
                    ReadOne(i);
                }
                catch (Exception ex) when (OutlookStore.IsDamage(ex))
                {
                    damaged++;
                }
            }
        }
        catch (RangedFile.SpentException)
        {
            // What was read until now is kept.
        }

        var warnings = new List<string>();
        if (read.Count + damaged < messages.Count || !store.IsTotalExact)
        {
            warnings.Add($"The archive holds {(store.IsTotalExact ? string.Empty : "about ")}{store.Total:N0} messages. Riffle read {read.Count:N0} of them, from every part of the archive");
        }

        if (damaged > 0) warnings.Add(damaged == 1 ? "One message is damaged and was not read" : $"{damaged:N0} messages are damaged and were not read");
        if (store.IsListDamaged) warnings.Add("The archive is damaged, so some of its messages could not be found");
        if (cut > 0) warnings.Add(cut == 1 ? "One message was only read in part" : $"{cut:N0} messages were only read in part");
        if (notOpened > 0) warnings.Add(MediaNote(notOpened, example));
        if (leftOut > 0) warnings.Add($"{(leftOut == 1 ? "One attachment was" : $"{leftOut:N0} attachments were")} not opened, because there are more than Riffle opens in one archive");
        warnings.AddRange(notes.Take(MostNotes));
        if (notes.Count > MostNotes) warnings.Add($"{notes.Count - MostNotes:N0} more attachments were not read in full");

        var segments = read.Values.SelectMany(static s => s).ToList();
        if (contacts.Count > 0) segments.Add(new ExtractedSegment("pst:contacts:csv:rows", NormaliseUnicode(string.Join('\n', contacts.Values)), "Contacts"));
        missed |= warnings.Count > 0;
        return new ExtractionResult(missed && read.Count == 0 && messages.Count > 0 ? "unreadable" : "pst", length, missed, segments, labels, warnings);

        void ReadOne(int i)
        {
            var message = store.ReadMessage(messages[i]);
            var folder = message.Folder.Length > 0 ? message.Folder : "No folder";
            var source = $"pst:{folder}{(message.Date is { } date ? $", {date:yyyy-MM-dd HH.mm}" : string.Empty)}";
            var place = message.Date is { } sent ? $"{folder}, {Words.Moment(sent.ToString("O"), TimeZoneInfo.Utc)}" : folder;
            var segments = new List<ExtractedSegment> { new($"{source}:headers", NormaliseUnicode(UnfoldRfc5322Headers(message.Headers.Replace("\r\n", "\n", StringComparison.Ordinal))), place) };
            if (!string.IsNullOrWhiteSpace(message.Body)) segments.AddRange(WithTables($"{source}:body", message.Body, place));
            if (message.Html.Length > 0) segments.AddRange(Inside(source, ExtractHtml(NormaliseUnicode(message.Html), message.Html.Length, false).Segments, place));
            characters -= segments.Sum(static s => s.Text.Length);
            read[i] = segments;
            if (message.Contact.Length > 0) contacts[i] = message.Contact;
            if (message.Cut) cut++;
            missed |= AddAttachments(message.Attachments.Select(Open).OfType<(string, byte[])>(), source, allowance, segments, labels, notes, place);
        }

        (string Name, byte[] Content)? Open((string Name, Func<int, byte[]> Read) attached)
        {
            if (IsLeftUnopened(attached.Name, allowance) && MediaFiles.IsAsNamed(attached.Read(MediaFiles.Start), attached.Name))
            {
                notOpened++;
                example ??= attached.Name;
                return null;
            }

            if (allowance.IsDeepest || allowance.IsSpent)
            {
                leftOut++;
                return null;
            }

            return (attached.Name, attached.Read(SampleBytesFor(attached.Name, DefaultMaxBytes) + 1));
        }
    }

    /// <summary>What the start of an email is called, with the subject and the people in it.</summary>
    private const string Headers = "Email headers";

    /// <summary>Reads the rows of a data file, and then the documents that are kept in its columns.</summary>
    private static ExtractionResult ExtractDataFile(ReadingAllowance allowance, Func<List<(string Name, byte[] Content)>, ExtractionResult> read)
    {
        var files = new List<(string Name, byte[] Content)>();
        var result = read(files);
        if (files.Count == 0) return result;
        var segments = result.Segments.ToList();
        var labels = new List<MipLabelInfo>();
        var warnings = result.Warnings.ToList();
        var missed = AddAttachments(files, result.Format, allowance, segments, labels, warnings);
        return result with { Format = result.Format == "unreadable" ? "data" : result.Format, Segments = segments, MipLabels = labels, Warnings = warnings, Truncated = result.Truncated || missed };
    }

    /// <summary>One line for all the pictures in a mailbox or a notebook, which can hold thousands.</summary>
    private static string MediaNote(int count, string? example = null) =>
        $"Riffle does not open pictures, sound or programs, and {(count == 1 ? "one was" : $"{count:N0} were")} attached{(example is null ? string.Empty : $", such as '{example}'")}";

    /// <summary>Reads a section of a OneNote notebook, with the files attached to its pages.</summary>
    private static ExtractionResult ExtractOneNote(ReadOnlyMemory<byte> data, ReadingAllowance allowance)
    {
        var notebook = OneNoteReader.Read(data.ToArray(), Math.Clamp(allowance.Characters, 0, MaxTotalExtractedTextChars));
        var segments = notebook.Pages.Select(static p => new ExtractedSegment("onenote:page", NormaliseUnicode(p.Text), p.Title is null ? null : $"Page '{p.Title}'")).ToList();
        var warnings = new List<string>();
        var labels = new List<MipLabelInfo>();
        if (notebook.IsLocked) warnings.Add("The OneNote section, or a part of it, is protected with a password and was not read");
        else if (segments.Count == 0 && !OneNoteReader.IsContents(data.Span)) warnings.Add("Riffle found no text in the OneNote section, which may be empty, damaged or protected with a password");
        if (notebook.Cut) warnings.Add("The OneNote section holds more text than Riffle reads from one file, and the rest was not read");
        if (notebook.NotFound > 0) warnings.Add(notebook.NotFound == 1 ? "One file attached to a page was not opened" : $"{notebook.NotFound:N0} files attached to pages were not opened");
        var pictures = notebook.Attachments.Where(a => IsLeftUnopened(a.Name, allowance) && MediaFiles.IsAsNamed(a.Content.AsMemory(0, Math.Min(a.Content.Length, MediaFiles.Start)), a.Name)).ToList();
        if (pictures.Count > 0) warnings.Add(MediaNote(pictures.Count));
        var missed = AddAttachments(notebook.Attachments.Except(pictures), "onenote", allowance, segments, labels, warnings) || warnings.Count > 0;
        return new ExtractionResult(segments.Count == 0 && missed ? "unreadable" : "onenote", data.Length, missed, segments, labels, warnings);
    }

    /// <summary>How many problems with single attachments are worth listing.</summary>
    private const int MostNotes = 10;

    /// <summary>
    /// Every number up to a count, in an order that covers the whole range early and then fills it in. Numbers
    /// come in runs, because messages that were added together are kept together and are quicker to read.
    /// </summary>
    internal static IEnumerable<int> SpreadOut(int count)
    {
        const int run = 16;
        var runs = (count + run - 1) / run;
        var bits = 0;
        while (1 << bits < runs) bits++;
        for (var i = 0; i < 1 << bits; i++)
        {
            var turned = 0;
            for (var bit = 0; bit < bits; bit++) turned |= ((i >> bit) & 1) << (bits - 1 - bit);
            for (var n = turned * run; n < Math.Min(count, (turned + 1) * run); n++) yield return n;
        }
    }

    private static bool IsMboxEnvelopeLine(string line)
    {
        if (!line.StartsWith("From ", StringComparison.Ordinal) || line.Length < 10) return false;
        var rest = line[5..].TrimStart();
        var sp = rest.IndexOf(' ');
        return sp > 0 && rest.Length > sp + 4;
    }

    /// <summary>
    /// Unfolds RFC 5322 multi-line continuation headers (CRLF/LF followed by space or tab)
    /// so long Australian Government X-Protective-Marking headers parse as a single line.
    /// </summary>
    private static string UnfoldRfc5322Headers(string rawHeaders)
    {
        if (string.IsNullOrEmpty(rawHeaders) || (!rawHeaders.Contains("\n ", StringComparison.Ordinal) && !rawHeaders.Contains("\n\t", StringComparison.Ordinal)))
        {
            return rawHeaders;
        }

        var sb = new StringBuilder(rawHeaders.Length);
        for (var i = 0; i < rawHeaders.Length; i++)
        {
            if (rawHeaders[i] == '\n' && i + 1 < rawHeaders.Length && (rawHeaders[i + 1] == ' ' || rawHeaders[i + 1] == '\t'))
            {
                sb.Append(' ');
                while (i + 1 < rawHeaders.Length && (rawHeaders[i + 1] == ' ' || rawHeaders[i + 1] == '\t'))
                {
                    i++;
                }

                continue;
            }

            sb.Append(rawHeaders[i]);
        }

        return sb.ToString();
    }

    /// <summary>Treats templates and macro-enabled files as the document type they are based on.</summary>
    private static string? OoxmlKind(string ext) => ext switch
    {
        ".docx" or ".docm" or ".dotx" or ".dotm" => "docx",
        ".xlsx" or ".xlsm" or ".xlsb" or ".xltx" or ".xltm" or ".xlam" => "xlsx",
        ".pptx" or ".pptm" or ".potx" or ".potm" or ".ppsx" or ".ppsm" => "pptx",
        _ => null,
    };

    private static bool IsOpenDocument(string ext) => ext is ".odt" or ".ott" or ".ods" or ".ots" or ".odp" or ".otp" or ".odg" or ".otg";

    /// <summary>The ending that an Office document should have, when it goes by another name such as "Pay.xlsx.bak".</summary>
    private static string? OfficeKindInside(ReadOnlyMemory<byte> rawBytes)
    {
        try
        {
            using var container = ZipContainer.Open(rawBytes);
            return container.Find("word/document.xml") is not null ? ".docx"
                : container.Find("xl/workbook.xml") is not null ? ".xlsx"
                : container.Find("xl/workbook.bin") is not null ? ".xlsb"
                : container.Find("ppt/presentation.xml") is not null ? ".pptx"
                : container.Find("mimetype") is { } kind && container.Find("content.xml") is not null ? Encoding.ASCII.GetString(kind.Read(100, out _)).Contains("spreadsheet", StringComparison.Ordinal) ? ".ods" : ".odt"
                : null;
        }
        catch (InvalidDataException)
        {
            return null;
        }
    }

    /// <summary>
    /// How much of a file must be read to inspect it. Plain text can be judged from its start, but
    /// documents and archives are containers that have to be read whole.
    /// </summary>
    /// <param name="mimeType">What the source says it is. An archive that Riffle packed itself has no name that says so.</param>
    public static int SampleBytesFor(string filename, int textLimit, string? mimeType = null)
    {
        if (mimeType == "application/zip") return Math.Max(textLimit, MaxContainerBytes);
        var ext = Path.GetExtension(filename).ToLowerInvariant();
        return OoxmlKind(ext) is not null || IsOpenDocument(ext) || ext is ".pdf" or ".zip" or ".7z" or ".tgz" or ".gz" or ".xz" or ".txz" or ".bz2" or ".tbz" or ".tbz2" or ".zst" or ".tzst" or ".tar" or ".eml" or ".msg" or ".p7m" or ".dat" or ".mbox" or ".pst" or ".ost" or ".one" or ".doc" or ".xls" or ".ppt" or ".rtf" or ".parquet" or ".avro" or ".mdb" or ".accdb" or ".db" or ".db3" or ".sqlite" or ".sqlite3" || MediaFiles.IsReadablePicture(filename)
            ? Math.Max(textLimit, MaxContainerBytes)
            : textLimit;
    }

    /// <summary>Smaller pictures are logos and icons.</summary>
    private const int SmallestPhoto = 20 * 1024;

    /// <summary>A document with less text than this is about its pictures.</summary>
    private const int FewestCharactersOfADocument = 200;

    /// <summary>Says so when a document is little more than pictures, such as a photo of a passport that was pasted into it.</summary>
    /// <returns>True when that is so, because the document cannot then be called clean.</returns>
    private static bool IsMostlyPictures(int photos, List<ExtractedSegment> segments, List<string> warnings)
    {
        if (photos == 0 || segments.Where(static s => s.Place is not ("Slide design" or "Document properties" or "Links")).Sum(static s => s.Text.Count(static c => !char.IsWhiteSpace(c))) >= FewestCharactersOfADocument) return false;
        warnings.Add($"It holds {Words.Count(photos, "picture")} and hardly any text. The text in {(photos == 1 ? "it" : "them")} was not read");
        return true;
    }

    private static List<ZipContainer.Part> PhotosIn(ZipContainer container) => container.Parts.Where(static p =>
        p.Length >= SmallestPhoto && (p.Name.Contains("/media/", StringComparison.OrdinalIgnoreCase) || p.Name.StartsWith("Pictures/", StringComparison.OrdinalIgnoreCase)) &&
        Path.GetExtension(p.Name).ToLowerInvariant() is ".png" or ".jpg" or ".jpeg" or ".gif" or ".tif" or ".tiff" or ".bmp" or ".heic" or ".webp" or ".jp2").ToList();

    /// <summary>Reads the text in the pictures of a document, when Riffle was told to.</summary>
    /// <returns>How many of them were left without any text.</returns>
    private static int ReadPhotos(ZipContainer container, string source, ReadingAllowance allowance, List<ExtractedSegment> segments)
    {
        var photos = PhotosIn(container);
        if (!allowance.ReadsPictures) return photos.Count;
        var left = 0;
        foreach (var photo in photos)
        {
            var text = allowance.ReadPicture(photo.Read(MaxContainerBytes, out _));
            if (string.IsNullOrWhiteSpace(text)) left++;
            else segments.Add(new ExtractedSegment($"{source}:{photo.Name}:picture", NormaliseUnicode(text), $"Picture {Path.GetFileName(photo.Name)}"));
        }

        return left;
    }

    /// <summary>What the text at the top and bottom of each page is called.</summary>
    private const string PageText = "Page header or footer";

    private static readonly Dictionary<string, string[]> OoxmlTextParts = new()
    {
        ["docx"] = ["word/document", "word/header", "word/footer", "word/footnotes", "word/endnotes", "word/comments", "word/glossary/document", "word/diagrams/data"],
        ["xlsx"] = ["xl/worksheets/", "xl/macrosheets/", "xl/comments", "xl/threadedComments/", "xl/drawings/drawing", "xl/diagrams/data"],
        ["pptx"] = ["ppt/slides/slide", "ppt/notesSlides/notesSlide", "ppt/slideMasters/slideMaster", "ppt/comments/", "ppt/diagrams/data"],
    };

    private static bool HoldsOoxmlText(string kind, string part) =>
        (part.EndsWith(".xml", StringComparison.OrdinalIgnoreCase) || (part.EndsWith(".bin", StringComparison.OrdinalIgnoreCase) && (IsSheet(part) || part.StartsWith("xl/comments", StringComparison.OrdinalIgnoreCase)))) &&
        OoxmlTextParts[kind].Any(p => part.StartsWith(p, StringComparison.OrdinalIgnoreCase));

    private static bool IsSheet(string part) =>
        (part.StartsWith("xl/worksheets/", StringComparison.OrdinalIgnoreCase) || part.StartsWith("xl/macrosheets/", StringComparison.OrdinalIgnoreCase)) && !part.Contains("binaryIndex", StringComparison.OrdinalIgnoreCase);

    /// <summary>True for a file of its own inside an Office document, such as the workbook behind a chart.</summary>
    private static bool IsEmbedded(string part) =>
        part.Contains("/embeddings/", StringComparison.OrdinalIgnoreCase) || part.EndsWith("vbaProject.bin", StringComparison.OrdinalIgnoreCase) ||
        Path.GetExtension(part).ToLowerInvariant() is ".docx" or ".docm" or ".doc" or ".rtf" or ".xlsx" or ".xlsm" or ".xlsb" or ".xls" or ".pptx" or ".pptm" or ".ppt" or ".pdf" or ".htm" or ".html" or ".mht" or ".mhtml" or ".txt" or ".csv" or ".msg" or ".eml" or ".zip";

    /// <summary>What a part of an Office document is called, going by its name in the file. Null for the main text of a document.</summary>
    private static string? OoxmlPlace(string part)
    {
        var name = Path.GetFileNameWithoutExtension(part);
        var word = name.TrimEnd('0', '1', '2', '3', '4', '5', '6', '7', '8', '9');
        return word.ToLowerInvariant() switch
        {
            "document" => null,
            "sheet" => $"Sheet {name[word.Length..]}",
            "slide" => $"Slide {name[word.Length..]}",
            "notesslide" => "Speaker notes",
            "slidemaster" => "Slide design",
            "drawing" => "Text box",
            "data" => "Diagram",
            "threadedcomment" or "comments" or "comment" or "moderncomment" => "Comments",
            "header" => "Page header",
            "footer" => "Page footer",
            var other => Words.Sentence(other),
        };
    }

    private static ExtractionResult ExtractOoxml(ReadOnlyMemory<byte> rawBytes, string ext, ReadingAllowance allowance)
    {
        var kind = OoxmlKind(ext)!;
        var format = $"ooxml:{ext.TrimStart('.')}";
        var segments = new List<ExtractedSegment>();
        var mipLabels = new List<MipLabelInfo>();
        var warnings = new List<string>();
        var totalChars = 0;

        ZipContainer container;
        try
        {
            container = ZipContainer.Open(rawBytes);
        }
        catch (InvalidDataException)
        {
            return new ExtractionResult(format, rawBytes.Length, false, [], [], ["Corrupt or unsupported OOXML archive; fell back to empty extraction"]);
        }

        using (container)
        {
            var truncated = container.Salvaged;
            if (truncated) warnings.Add("The document is larger than the inspection limit, so only its first parts were read");

            foreach (var name in new[] { "docProps/custom.xml", "docMetadata/LabelInfo.xml" })
            {
                if (container.Find(name) is { } labels)
                {
                    mipLabels.AddRange(PspfDetector.ParseMipXml(Encoding.UTF8.GetString(labels.Read(MaxSingleZipEntryBytes, out _)), $"ooxml:{name}"));
                }
            }

            byte[] ReadPart(string name, int limit = MaxSingleZipEntryBytes) => container.Find(name)?.Read(limit, out _) ?? [];

            // A binary workbook (.xlsb) has the same parts, written another way.
            var isBinary = container.Find("xl/workbook.bin") is not null;
            List<string> sharedStrings = kind != "xlsx" ? []
                : isBinary ? BinaryWorkbookReader.ReadSharedStrings(ReadPart("xl/sharedStrings.bin", MaxSharedStringBytes))
                : OfficeXmlReader.ReadSharedStrings(ReadPart("xl/sharedStrings.xml", MaxSharedStringBytes));
            Dictionary<string, string> sheets = kind != "xlsx" ? []
                : isBinary ? BinaryWorkbookReader.ReadSheetNames(ReadPart("xl/workbook.bin"), OfficeXmlReader.ReadLinks(ReadPart("xl/_rels/workbook.bin.rels")))
                : OfficeXmlReader.ReadSheetNames(ReadPart("xl/workbook.xml"), OfficeXmlReader.ReadLinks(ReadPart("xl/_rels/workbook.xml.rels")));

            var parts = container.Parts.Where(p => HoldsOoxmlText(kind, p.Name)).ToList();
            if (parts.Count > MaxZipEntries)
            {
                warnings.Add($"The document has {parts.Count} text parts; the first {MaxZipEntries} were read");
                truncated = true;
            }

            // The rows of a workbook are data, of which there can be much more than there is text in a document.
            var mostCharacters = kind == "xlsx" ? Math.Clamp(allowance.Characters, 0, MaxDataFileChars) : MaxTotalExtractedTextChars;
            for (var i = 0; i < Math.Min(parts.Count, MaxZipEntries); i++)
            {
                var part = parts[i];

                // One long sheet leaves some room for those after it.
                var remaining = mostCharacters - totalChars;
                remaining -= (int)Math.Min(remaining / 2, (Math.Min(parts.Count, MaxZipEntries) - i - 1) * RoomForASheet);
                if (remaining <= 0)
                {
                    truncated = true;
                    break;
                }

                var isSheet = IsSheet(part.Name);
                var isRecords = part.Name.EndsWith(".bin", StringComparison.OrdinalIgnoreCase);
                string text, second;
                if (isSheet && !isRecords)
                {
                    using var sheet = part.TryOpen();
                    (text, second, var isCut) = sheet is null ? (string.Empty, string.Empty, false) : OfficeXmlReader.ReadWorksheet(sheet, part.Length, sharedStrings, remaining);
                    truncated |= sheet is null;
                    if (isCut) NoteLongSheet();
                }
                else
                {
                    var content = part.Read(isSheet ? LargestBinarySheet : MaxSingleZipEntryBytes, out var isCut);
                    truncated |= isCut;
                    if (isSheet)
                    {
                        (text, second, isCut) = BinaryWorkbookReader.ReadWorksheet(content, sharedStrings, remaining);
                        if (isCut) NoteLongSheet();
                    }
                    else
                    {
                        (text, second) = isRecords ? (BinaryWorkbookReader.ReadComments(content), string.Empty) : OfficeXmlReader.ReadParagraphs(content);
                    }
                }

                void NoteLongSheet()
                {
                    truncated = true;
                    warnings.Add($"{sheets.GetValueOrDefault(part.Name) ?? OoxmlPlace(part.Name)} is too long to read in full. Rows from all through it were read, and the rest were not");
                }

                void Add(string source, string value)
                {
                    value = NormaliseUnicode(value.Length > remaining ? value[..remaining] : value);
                    if (string.IsNullOrWhiteSpace(value)) return;
                    totalChars += value.Length;
                    segments.Add(new ExtractedSegment(source, value, isSheet ? sheets.GetValueOrDefault(part.Name) ?? OoxmlPlace(part.Name) : OoxmlPlace(part.Name)));
                }

                // A worksheet's second part is its page header and footer. A document's is its tables.
                Add(isSheet ? "csv:rows" : $"ooxml:{part.Name}", text);
                Add(isSheet ? $"ooxml:{part.Name}:page" : $"ooxml:{part.Name}:csv:rows", second);
            }

            // What is out of sight has room of its own, however much there is in the sheets.
            totalChars = 0;
            foreach (var extra in OfficeExtras.Read(container, p => ReadExtra(p, MaxSingleZipEntryBytes), MaxTotalExtractedTextChars))
            {
                var value = NormaliseUnicode(extra.Text);
                if (string.IsNullOrWhiteSpace(value)) continue;
                if (totalChars >= MaxTotalExtractedTextChars)
                {
                    truncated = true;
                    break;
                }

                totalChars += value.Length;
                segments.Add(new ExtractedSegment($"ooxml:{extra.Part}:{extra.Kind}", value, extra.Place));
            }

            // Forms and other programs keep their own data in the file.
            foreach (var part in container.Parts.Where(static p => p.Name.StartsWith("customXml/item", StringComparison.OrdinalIgnoreCase) && p.Name.EndsWith(".xml", StringComparison.OrdinalIgnoreCase) && !p.Name.Contains("itemProps", StringComparison.OrdinalIgnoreCase)))
            {
                if (DecodeText(ReadExtra(part, MaxSingleZipEntryBytes)) is not { Length: > 0 } data) continue;
                segments.AddRange(Inside($"ooxml:{part.Name}", ExtractXmlDocument(NormaliseUnicode(data), data.Length, truncated: false).Segments, "Form data"));
            }

            var embedded = container.Parts.Where(static p => IsEmbedded(p.Name)).Select(p => (Name: p.Name.EndsWith("vbaProject.bin", StringComparison.OrdinalIgnoreCase) ? "Macros" : $"Embedded {Path.GetFileName(p.Name)}", Content: ReadExtra(p, Math.Min(MaxContainerBytes, Math.Max(0, allowance.Bytes)))));
            truncated |= IsMostlyPictures(ReadPhotos(container, "ooxml", allowance, segments), segments, warnings);
            truncated |= AddAttachments(embedded, "ooxml", allowance, segments, mipLabels, warnings);
            foreach (var (name, what) in new[] { ("xl/model/item.data", "The data model of the workbook"), ("xl/pivotCache/pivotCacheRecords1.bin", "The rows kept by its pivot tables") })
            {
                if (container.Find(name) is null) continue;
                warnings.Add($"{what} was not read. Riffle does not open data of this kind".Replace("tables was", "tables were", StringComparison.Ordinal));
                truncated = true;
            }

            return new ExtractionResult(format, rawBytes.Length, truncated, segments, mipLabels, warnings);

            byte[] ReadExtra(ZipContainer.Part part, int limit)
            {
                var content = part.Read(limit, out var cut);
                truncated |= cut;
                return content;
            }
        }
    }

    private static ExtractionResult ExtractOpenDocument(ReadOnlyMemory<byte> rawBytes, string ext, ReadingAllowance allowance)
    {
        var segments = new List<ExtractedSegment>();
        var warnings = new List<string>();
        var truncated = false;

        try
        {
            using var container = ZipContainer.Open(rawBytes);
            truncated = container.Salvaged;

            var metaEntry = container.Find("meta.xml");
            if (metaEntry is not null)
            {
                var metaXml = Encoding.UTF8.GetString(metaEntry.Read(MaxSingleZipEntryBytes, out var metaTrunc));
                if (metaTrunc) truncated = true;
                var metaText = NormaliseUnicode(HtmlReader.WithoutTags(metaXml));
                if (!string.IsNullOrWhiteSpace(metaText))
                {
                    segments.Add(new ExtractedSegment("odf:meta", metaText, "Document properties"));
                }
            }

            // Page headers and footers, where protective markings sit, are stored with the styles.
            if (container.Find("styles.xml") is { } styles)
            {
                var pageText = NormaliseUnicode(OfficeXmlReader.ReadOpenDocument(styles.Read(MaxSingleZipEntryBytes, out _)).Text);
                if (!string.IsNullOrWhiteSpace(pageText)) segments.Add(new ExtractedSegment("odf:page", pageText, PageText));
            }

            var contentEntry = container.Find("content.xml");
            if (contentEntry is not null)
            {
                var contentXml = contentEntry.Read(MaxSingleZipEntryBytes, out var contentTrunc);
                if (contentTrunc) truncated = true;

                if (ext is ".ods" or ".ots")
                {
                    foreach (var (sheet, rows) in ReadOpenDocumentSheets(Encoding.UTF8.GetString(contentXml)))
                    {
                        if (!string.IsNullOrWhiteSpace(rows)) segments.Add(new ExtractedSegment("csv:rows", NormaliseUnicode(rows), sheet));
                    }
                }
                else
                {
                    var (docText, tables) = OfficeXmlReader.ReadOpenDocument(contentXml);
                    var source = $"odf:{ext.TrimStart('.')}";
                    if (!string.IsNullOrWhiteSpace(docText)) segments.Add(new ExtractedSegment(source, NormaliseUnicode(docText)));
                    if (tables.Length > 0) segments.Add(new ExtractedSegment($"{source}:csv:rows", NormaliseUnicode(tables)));
                }
            }

            truncated |= IsMostlyPictures(ReadPhotos(container, "odf", allowance, segments), segments, warnings);

            // Another document can be placed in this one, either as parts of the same file or as a file of its own.
            foreach (var part in container.Parts.Where(static p => p.Name.EndsWith("/content.xml", StringComparison.OrdinalIgnoreCase)))
            {
                var place = $"Embedded {part.Name[..part.Name.LastIndexOf('/')]}";
                var (text, tables) = OfficeXmlReader.ReadOpenDocument(part.Read(MaxSingleZipEntryBytes, out var cut));
                truncated |= cut;
                if (!string.IsNullOrWhiteSpace(text)) segments.Add(new ExtractedSegment($"odf:{part.Name}", NormaliseUnicode(text), place));
                if (tables.Length > 0) segments.Add(new ExtractedSegment($"odf:{part.Name}:csv:rows", NormaliseUnicode(tables), place));
            }

            var embedded = container.Parts.Where(static p => IsEmbedded(p.Name) || (p.Name.StartsWith("Object ", StringComparison.Ordinal) && !p.Name.Contains('/', StringComparison.Ordinal)))
                .Select(p => (Name: $"Embedded {p.Name}", Content: p.Read(Math.Min(MaxContainerBytes, Math.Max(0, allowance.Bytes)), out _)));
            truncated |= AddAttachments(embedded, "odf", allowance, segments, [], warnings);

            // Macros in Basic have their source in XML. Those in other languages are files like any other.
            var macros = container.Parts
                .Where(static p => (p.Name.StartsWith("Basic/", StringComparison.Ordinal) && p.Name.EndsWith(".xml", StringComparison.Ordinal) && !Path.GetFileName(p.Name).StartsWith("script-l", StringComparison.Ordinal)) || (p.Name.StartsWith("Scripts/", StringComparison.Ordinal) && !p.Name.EndsWith('/')))
                .Select(static p => (IsBasic: p.Name.StartsWith("Basic/", StringComparison.Ordinal), Name: Path.GetFileName(p.Name), Content: p.Read(MaxSingleZipEntryBytes, out _)))
                .Select(static m => m.IsBasic ? (Path.ChangeExtension(m.Name, ".bas"), Encoding.UTF8.GetBytes(HtmlReader.WithoutTags(Encoding.UTF8.GetString(m.Content)))) : (m.Name, m.Content));
            truncated |= AddAttachments(macros, "odf", allowance, segments, [], warnings, "Macros");
        }
        catch (InvalidDataException)
        {
            return new ExtractionResult("unreadable", rawBytes.Length, false, [], [], ["The document is damaged, so its contents were not read"]);
        }

        return new ExtractionResult($"odf:{ext.TrimStart('.')}", rawBytes.Length, truncated, segments, [], warnings);
    }

    private static List<(string? Sheet, string Rows)> ReadOpenDocumentSheets(string xml)
    {
        try
        {
            return SafeXml.Parse(xml).Descendants().Where(static e => e.Name.LocalName == "table").Select(static table =>
            {
                var name = table.Attributes().FirstOrDefault(static a => a.Name.LocalName == "name")?.Value;
                return (string.IsNullOrWhiteSpace(name) ? null : OfficeXmlReader.SheetName(name, isHidden: false), ReadRows(table));
            }).ToList();
        }
        catch (System.Xml.XmlException)
        {
            return [(null, HtmlReader.WithoutTags(xml))];
        }

        static string ReadRows(XElement table)
        {
            var output = new StringBuilder();
            var writer = new TableWriter(output);
            foreach (var row in table.Descendants().Where(static e => e.Name.LocalName == "table-row"))
            {
                var cells = new List<string>();
                foreach (var cell in row.Elements().Where(static e => e.Name.LocalName is "table-cell" or "covered-table-cell"))
                {
                    var val = string.Join(' ', cell.Descendants().Where(static p => p.Name.LocalName == "p").Select(static p => p.Value.Trim())).Trim();
                    var repeatAttr = cell.Attributes().FirstOrDefault(static a => a.Name.LocalName == "number-columns-repeated")?.Value;
                    var repeat = int.TryParse(repeatAttr, out var parsed) ? Math.Clamp(parsed, 1, 16) : 1;
                    for (var i = 0; i < repeat; i++) cells.Add(val);
                }

                writer.Add(cells);
            }

            writer.End();
            return output.ToString();
        }
    }

    /// <summary>
    /// Fast single-pass RTF plain-text extractor that skips binary/font/colour table groups
    /// and decodes hex character escapes, paragraph breaks, and tabs cleanly.
    /// </summary>
    /// <summary>Text as one segment, and any tables in it as another in which each value has its heading.</summary>
    private static List<ExtractedSegment> WithTables(string source, string text, string? place = null)
    {
        text = NormaliseUnicode(text);
        var segments = new List<ExtractedSegment>();
        if (!string.IsNullOrWhiteSpace(text)) segments.Add(new ExtractedSegment(source, text, place));
        var tables = TableText.FromTabbedText(text);
        if (tables.Length > 0) segments.Add(new ExtractedSegment($"{source}:csv:rows", tables, place));
        return segments;
    }

    private static ExtractionResult ExtractCompoundFile(byte[] data, ReadingAllowance allowance)
    {
        var file = CompoundFile.TryOpen(data);
        return file is null
            ? new ExtractionResult("ole:unreadable", data.Length, false, [], [], ["The Office file is damaged and could not be read"])
            : ReadCompoundFile(file, data.Length, allowance);
    }

    private static ExtractionResult ReadCompoundFile(CompoundFile file, int length, ReadingAllowance allowance)
    {
        // An Office 97 file has no sign that the rest is missing, so say what happened.
        static string[] Notes(bool cut) => cut ? ["The file is damaged or very long, so not all of it was read"] : [];
        ExtractionResult Locked(string kind) => new($"{kind}:password-protected", length, false, [], [], ["The Office file needs a password, so its contents were not inspected"]);

        if (file.Has("EncryptedPackage")) return Locked("ooxml");
        if (file.Has("WordDocument"))
        {
            return LegacyOfficeReader.ReadWord(file, MaxTotalExtractedTextChars, out var cut) is { } text
                ? WithEmbedded(new ExtractionResult("doc", length, cut, WithTables("doc:text", text), [], Notes(cut)))
                : Locked("doc");
        }

        if (file.Has("Workbook") || file.Has("Book"))
        {
            if (LegacyOfficeReader.ReadExcel(file, MaxTotalExtractedTextChars) is not { } workbook) return Locked("xls");
            var segments = new List<ExtractedSegment>();
            segments.AddRange(workbook.Sheets.Select(static s => new ExtractedSegment("csv:rows", NormaliseUnicode(s.Rows), s.Name)));
            if (!string.IsNullOrWhiteSpace(workbook.PageText)) segments.Add(new ExtractedSegment("xls:page", NormaliseUnicode(workbook.PageText), PageText));
            return WithEmbedded(new ExtractionResult("xls", length, workbook.Cut, segments, [], Notes(workbook.Cut)));
        }

        if (file.Has("PowerPoint Document"))
        {
            return LegacyOfficeReader.ReadPowerPoint(file, MaxTotalExtractedTextChars, out var cut) is { } text
                ? WithEmbedded(new ExtractionResult("ppt", length, cut, WithTables("ppt:text", text), [], Notes(cut)))
                : Locked("ppt");
        }

        if (file.Has("__properties_version1.0"))
        {
            return ReadOutlookMessage(OutlookMessageReader.Read(file), "msg", length, allowance);
        }

        // A file placed in a document is wrapped in one of these, whatever kind it is.
        if (OleWrapping.FileIn(file) is { } wrapped)
        {
            var segments = new List<ExtractedSegment>();
            var warnings = new List<string>();
            var labels = new List<MipLabelInfo>();
            return new ExtractionResult("ole", length, AddAttachments([wrapped], "ole", allowance, segments, labels, warnings), segments, labels, warnings);
        }

        // The macros of a newer Office file are in a file like this one.
        if (WithEmbedded(new ExtractionResult("ole", length, false, [], [], [])) is { Segments.Count: > 0 } macros) return macros;

        return new ExtractionResult("binary-skipped:ole", Math.Min(length, 512), false, [], [], ["Riffle does not open files of this kind"]);

        // What was placed in the document, and its macros.
        ExtractionResult WithEmbedded(ExtractionResult result)
        {
            var segments = result.Segments.ToList();
            var warnings = result.Warnings.ToList();
            var labels = result.MipLabels.ToList();

            // Word and PowerPoint keep pictures in a stream of their own.
            var pictures = file.Has("Pictures") ? file.Read("Pictures").Length : result.Format == "doc" && file.Has("Data") ? file.Read("Data").Length : 0;
            var isMostlyPictures = IsMostlyPictures(pictures >= SmallestPhoto ? 1 : 0, segments, warnings);
            var missed = isMostlyPictures | AddInner(file.Embedded().Select(static (inner, i) => ($"Embedded document {i + 1}", 0, (Func<ReadingAllowance, ExtractionResult>)(left => ReadCompoundFile(inner, 0, left)))), result.Format, allowance, segments, labels, warnings);
            if (result.Format == "ppt") missed |= AddAttachments(LegacyOfficeReader.EmbeddedInPowerPoint(file, MaxContainerBytes).Select(static (content, i) => ($"Embedded document {i + 1}", content)), result.Format, allowance, segments, labels, warnings);
            missed |= AddAttachments(MacroReader.Modules(file), result.Format, allowance, segments, labels, warnings, result.Format == "ole" ? null : "Macros");
            return result with { Segments = segments, Warnings = warnings, MipLabels = labels, Truncated = result.Truncated || missed };
        }
    }

    private static ExtractionResult ReadOutlookMessage(OutlookMessage message, string kind, int length, ReadingAllowance allowance)
    {
        var segments = new List<ExtractedSegment> { new($"{kind}:headers", NormaliseUnicode(UnfoldRfc5322Headers(message.Headers.Replace("\r\n", "\n", StringComparison.Ordinal))), Headers) };
        var warnings = new List<string>();
        var labels = new List<MipLabelInfo>();
        segments.AddRange(WithTables($"{kind}:body", message.Body));
        if (message.Html.Length > 0)
        {
            var html = ExtractHtml(NormaliseUnicode(message.Html), message.Html.Length, false);
            segments.AddRange(Inside(kind, html.Segments));
        }

        if (message.Cut) warnings.Add("The message has more attachments than Riffle opens, and the rest were not read");
        var missed = AddAttachments(message.Attachments, kind, allowance, segments, labels, warnings) || message.Cut;
        return new ExtractionResult(kind, length, missed, segments, labels, warnings);
    }

    /// <summary>A message or file with a signature around it. A signature that is kept apart has nothing to read.</summary>
    private static ExtractionResult ExtractSigned(ReadOnlyMemory<byte> rawBytes, string filename, int maxBytes, ReadingAllowance allowance)
    {
        byte[]? content;
        bool isEncrypted;
        try
        {
            content = SignedFile.Open(rawBytes, out isEncrypted);
        }
        catch (InvalidDataException)
        {
            return new ExtractionResult("unreadable", rawBytes.Length, false, [], [], ["The signed file is damaged, so its contents were not read"]);
        }

        if (isEncrypted) return new ExtractionResult("smime:password-protected", rawBytes.Length, false, [], [], ["The message is encrypted for the person it was sent to, so it was not read"]);
        if (content is null) return new ExtractionResult("signature", rawBytes.Length, false, [], [], []);

        // "contract.pdf.p7m" holds "contract.pdf". Mail programs call a signed message "smime.p7m".
        var name = Path.GetFileNameWithoutExtension(filename);
        allowance.SpendBytes(content.Length);
        return Extract(content, name.Contains('.', StringComparison.Ordinal) ? name : "message.eml", mimeType: null, maxBytes, allowance.Inside());
    }

    private static ExtractionResult ExtractPicture(ReadOnlyMemory<byte> rawBytes, ReadingAllowance allowance)
    {
        const string Kind = "picture";
        PictureFile.CanRead(rawBytes.Span, out var isTooSmall);
        if (isTooSmall) return new ExtractionResult(Kind, rawBytes.Length, false, [], [], []);
        if (allowance.ReadPicture(rawBytes) is not { } text) return new ExtractionResult($"binary-skipped:{Kind}", rawBytes.Length, false, [], [], ["The text in this picture could not be read. It may be too large, damaged, or one picture too many in its file"]);

        // Words that nobody could make out are not the same as no words, so this is never called clean.
        return string.IsNullOrWhiteSpace(text)
            ? new ExtractionResult(Kind, rawBytes.Length, true, [], [], ["No text could be made out in this picture"])
            : new ExtractionResult(Kind, rawBytes.Length, false, [new ExtractedSegment("picture:text", NormaliseUnicode(text), "Text in the picture")], [], []);
    }

    private static ExtractionResult ExtractPdf(byte[] pdfBytes, bool truncated, ReadingAllowance allowance)
    {
        var segments = new List<ExtractedSegment>();
        var mipLabels = new List<MipLabelInfo>();
        var warnings = new List<string>();

        var xmpMatch = PdfXmpRegex().Match(Encoding.Latin1.GetString(pdfBytes));
        if (xmpMatch.Success)
        {
            var xmpText = NormaliseUnicode(HtmlReader.WithoutTags(xmpMatch.Value));
            if (!string.IsNullOrWhiteSpace(xmpText)) segments.Add(new ExtractedSegment("pdf:xmp", xmpText, "Document properties"));
        }

        var pdf = PdfTextReader.Read(pdfBytes, MaxTotalExtractedTextChars);
        if (pdf.NeedsPassword)
        {
            return new ExtractionResult("pdf:password-protected", pdfBytes.Length, truncated, segments, [], ["The PDF needs a password, so its contents were not inspected"]);
        }

        foreach (var (source, text, rows, place) in pdf.Sections)
        {
            segments.Add(new ExtractedSegment(source, NormaliseUnicode(text), place));
            if (rows.Length > 0) segments.Add(new ExtractedSegment($"{source}:csv:rows", NormaliseUnicode(rows), place));
        }

        truncated |= AddAttachments(pdf.Attachments.Select(static f => (f.Name, f.Content)), "pdf", allowance, segments, mipLabels, warnings);

        // The pages that are scans, when Riffle was told to read the text in pictures.
        var readPages = new HashSet<int>();
        if (allowance.ReadsPictures)
        {
            foreach (var page in pdf.Pictures.GroupBy(static p => p.Page))
            {
                var texts = page.Select(p => p.File() is { } file ? allowance.ReadPicture(file) : null).ToList();
                if (texts.Contains(null)) continue;
                var text = string.Join('\n', texts);
                if (string.IsNullOrWhiteSpace(text)) continue;
                readPages.Add(page.Key);
                segments.Add(new ExtractedSegment($"pdf:page {page.Key}:picture", NormaliseUnicode(text), $"Page {page.Key:N0}, a picture"));
            }
        }

        var unreadPages = pdf.PicturePages - readPages.Count;
        if (pdf.LooksScanned && readPages.Count == 0)
        {
            warnings.Add("The PDF appears to be scanned or uses fonts that cannot be read as text, so its contents were not inspected");
            return new ExtractionResult("pdf:no-text", pdfBytes.Length, truncated, segments, mipLabels, warnings);
        }

        if (unreadPages > 0)
        {
            var pages = $"{unreadPages:N0} of its {pdf.Pages:N0} pages";
            warnings.Add(allowance.ReadsPictures
                ? $"No text could be made out on {pages}, which {(unreadPages == 1 ? "is a picture" : "are pictures")}"
                : $"{pages} {(unreadPages == 1 ? "is a picture" : "are pictures")}, such as a scan. Riffle does not read text in pictures");
            truncated = true;
        }

        // A damaged file may still hold readable strings outside any page.
        if (!segments.Any(static s => s.Source.StartsWith("pdf:page", StringComparison.Ordinal)))
        {
            var loose = new StringBuilder();
            foreach (var content in pdf.LooseContent.Prepend(pdfBytes)) ExtractPdfLiteralStrings(Encoding.Latin1.GetString(content), loose);
            var text = NormaliseUnicode(loose.ToString());
            if (!string.IsNullOrWhiteSpace(text)) segments.Add(new ExtractedSegment("pdf:text", text));
        }

        return new ExtractionResult("pdf", pdfBytes.Length, truncated || pdf.Truncated, segments, mipLabels, warnings);
    }

    private static void ExtractPdfLiteralStrings(string source, StringBuilder output)
    {
        foreach (Match m in PdfLiteralStringRegex().Matches(source))
        {
            var raw = m.Groups[1].Value;
            if (raw.Length < 2) continue;

            var unescaped = raw
                .Replace(@"\(", "(", StringComparison.Ordinal)
                .Replace(@"\)", ")", StringComparison.Ordinal)
                .Replace(@"\\", @"\", StringComparison.Ordinal)
                .Replace(@"\n", "\n", StringComparison.Ordinal)
                .Replace(@"\r", "\n", StringComparison.Ordinal)
                .Replace(@"\t", "\t", StringComparison.Ordinal);

            // Only keep printable strings (avoid binary stream glyphs)
            var printable = 0;
            foreach (var ch in unescaped)
            {
                if (ch is (>= ' ' and <= '~') or '\n' or '\t') printable++;
            }

            if (unescaped.Length > 0 && (double)printable / unescaped.Length >= 0.85)
            {
                output.AppendLine(unescaped);
            }
        }
    }

    /// <summary>
    /// The text in some bytes, or null when they are not text. Compressed and encrypted files are full of
    /// control characters, which text of any language almost never has.
    /// </summary>
    internal static string? DecodeText(ReadOnlySpan<byte> bytes)
    {
        if (bytes.StartsWith((ReadOnlySpan<byte>)[0xFF, 0xFE])) return Encoding.Unicode.GetString(bytes[2..]);
        if (bytes.StartsWith((ReadOnlySpan<byte>)[0xFE, 0xFF])) return Encoding.BigEndianUnicode.GetString(bytes[2..]);
        if (bytes.StartsWith((ReadOnlySpan<byte>)[0xEF, 0xBB, 0xBF])) return Encoding.UTF8.GetString(bytes[3..]);

        int control = 0, evenBlanks = 0, oddBlanks = 0;
        for (var i = 0; i < bytes.Length; i++)
        {
            var b = bytes[i];
            if (b >= 0x20 || b is (byte)'\t' or (byte)'\n' or (byte)'\r' or (byte)'\f' or 0x1B) continue;
            control++;
            if (b != 0) continue;
            if (i % 2 == 0) evenBlanks++;
            else oddBlanks++;
        }

        // Text saved as UTF-16 without the mark that says so has a zero beside every plain letter.
        var pairs = bytes.Length / 2;
        if (pairs > 0 && oddBlanks > pairs * 0.6 && evenBlanks < pairs * 0.05) return Encoding.Unicode.GetString(bytes);
        if (pairs > 0 && evenBlanks > pairs * 0.6 && oddBlanks < pairs * 0.05) return Encoding.BigEndianUnicode.GetString(bytes);
        if (control > bytes.Length * 0.03) return null;

        // Older Windows programs, and Excel when it saves a CSV file, do not write UTF-8.
        var text = Encoding.UTF8.GetString(bytes);
        var unreadable = text.AsSpan().Count('\uFFFD');
        return unreadable > 1 && unreadable > text.Length - Ascii(text) - unreadable ? Windows1252.GetString(bytes) : text;

        static int Ascii(string text)
        {
            var count = 0;
            foreach (var c in text) count += c < 128 ? 1 : 0;
            return count;
        }
    }

    private static bool IsZipHeader(ReadOnlySpan<byte> b) =>
        b.Length >= 4 && b[0] == 0x50 && b[1] == 0x4B && b[2] == 0x03 && b[3] == 0x04;

    private static bool IsGzipHeader(ReadOnlySpan<byte> b) =>
        b.Length >= 2 && b[0] == 0x1F && b[1] == 0x8B;

    private static bool IsPdfHeader(ReadOnlySpan<byte> b) =>
        b.Length >= 5 && b[0] == '%' && b[1] == 'P' && b[2] == 'D' && b[3] == 'F' && b[4] == '-';

    private static bool TryIdentifySensitiveBinaryKeystore(ReadOnlySpan<byte> b, string ext, out string kind)
    {
        kind = string.Empty;
        if (b.Length < 8) return false;

        // KeePass 1.x/2.x/KDBX 3/4 magic signature (0x03D9A29A followed by 0x67FB4BB5 or 0x65FB4BB5)
        if (b[0] == 0x03 && b[1] == 0xD9 && b[2] == 0xA2 && b[3] == 0x9A &&
            (b[4] == 0x67 || b[4] == 0x65) && b[5] == 0xFB && b[6] == 0x4B && b[7] == 0xB5)
        {
            kind = "keepass-kdbx";
            return true;
        }

        // Java KeyStore (JKS) magic signature (0xFEEDFEED)
        if (b[0] == 0xFE && b[1] == 0xED && b[2] == 0xFE && b[3] == 0xED)
        {
            kind = "java-jks";
            return true;
        }

        // PKCS#12 / PFX archive (.p12 / .pfx extension + ASN.1 DER SEQUENCE header)
        if (ext is ".p12" or ".pfx" && b.Length >= 32 && b[0] == 0x30 && (b[1] is 0x82 or 0x83 or 0x80))
        {
            kind = "pkcs12-pfx";
            return true;
        }

        return false;
    }

    private static bool TryIdentifyBinaryMagic(ReadOnlySpan<byte> b, out string format)
    {
        format = string.Empty;
        if (b.Length < 4) return false;

        if (b.Length >= 8 && b[0] == 0x89 && b[1] == 0x50 && b[2] == 0x4E && b[3] == 0x47)
        {
            format = "png";
            return true;
        }

        if (b[0] == 0xFF && b[1] == 0xD8 && b[2] == 0xFF)
        {
            format = "jpeg";
            return true;
        }

        if (b.StartsWith("II*\0"u8) || b.StartsWith("MM\0*"u8))
        {
            format = "tiff";
            return true;
        }

        if (b.Length >= 12 && b.StartsWith("RIFF"u8) && b[8..].StartsWith("WEBP"u8))
        {
            format = "webp";
            return true;
        }

        if (b[0] == 'G' && b[1] == 'I' && b[2] == 'F' && b[3] == '8')
        {
            format = "gif";
            return true;
        }

        if (b[0] == 0x7F && b[1] == 'E' && b[2] == 'L' && b[3] == 'F')
        {
            format = "elf";
            return true;
        }

        if ((b[0] == 0xCF && b[1] == 0xFA && b[2] == 0xED && b[3] == 0xFE) ||
            (b[0] == 0xFE && b[1] == 0xED && b[2] == 0xFA && b[3] == 0xCF))
        {
            format = "mach-o";
            return true;
        }

        if (b[0] == 'M' && b[1] == 'Z' && b.Length > 64 && b[2] is 0x90 or 0x00)
        {
            format = "pe-executable";
            return true;
        }

        if (b[0] == 0x00 && b[1] == 'a' && b[2] == 's' && b[3] == 'm')
        {
            format = "wasm";
            return true;
        }

        if (b.Length >= 12 && b[4] == 'f' && b[5] == 't' && b[6] == 'y' && b[7] == 'p')
        {
            format = "mp4";
            return true;
        }

        if (b[0] == 'I' && b[1] == 'D' && b[2] == '3')
        {
            format = "mp3";
            return true;
        }

        return false;
    }

    private static ExtractionResult ExtractXmlDocument(string normalised, int bytesInspected, bool truncated)
    {
        var mip = PspfDetector.ParseMipXml(normalised, "xml:metadata");
        var segments = new List<ExtractedSegment>();
        var attrBuilder = new StringBuilder();

        var parsedCleanly = false;
        try
        {
            // Jenkins config.xml and Java XML emitters routinely declare XML 1.1; normalise prolog to 1.0 for .NET XmlReader.
            var xmlToParse = normalised.StartsWith("<?xml", StringComparison.OrdinalIgnoreCase)
                ? Xml11PrologRegex().Replace(normalised, "${1}1.0${2}", 1)
                : normalised;
            var doc = SafeXml.Parse(xmlToParse);
            parsedCleanly = true;
            foreach (var el in doc.Descendants())
            {
                if (truncated |= attrBuilder.Length >= MaxTotalExtractedTextChars) break;
                var attrs = el.Attributes().Where(static a => !a.IsNamespaceDeclaration).ToList();

                if (attrs.Count > 0)
                {
                    // Recognise classic .NET web.config / app.config <add key/name="..." value/connectionString="..." />
                    var labelAttr = attrs.FirstOrDefault(static a =>
                        a.Name.LocalName.Equals("key", StringComparison.OrdinalIgnoreCase) ||
                        a.Name.LocalName.Equals("name", StringComparison.OrdinalIgnoreCase));
                    var labelPrefix = labelAttr is not null ? labelAttr.Value.Replace('_', ' ').Trim() : el.Name.LocalName;

                    foreach (var attr in attrs)
                    {
                        if (ReferenceEquals(attr, labelAttr)) continue;
                        var attrName = attr.Name.LocalName;
                        if (attrName.Equals("version", StringComparison.OrdinalIgnoreCase) ||
                            attrName.Equals("encoding", StringComparison.OrdinalIgnoreCase) ||
                            attrName.Equals("providerName", StringComparison.OrdinalIgnoreCase) ||
                            attrName.Equals("xmlns", StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }

                        var val = attr.Value.Trim();
                        if (val.Length == 0) continue;
                        var safeVal = val.Contains("-----BEGIN ", StringComparison.Ordinal)
                            ? val
                            : val.Replace("\r\n", " ", StringComparison.Ordinal).Replace('\n', ' ').Replace('\r', ' ');
                        // The name of a setting says what its value is. So does what a health record puts beside it.
                        var isValue = attrName.Equals("value", StringComparison.OrdinalIgnoreCase);
                        var beside = isValue && labelAttr is null && el.Name.LocalName == "value" ? el.Parent?.Elements().FirstOrDefault(static e => e.Name.LocalName == "system")?.Attribute("value")?.Value : null;
                        attrBuilder.Append(beside is not null ? MeaningOf(beside) : labelPrefix);
                        if (!isValue || (labelAttr is null && beside is null)) attrBuilder.Append(' ').Append(attrName.Replace('_', ' '));
                        attrBuilder.Append(": ").AppendLine(safeVal);
                    }
                }

                // Preserve multi-line <![CDATA[...]]> blocks verbatim in dedicated xml:cdata segments
                // (for example SOAP/SAML/ATO XML envelopes with PSPF banners or line-delimited PII)
                var cdataNodes = el.Nodes().OfType<XCData>().ToList();
                if (cdataNodes.Count > 0)
                {
                    var cdataSb = new StringBuilder();
                    foreach (var cd in cdataNodes)
                    {
                        if (!string.IsNullOrWhiteSpace(cd.Value))
                        {
                            cdataSb.AppendLine(cd.Value.Trim());
                        }
                    }

                    if (cdataSb.Length > 0)
                    {
                        segments.Add(new ExtractedSegment($"xml:cdata:{el.Name.LocalName}", cdataSb.ToString()));
                    }
                }
                else if (!el.HasElements && !string.IsNullOrWhiteSpace(el.Value))
                {
                    // Emit leaf element text with parent+element key isolation (e.g. Maven <server><password>, ATO/SOAP XML)
                    var leafVal = el.Value.Trim();
                    var safeLeaf = leafVal.Contains("-----BEGIN ", StringComparison.Ordinal)
                        ? leafVal
                        : leafVal.Replace("\r\n", " ", StringComparison.Ordinal).Replace('\n', ' ').Replace('\r', ' ');
                    var parentPrefix = el.Parent is not null ? el.Parent.Name.LocalName.Replace('_', ' ') + " " : string.Empty;
                    attrBuilder.Append(parentPrefix).Append(el.Name.LocalName.Replace('_', ' ')).Append(": ").AppendLine(safeLeaf);
                }
            }
        }
        catch (System.Xml.XmlException)
        {
            // Fallback for truncated XML / .config snippets: extract attribute="value" pairs safely
            foreach (Match m in XmlAttrFallbackRegex().Matches(normalised))
            {
                if (truncated |= attrBuilder.Length >= MaxTotalExtractedTextChars) break;
                var attrName = m.Groups["name"].Value.Replace('_', ' ');
                var val = m.Groups["val"].Value.Trim();
                if (val.Length > 0)
                {
                    attrBuilder.Append(attrName).Append(": ").AppendLine(val);
                }
            }
        }

        if (attrBuilder.Length > 0)
        {
            segments.Add(new ExtractedSegment("structured:kv", attrBuilder.ToString()));
        }

        if (!parsedCleanly || attrBuilder.Length == 0)
        {
            var stripped = HtmlReader.WithoutTags(normalised);
            if (!string.IsNullOrWhiteSpace(stripped) || segments.Count == 0)
            {
                segments.Add(new ExtractedSegment("xml:text", stripped));
            }
        }

        return new ExtractionResult("xml", bytesInspected, truncated, segments, mip, []);
    }

    /// <summary>
    /// Extracts Markdown prose while isolating GitHub-Flavoured Markdown (GFM) pipe tables
    /// into cell-scoped "csv:rows" segments ("Header: Value ; Header2: Value2") so adjacent
    /// table columns (for example Order ID next to Employee TFN) never bleed context.
    /// </summary>
    private static ExtractionResult ExtractMarkdown(string normalised, int bytesInspected, bool truncated)
    {
        var norm = normalised.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n');
        if (!norm.Contains('|'))
        {
            return new ExtractionResult("markdown", bytesInspected, truncated, [new ExtractedSegment("body", norm)], [], []);
        }

        var lines = norm.Split('\n');
        var prose = new StringBuilder(norm.Length);
        var tableRows = new StringBuilder();
        var i = 0;

        while (i < lines.Length)
        {
            if (i + 1 < lines.Length &&
                TrySplitMarkdownRow(lines[i], out var headers) &&
                headers.Count >= 2 &&
                IsMarkdownSeparatorRow(lines[i + 1]))
            {
                var cleanHeaders = headers.Select(static h => h.Replace('_', ' ').Trim()).ToArray();
                i += 2; // Skip header + separator row
                while (i < lines.Length && TrySplitMarkdownRow(lines[i], out var cells))
                {
                    if (cells.Count >= 2)
                    {
                        for (var c = 0; c < cells.Count; c++)
                        {
                            if (c > 0) tableRows.Append(" ; ");
                            var h = c < cleanHeaders.Length && cleanHeaders[c].Length > 0 ? cleanHeaders[c] : $"col{c + 1}";
                            tableRows.Append(h).Append(": ").Append(cells[c]);
                        }

                        tableRows.Append('\n');
                    }

                    i++;
                }

                continue;
            }

            prose.AppendLine(lines[i]);
            i++;
        }

        var segments = new List<ExtractedSegment>();
        var proseText = prose.ToString();
        if (!string.IsNullOrWhiteSpace(proseText))
        {
            segments.Add(new ExtractedSegment("markdown:text", proseText));
        }

        if (tableRows.Length > 0)
        {
            segments.Add(new ExtractedSegment("csv:rows", tableRows.ToString()));
        }

        if (segments.Count == 0)
        {
            segments.Add(new ExtractedSegment("body", norm));
        }

        return new ExtractionResult("markdown", bytesInspected, truncated, segments, [], []);
    }

    private static bool TrySplitMarkdownRow(string line, out List<string> cells)
    {
        cells = [];
        var trimmed = line.Trim();
        if (!trimmed.Contains('|')) return false;
        var inner = trimmed.Trim('|');
        if (inner.Length == 0) return false;

        foreach (var part in inner.Split('|'))
        {
            cells.Add(part.Trim());
        }

        return cells.Count >= 2;
    }

    private static bool IsMarkdownSeparatorRow(string line)
    {
        var trimmed = line.Trim();
        if (!trimmed.Contains('|') || !trimmed.Contains('-')) return false;
        var inner = trimmed.Trim('|');
        var parts = inner.Split('|', StringSplitOptions.TrimEntries);
        if (parts.Length < 2) return false;
        foreach (var part in parts)
        {
            if (part.Length == 0) return false;
            var dashes = 0;
            foreach (var ch in part)
            {
                if (ch == '-') dashes++;
                else if (ch is not ':' and not ' ') return false;
            }

            if (dashes < 2) return false;
        }

        return true;
    }

    /// <summary>The text of a web page, with its tables apart so that each value keeps the heading of its own column.</summary>
    private static ExtractionResult ExtractHtml(string normalised, int bytesInspected, bool truncated)
    {
        var (text, rows) = HtmlReader.Read(normalised);
        var segments = new List<ExtractedSegment>();
        if (!string.IsNullOrWhiteSpace(text) || rows.Length == 0) segments.Add(new ExtractedSegment("html:text", text));
        if (rows.Length > 0) segments.Add(new ExtractedSegment("csv:rows", rows));
        return new ExtractionResult("html", bytesInspected, truncated, segments, [], []);
    }


    private static readonly HashSet<string> SkippedCalendarProperties = new(StringComparer.OrdinalIgnoreCase)
    {
        "BEGIN", "END", "VERSION", "PRODID", "CALSCALE", "METHOD", "DTSTAMP", "DTSTART", "DTEND",
        "CREATED", "LAST-MODIFIED", "UID", "SEQUENCE", "TRANSP", "TZID", "TZOFFSETFROM", "TZOFFSETTO",
        "TZNAME", "RRULE", "REV", "PHOTO", "LOGO", "SOUND",
    };

    /// <summary>
    /// Extracts RFC 5545 iCalendar (.ics) and RFC 6350 vCard (.vcf) files by unfolding
    /// CRLF+whitespace continuation lines, filtering noisy machine metadata (UID/DTSTAMP),
    /// and emitting row-isolated structured key-value lines.
    /// </summary>
    private static ExtractionResult ExtractCalendarOrVCard(string normalised, string format, int bytesInspected, bool truncated)
    {
        var unfolded = normalised
            .Replace("\r\n ", "", StringComparison.Ordinal)
            .Replace("\r\n\t", "", StringComparison.Ordinal)
            .Replace("\n ", "", StringComparison.Ordinal)
            .Replace("\n\t", "", StringComparison.Ordinal)
            .Replace("\r\n", "\n", StringComparison.Ordinal)
            .Replace('\r', '\n');

        var sb = new StringBuilder(unfolded.Length);
        foreach (var rawLine in unfolded.Split('\n'))
        {
            var trimmed = rawLine.Trim();
            if (trimmed.Length == 0) continue;
            var colon = trimmed.IndexOf(':');
            if (colon <= 0 || colon >= trimmed.Length - 1) continue;

            var propRaw = trimmed[..colon];
            var semi = propRaw.IndexOf(';');
            var propName = (semi > 0 ? propRaw[..semi] : propRaw).Trim();
            // Strip optional vCard item group prefix (e.g. "item1.TEL")
            var dot = propName.LastIndexOf('.');
            if (dot >= 0 && dot + 1 < propName.Length) propName = propName[(dot + 1)..];

            if (SkippedCalendarProperties.Contains(propName)) continue;

            var value = trimmed[(colon + 1)..]
                .Replace("\\n", "\n", StringComparison.OrdinalIgnoreCase)
                .Replace("\\,", ",", StringComparison.Ordinal)
                .Replace("\\;", ";", StringComparison.Ordinal)
                .Trim();
            if (value.Length == 0) continue;

            // Emit multi-line DESCRIPTION/NOTE lines individually so adjacent fields stay isolated
            foreach (var subLine in value.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                sb.Append(propName.Replace('-', ' ').Replace('_', ' ')).Append(": ").AppendLine(subLine);
            }
        }

        var segments = sb.Length > 0
            ? new List<ExtractedSegment> { new("structured:kv", sb.ToString()) }
            : new List<ExtractedSegment> { new("body", unfolded) };

        return new ExtractionResult(format, bytesInspected, truncated, segments, [], []);
    }

    private static ExtractionResult ExtractLogfmt(string text, int bytesInspected, bool truncated)
    {
        var norm = text.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n');
        var rowsBuilder = new StringBuilder();
        var plainBuilder = new StringBuilder();

        foreach (var rawLine in norm.Split('\n'))
        {
            var trimmed = rawLine.Trim();
            if (trimmed.Length == 0) continue;

            // Extract percent-decoded HTTP access-log query parameters into cell-isolated csv:rows
            // (preserving raw URLs containing AWS Presigned S3 or Azure SAS signatures for full-URL secret rules)
            var qsMatch = UrlQueryStringRegex().Match(trimmed);
            if (qsMatch.Success &&
                !trimmed.Holds("X-Amz-Signature=") &&
                !(trimmed.Holds("sv=20") && trimmed.Holds("sig=")))
            {
                var rawQs = qsMatch.Groups["qs"].Value;
                var qPairs = new List<string>();
                foreach (var part in rawQs.Split('&', StringSplitOptions.RemoveEmptyEntries))
                {
                    var eq = part.IndexOf('=');
                    if (eq <= 0 || eq >= part.Length - 1) continue;
                    var rawKey = SafeUrlDecode(part[..eq]).Replace('_', ' ').Replace('.', ' ').Replace('-', ' ').Trim();
                    var rawVal = SafeUrlDecode(part[(eq + 1)..]).Trim();
                    if (rawKey.Length > 0 && rawVal.Length > 0)
                    {
                        qPairs.Add($"{rawKey}: {rawVal}");
                    }
                }

                if (qPairs.Count > 0)
                {
                    rowsBuilder.AppendLine(string.Join(" ; ", qPairs));
                    if (!trimmed.Contains("://", StringComparison.Ordinal) &&
                        !trimmed.Holds("Authorization:"))
                    {
                        continue;
                    }
                }
            }

            var matches = LogfmtPairRegex().Matches(trimmed);
            if (matches.Count >= 2 && !trimmed.StartsWith("Authorization:", StringComparison.OrdinalIgnoreCase))
            {
                var pairs = new List<string>(matches.Count);
                foreach (Match m in matches)
                {
                    var key = m.Groups["key"].Value.Replace('_', ' ').Replace('.', ' ').Replace('-', ' ');
                    var val = m.Groups["qval"].Success ? m.Groups["qval"].Value : m.Groups["uval"].Value;
                    if (!string.IsNullOrWhiteSpace(val))
                    {
                        pairs.Add($"{key}: {val}");
                    }
                }

                if (pairs.Count >= 2)
                {
                    rowsBuilder.AppendLine(string.Join(" ; ", pairs));
                    continue;
                }
            }

            plainBuilder.AppendLine(rawLine);
        }

        var segments = new List<ExtractedSegment>();
        if (rowsBuilder.Length > 0)
        {
            segments.Add(new ExtractedSegment("csv:rows", rowsBuilder.ToString()));
        }

        if (plainBuilder.Length > 0)
        {
            segments.Add(new ExtractedSegment("body", plainBuilder.ToString()));
        }

        if (segments.Count == 0)
        {
            segments.Add(new ExtractedSegment("body", norm));
        }

        var format = rowsBuilder.Length > 0 ? "logfmt" : "text";
        return new ExtractionResult(format, bytesInspected, truncated, segments, [], []);
    }

    private static string SafeUrlDecode(string raw)
    {
        try
        {
            return Uri.UnescapeDataString(raw.Replace('+', ' '));
        }
        catch (UriFormatException)
        {
            return raw.Replace('+', ' ');
        }
    }

    /// <summary>
    /// Extracts macOS / iOS XML Property List (.plist) and MDM profile (.mobileconfig)
    /// &lt;dict&gt; &lt;key&gt; / value pairs into cell-isolated structured:kv segments while
    /// ignoring DTD declarations to eliminate XXE risk.
    /// </summary>
    private static ExtractionResult ExtractPlist(string text, int bytesInspected, bool truncated)
    {
        try
        {
            var doc = SafeXml.Parse(text, readsDefinitions: false);
            var root = doc.Root;
            if (root is null)
            {
                return new ExtractionResult("plist", bytesInspected, truncated, [new ExtractedSegment("body", text)], [], []);
            }

            var sb = new StringBuilder();
            var pspfComments = new StringBuilder();
            foreach (var comment in doc.DescendantNodes().OfType<XComment>())
            {
                var c = comment.Value.Trim();
                if (!string.IsNullOrWhiteSpace(c)) pspfComments.AppendLine(c);
            }

            WalkPlistNode(root, sb, depth: 0);

            var segments = new List<ExtractedSegment>();
            var kvOut = sb.ToString();
            if (!string.IsNullOrWhiteSpace(kvOut))
            {
                segments.Add(new ExtractedSegment("structured:kv", kvOut));
            }
            else
            {
                segments.Add(new ExtractedSegment("body", text));
            }

            if (pspfComments.Length > 0)
            {
                segments.Add(new ExtractedSegment("kv:pspf-comments", pspfComments.ToString()));
            }

            return new ExtractionResult("plist", bytesInspected, truncated, segments, [], []);
        }
        catch
        {
            return ExtractXmlDocument(text, bytesInspected, truncated);
        }
    }

    private static void WalkPlistNode(XElement elem, StringBuilder sb, int depth)
    {
        if (depth > 16 || sb.Length > MaxTotalExtractedTextChars) return;
        var name = elem.Name.LocalName;

        if (name.Equals("dict", StringComparison.OrdinalIgnoreCase))
        {
            var children = elem.Elements().ToList();
            for (var i = 0; i < children.Count; i++)
            {
                if (!children[i].Name.LocalName.Equals("key", StringComparison.OrdinalIgnoreCase)) continue;
                var rawKey = children[i].Value.Trim();
                if (i + 1 >= children.Count) break;
                var valElem = children[++i];
                var valKind = valElem.Name.LocalName.ToLowerInvariant();
                if (valKind is "string" or "integer" or "real" or "date")
                {
                    var normKey = NormalisePlistKey(rawKey);
                    var val = valElem.Value.Replace('\r', ' ').Replace('\n', ' ').Trim();
                    if (!string.IsNullOrEmpty(val))
                    {
                        sb.Append(normKey).Append('=').AppendLine(val);
                    }
                }
                else if (valKind == "data")
                {
                    var b64 = WhitespaceCollapseRegex().Replace(valElem.Value, string.Empty);
                    if (TryDecodeK8sSecretBase64(b64, out var decoded))
                    {
                        var normKey = NormalisePlistKey(rawKey);
                        sb.Append(normKey).Append('=').AppendLine(decoded.Replace('\r', ' ').Replace('\n', ' ').Trim());
                    }
                }
                else
                {
                    WalkPlistNode(valElem, sb, depth + 1);
                }
            }
        }
        else
        {
            foreach (var child in elem.Elements())
            {
                WalkPlistNode(child, sb, depth + 1);
            }
        }
    }

    private static string NormalisePlistKey(string rawKey)
    {
        var sb = new StringBuilder(rawKey.Length + 8);
        for (var i = 0; i < rawKey.Length; i++)
        {
            var ch = rawKey[i];
            if (ch is '_' or '-' or '.')
            {
                sb.Append(' ');
                continue;
            }

            if (i > 0 && char.IsUpper(ch) && char.IsLower(rawKey[i - 1]))
            {
                sb.Append(' ');
            }

            sb.Append(ch);
        }

        return WhitespaceCollapseRegex().Replace(sb.ToString(), " ").Trim();
    }

    /// <summary>
    /// Extracts Windows Registry Editor (.reg) exports into cell-isolated structured:kv lines,
    /// preserving ; PSPF comments and decoding hex(2): (REG_EXPAND_SZ) and hex(7): (REG_MULTI_SZ)
    /// UTF-16LE byte sequences safely.
    /// </summary>
    private static ExtractionResult ExtractWindowsRegistry(string text, int bytesInspected, bool truncated)
    {
        var sb = new StringBuilder(Math.Min(text.Length, 32768));
        var pspfComments = new StringBuilder();
        var rawLines = text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');

        // Rejoin backslash-continued lines (common for hex(2): and hex(7): values).
        var logicalLines = new List<string>(rawLines.Length);
        var current = new StringBuilder();
        var continuing = false;
        foreach (var raw in rawLines)
        {
            var trimmedEnd = raw.TrimEnd();
            if (continuing)
            {
                var part = trimmedEnd.TrimStart();
                if (part.EndsWith('\\'))
                {
                    current.Append(part[..^1]);
                }
                else
                {
                    current.Append(part);
                    logicalLines.Add(current.ToString());
                    current.Clear();
                    continuing = false;
                }
            }
            else if (trimmedEnd.EndsWith('\\') && (trimmedEnd.Contains("=hex", StringComparison.OrdinalIgnoreCase) || trimmedEnd.Contains("=\"", StringComparison.Ordinal)))
            {
                current.Append(trimmedEnd[..^1]);
                continuing = true;
            }
            else
            {
                logicalLines.Add(trimmedEnd);
            }
        }

        if (current.Length > 0) logicalLines.Add(current.ToString());

        foreach (var line in logicalLines)
        {
            if (truncated |= sb.Length >= MaxTotalExtractedTextChars) break;
            var trimmed = line.Trim();
            if (trimmed.Length == 0) continue;

            if (trimmed.StartsWith(';'))
            {
                var commentBody = trimmed.TrimStart(';').Trim();
                if (commentBody.Length > 0) pspfComments.AppendLine(commentBody);
                continue;
            }

            if (trimmed.StartsWith("Windows Registry Editor", StringComparison.OrdinalIgnoreCase) ||
                trimmed.Equals("REGEDIT4", StringComparison.OrdinalIgnoreCase) ||
                (trimmed.StartsWith('[') && trimmed.EndsWith(']')))
            {
                continue;
            }

            string rawKey;
            string rawVal;
            if (trimmed.StartsWith("@=", StringComparison.Ordinal))
            {
                rawKey = "Default";
                rawVal = trimmed[2..].Trim();
            }
            else if (trimmed.StartsWith('"'))
            {
                var closeQuote = -1;
                for (var i = 1; i < trimmed.Length; i++)
                {
                    if (trimmed[i] == '\\' && i + 1 < trimmed.Length) { i++; continue; }
                    if (trimmed[i] == '"') { closeQuote = i; break; }
                }

                if (closeQuote <= 1) continue;
                var eqIdx = trimmed.IndexOf('=', closeQuote + 1);
                if (eqIdx < 0) continue;
                rawKey = trimmed[1..closeQuote].Replace("\\\"", "\"", StringComparison.Ordinal).Replace("\\\\", "\\", StringComparison.Ordinal);
                rawVal = trimmed[(eqIdx + 1)..].Trim();
            }
            else
            {
                continue;
            }

            var normKey = NormalisePlistKey(rawKey);
            if (rawVal.Length >= 2 && rawVal[0] == '"' && rawVal[^1] == '"')
            {
                var unescaped = rawVal[1..^1]
                    .Replace("\\\"", "\"", StringComparison.Ordinal)
                    .Replace("\\\\", "\\", StringComparison.Ordinal)
                    .Replace('\r', ' ')
                    .Replace('\n', ' ')
                    .Trim();
                if (unescaped.Length > 0)
                {
                    sb.Append(normKey).Append('=').AppendLine(unescaped);
                }
            }
            else if (rawVal.StartsWith("hex(2):", StringComparison.OrdinalIgnoreCase) ||
                     rawVal.StartsWith("hex(7):", StringComparison.OrdinalIgnoreCase))
            {
                var hexBody = rawVal[7..];
                if (TryDecodeRegistryUtf16Hex(hexBody, out var decodedVal) && decodedVal.Length > 0)
                {
                    sb.Append(normKey).Append('=').AppendLine(decodedVal);
                }
            }
        }

        var segments = new List<ExtractedSegment>();
        var kvOut = sb.ToString();
        segments.Add(!string.IsNullOrWhiteSpace(kvOut)
            ? new ExtractedSegment("structured:kv", kvOut)
            : new ExtractedSegment("body", text));

        if (pspfComments.Length > 0)
        {
            segments.Add(new ExtractedSegment("kv:pspf-comments", pspfComments.ToString()));
        }

        return new ExtractionResult("reg", bytesInspected, truncated, segments, [], []);
    }

    private static bool TryDecodeRegistryUtf16Hex(string hexCsv, out string decoded)
    {
        decoded = string.Empty;
        if (string.IsNullOrWhiteSpace(hexCsv)) return false;

        var parts = hexCsv.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (parts.Length < 2 || parts.Length > 16384) return false;

        var bytes = new byte[parts.Length];
        for (var i = 0; i < parts.Length; i++)
        {
            if (parts[i].Length != 2 || !byte.TryParse(parts[i], System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture, out bytes[i]))
            {
                return false;
            }
        }

        var evenLen = bytes.Length - (bytes.Length % 2);
        if (evenLen < 2) return false;

        var rawText = Encoding.Unicode.GetString(bytes, 0, evenLen);
        var cleaned = rawText.Replace('\0', ' ').Replace('\r', ' ').Replace('\n', ' ').Trim();
        decoded = WhitespaceCollapseRegex().Replace(cleaned, " ");
        return decoded.Length > 0;
    }

    /// <summary>
    /// Extracts RFC 2849 LDAP Data Interchange Format (.ldif) directory exports into cell-isolated
    /// structured:kv lines, unfolding RFC 2849 continuation lines, preserving # PSPF comments, and
    /// safely base64-decoding double-colon (attr:: base64) attribute values such as userPassword::.
    /// </summary>
    private static ExtractionResult ExtractLdif(string text, int bytesInspected, bool truncated)
    {
        var sb = new StringBuilder(Math.Min(text.Length, 32768));
        var pspfComments = new StringBuilder();
        var rawLines = text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');

        // Unfold RFC 2849 single-space continuation lines.
        var unfolded = new List<string>(rawLines.Length);
        foreach (var raw in rawLines)
        {
            if (raw.Length > 1 && raw[0] == ' ' && unfolded.Count > 0 && !unfolded[^1].StartsWith('#'))
            {
                unfolded[^1] += raw[1..];
            }
            else
            {
                unfolded.Add(raw);
            }
        }

        foreach (var line in unfolded)
        {
            if (truncated |= sb.Length >= MaxTotalExtractedTextChars) break;
            var trimmed = line.Trim();
            if (trimmed.Length == 0) continue;

            if (trimmed.StartsWith('#'))
            {
                var commentBody = trimmed.TrimStart('#').Trim();
                if (commentBody.Length > 0) pspfComments.AppendLine(commentBody);
                continue;
            }

            var colonIdx = trimmed.IndexOf(':');
            if (colonIdx <= 0) continue;

            var rawAttr = trimmed[..colonIdx].Trim();
            if (rawAttr.Equals("version", StringComparison.OrdinalIgnoreCase) ||
                rawAttr.Equals("changetype", StringComparison.OrdinalIgnoreCase) ||
                rawAttr.Equals("objectClass", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var isBase64 = colonIdx + 1 < trimmed.Length && trimmed[colonIdx + 1] == ':';
            var rawVal = isBase64
                ? trimmed[(colonIdx + 2)..].Trim()
                : trimmed[(colonIdx + 1)..].Trim();

            if (string.IsNullOrWhiteSpace(rawVal)) continue;

            // Skip LDIF URL file-reference directives (attr:< file://...) for safety.
            if (!isBase64 && rawVal.StartsWith('<')) continue;

            var finalVal = rawVal;
            if (isBase64)
            {
                var compact = WhitespaceCollapseRegex().Replace(rawVal, string.Empty);
                if (TryDecodeK8sSecretBase64(compact, out var decoded))
                {
                    finalVal = decoded.Replace('\r', ' ').Replace('\n', ' ').Trim();
                }
            }

            var normKey = NormalisePlistKey(rawAttr);
            sb.Append(normKey).Append('=').AppendLine(finalVal);
        }

        var segments = new List<ExtractedSegment>();
        var kvOut = sb.ToString();
        segments.Add(!string.IsNullOrWhiteSpace(kvOut)
            ? new ExtractedSegment("structured:kv", kvOut)
            : new ExtractedSegment("body", text));

        if (pspfComments.Length > 0)
        {
            segments.Add(new ExtractedSegment("kv:pspf-comments", pspfComments.ToString()));
        }

        return new ExtractionResult("ldif", bytesInspected, truncated, segments, [], []);
    }

    /// <summary>
    /// Extracts VS Code / JetBrains REST Client (.http / .rest) files into cell-isolated
    /// structured:kv lines covering @variables, HTTP request headers, URL query parameters,
    /// and flattened JSON request bodies while preserving # / // PSPF comments.
    /// </summary>
    private static ExtractionResult ExtractHttpRequestFile(string text, int bytesInspected, bool truncated)
    {
        var kv = new StringBuilder(Math.Min(text.Length, 32768));
        var rawBody = new StringBuilder();
        var pspfComments = new StringBuilder();
        var bodyBuffer = new StringBuilder();
        var lines = text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');

        // States: 0 = preamble / between requests, 1 = headers, 2 = body
        var state = 0;

        void FlushBody()
        {
            if (bodyBuffer.Length == 0) return;
            var bodyStr = bodyBuffer.ToString().Trim();
            bodyBuffer.Clear();
            if (bodyStr.Length == 0) return;

            if ((bodyStr.StartsWith('{') && bodyStr.EndsWith('}')) ||
                (bodyStr.StartsWith('[') && bodyStr.EndsWith(']')))
            {
                try
                {
                    using var doc = JsonDocument.Parse(bodyStr);
                    FlattenJsonElement(doc.RootElement, string.Empty, kv);
                    return;
                }
                catch (JsonException)
                {
                    // Fall through to raw body capture if JSON is partial or uses {{vars}}
                }
            }

            rawBody.AppendLine(bodyStr);
        }

        foreach (var raw in lines)
        {
            if (truncated |= kv.Length + rawBody.Length >= MaxTotalExtractedTextChars) break;
            var trimmed = raw.Trim();

            if (trimmed.StartsWith("###", StringComparison.Ordinal))
            {
                FlushBody();
                state = 0;
                var title = trimmed.TrimStart('#').Trim();
                if (title.Length > 0) pspfComments.AppendLine(title);
                continue;
            }

            if (state == 2)
            {
                bodyBuffer.AppendLine(raw);
                continue;
            }

            if (trimmed.Length == 0)
            {
                if (state == 1) state = 2;
                continue;
            }

            if (trimmed.StartsWith('#') || trimmed.StartsWith("//", StringComparison.Ordinal))
            {
                var commentBody = trimmed.StartsWith('#')
                    ? trimmed.TrimStart('#').Trim()
                    : trimmed[2..].Trim();
                if (commentBody.Length > 0) pspfComments.AppendLine(commentBody);
                continue;
            }

            if (state == 0 && trimmed.StartsWith('@'))
            {
                var eq = trimmed.IndexOf('=');
                if (eq > 1)
                {
                    var varName = trimmed[1..eq].Trim();
                    var varVal = trimmed[(eq + 1)..].Trim();
                    if (varName.Length > 0 && varVal.Length > 0)
                    {
                        kv.Append(NormalisePlistKey(varName)).Append('=').AppendLine(varVal);
                    }
                }
                continue;
            }

            if (state == 0 && IsHttpRequestLine(trimmed))
            {
                state = 1;
                var qIdx = trimmed.IndexOf('?');
                if (qIdx > 0)
                {
                    var spAfterUrl = trimmed.IndexOf(' ', qIdx);
                    var qs = spAfterUrl > qIdx ? trimmed[(qIdx + 1)..spAfterUrl] : trimmed[(qIdx + 1)..];
                    foreach (var pair in qs.Split('&', StringSplitOptions.RemoveEmptyEntries))
                    {
                        var eq = pair.IndexOf('=');
                        if (eq <= 0 || eq >= pair.Length - 1) continue;
                        try
                        {
                            var qk = Uri.UnescapeDataString(pair[..eq].Replace('+', ' '));
                            var qv = Uri.UnescapeDataString(pair[(eq + 1)..].Replace('+', ' '));
                            if (!string.IsNullOrWhiteSpace(qk) && !string.IsNullOrWhiteSpace(qv))
                            {
                                kv.Append(NormalisePlistKey(qk)).Append('=').AppendLine(qv.Trim());
                            }
                        }
                        catch (UriFormatException)
                        {
                            // Skip malformed percent-encoding
                        }
                    }
                }
                continue;
            }

            if (state == 1)
            {
                var colon = trimmed.IndexOf(':');
                if (colon > 0 && colon < trimmed.Length - 1)
                {
                    var headerName = trimmed[..colon].Trim();
                    var headerVal = trimmed[(colon + 1)..].Trim();
                    if (headerName.Length > 0 && headerVal.Length > 0)
                    {
                        kv.Append(NormalisePlistKey(headerName)).Append('=').AppendLine(headerVal);
                    }
                }
            }
        }

        FlushBody();

        var segments = new List<ExtractedSegment>();
        var kvOut = kv.ToString();
        if (!string.IsNullOrWhiteSpace(kvOut))
        {
            segments.Add(new ExtractedSegment("structured:kv", kvOut));
        }

        var bodyOut = rawBody.ToString();
        if (!string.IsNullOrWhiteSpace(bodyOut))
        {
            segments.Add(new ExtractedSegment("http:body", bodyOut));
        }

        if (segments.Count == 0)
        {
            segments.Add(new ExtractedSegment("body", text));
        }

        if (pspfComments.Length > 0)
        {
            segments.Add(new ExtractedSegment("kv:pspf-comments", pspfComments.ToString()));
        }

        return new ExtractionResult("http", bytesInspected, truncated, segments, [], []);
    }

    private static bool IsHttpRequestLine(string trimmed)
    {
        ReadOnlySpan<string> methods = ["GET ", "POST ", "PUT ", "PATCH ", "DELETE ", "HEAD ", "OPTIONS ", "TRACE "];
        foreach (var m in methods)
        {
            if (trimmed.StartsWith(m, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    /// <summary>
    /// Extracts Linux systemd unit files (.service/.timer/.socket/.mount/.path) by unfolding
    /// backslash continuations, preserving # / ; PSPF comments, splitting single and multi-quoted
    /// Environment= directives into cell-isolated structured:kv lines, and isolating ExecStart*
    /// command lines so embedded DSNs and tokens classify without cross-variable bleed.
    /// </summary>
    private static ExtractionResult ExtractSystemdUnit(string text, int bytesInspected, bool truncated)
    {
        var kv = new StringBuilder(Math.Min(text.Length, 32768));
        var exec = new StringBuilder();
        var pspfComments = new StringBuilder();
        var rawLines = text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');

        // Unfold systemd trailing-backslash continuations.
        var logical = new List<string>(rawLines.Length);
        var current = new StringBuilder();
        var continuing = false;
        foreach (var raw in rawLines)
        {
            var trimmed = raw.Trim();
            if (!continuing && (trimmed.StartsWith('#') || trimmed.StartsWith(';')))
            {
                logical.Add(trimmed);
                continue;
            }

            var trimmedEnd = raw.TrimEnd();
            if (continuing)
            {
                var part = trimmedEnd.TrimStart();
                if (part.EndsWith('\\'))
                {
                    current.Append(' ').Append(part[..^1].TrimEnd());
                }
                else
                {
                    current.Append(' ').Append(part);
                    logical.Add(current.ToString());
                    current.Clear();
                    continuing = false;
                }
            }
            else if (trimmedEnd.EndsWith('\\'))
            {
                current.Append(trimmedEnd[..^1].TrimEnd());
                continuing = true;
            }
            else
            {
                logical.Add(trimmedEnd);
            }
        }
        if (current.Length > 0) logical.Add(current.ToString());

        foreach (var line in logical)
        {
            if (truncated |= kv.Length + exec.Length >= MaxTotalExtractedTextChars) break;
            var trimmed = line.Trim();
            if (trimmed.Length == 0) continue;

            if (trimmed.StartsWith('#') || trimmed.StartsWith(';'))
            {
                var body = trimmed.TrimStart('#', ';').Trim();
                if (body.Length > 0) pspfComments.AppendLine(body);
                continue;
            }

            if (trimmed.StartsWith('[') && trimmed.EndsWith(']')) continue;

            var eq = trimmed.IndexOf('=');
            if (eq <= 0 || eq >= trimmed.Length - 1) continue;

            var directive = trimmed[..eq].Trim();
            var val = trimmed[(eq + 1)..].Trim();
            if (val.Length == 0) continue;

            if (directive.Equals("Environment", StringComparison.OrdinalIgnoreCase))
            {
                foreach (var pair in ParseSystemdEnvironmentTokens(val))
                {
                    var peq = pair.IndexOf('=');
                    if (peq <= 0 || peq >= pair.Length - 1) continue;
                    var envKey = pair[..peq].Trim();
                    var envVal = pair[(peq + 1)..].Trim();
                    if (envKey.Length > 0 && envVal.Length > 0)
                    {
                        kv.Append(NormalisePlistKey(envKey)).Append('=').AppendLine(envVal);
                    }
                }
                continue;
            }

            if (directive.StartsWith("Exec", StringComparison.OrdinalIgnoreCase))
            {
                exec.Append(NormalisePlistKey(directive)).Append('=').AppendLine(val);
                continue;
            }

            kv.Append(NormalisePlistKey(directive)).Append('=').AppendLine(val);
        }

        var segments = new List<ExtractedSegment>();
        var kvOut = kv.ToString();
        if (!string.IsNullOrWhiteSpace(kvOut))
        {
            segments.Add(new ExtractedSegment("structured:kv", kvOut));
        }

        var execOut = exec.ToString();
        if (!string.IsNullOrWhiteSpace(execOut))
        {
            segments.Add(new ExtractedSegment("systemd:exec", execOut));
        }

        if (segments.Count == 0)
        {
            segments.Add(new ExtractedSegment("body", text));
        }

        if (pspfComments.Length > 0)
        {
            segments.Add(new ExtractedSegment("kv:pspf-comments", pspfComments.ToString()));
        }

        return new ExtractionResult("systemd", bytesInspected, truncated, segments, [], []);
    }

    private static List<string> ParseSystemdEnvironmentTokens(string raw)
    {
        var tokens = new List<string>();
        var sb = new StringBuilder();
        var inQuote = '\0';

        for (var i = 0; i < raw.Length; i++)
        {
            var ch = raw[i];
            if (inQuote != '\0')
            {
                if (ch == '\\' && i + 1 < raw.Length)
                {
                    sb.Append(raw[++i]);
                    continue;
                }
                if (ch == inQuote)
                {
                    inQuote = '\0';
                    continue;
                }
                sb.Append(ch);
            }
            else if (ch is '"' or '\'')
            {
                inQuote = ch;
            }
            else if (char.IsWhiteSpace(ch))
            {
                if (sb.Length > 0)
                {
                    tokens.Add(sb.ToString());
                    sb.Clear();
                }
            }
            else
            {
                sb.Append(ch);
            }
        }

        if (sb.Length > 0) tokens.Add(sb.ToString());
        return tokens;
    }

    private static ExtractionResult ExtractDockerfile(string text, int bytesInspected, bool truncated)
    {
        var kv = new StringBuilder(Math.Min(text.Length, 32768));
        var run = new StringBuilder(Math.Min(text.Length, 32768));
        var pspfComments = new StringBuilder();

        // Unfold trailing backslash continuations while capturing comments for PSPF detection
        var logicalLines = new List<string>();
        var current = new StringBuilder();
        using (var reader = new StringReader(text))
        {
            string? rawLine;
            while ((rawLine = reader.ReadLine()) is not null)
            {
                var trimmedStart = rawLine.TrimStart();
                if (trimmedStart.StartsWith('#'))
                {
                    pspfComments.AppendLine(trimmedStart.TrimStart('#').Trim());
                    continue;
                }

                var trimmedEnd = rawLine.TrimEnd();
                if (trimmedEnd.EndsWith('\\'))
                {
                    current.Append(trimmedEnd[..^1]).Append(' ');
                }
                else
                {
                    if (current.Length > 0)
                    {
                        current.Append(trimmedEnd);
                        logicalLines.Add(current.ToString());
                        current.Clear();
                    }
                    else if (!string.IsNullOrWhiteSpace(trimmedEnd))
                    {
                        logicalLines.Add(trimmedEnd);
                    }
                }
            }
        }
        if (current.Length > 0) logicalLines.Add(current.ToString());

        foreach (var line in logicalLines)
        {
            var trimmed = line.Trim();
            if (trimmed.Length == 0) continue;

            var spIdx = trimmed.IndexOfAny([' ', '\t']);
            if (spIdx <= 0) continue;

            var instr = trimmed[..spIdx].ToUpperInvariant();
            var rest = trimmed[(spIdx + 1)..].Trim();
            if (rest.Length == 0) continue;

            if (instr is "ENV" or "ARG" or "LABEL")
            {
                if (rest.Contains('='))
                {
                    foreach (var pair in ParseSystemdEnvironmentTokens(rest))
                    {
                        var eqIdx = pair.IndexOf('=');
                        if (eqIdx <= 0) continue;
                        var k = pair[..eqIdx].Trim();
                        var v = pair[(eqIdx + 1)..].Trim();
                        if (!string.IsNullOrWhiteSpace(k) && !string.IsNullOrWhiteSpace(v))
                        {
                            kv.Append(NormalisePlistKey(k)).Append('=').AppendLine(v);
                        }
                    }
                }
                else if (instr == "ENV")
                {
                    var valIdx = rest.IndexOfAny([' ', '\t']);
                    if (valIdx > 0)
                    {
                        var k = rest[..valIdx].Trim();
                        var v = rest[(valIdx + 1)..].Trim().Trim('"', '\'');
                        if (!string.IsNullOrWhiteSpace(k) && !string.IsNullOrWhiteSpace(v))
                        {
                            kv.Append(NormalisePlistKey(k)).Append('=').AppendLine(v);
                        }
                    }
                }
                continue;
            }

            if (instr == "RUN")
            {
                run.AppendLine(rest);
            }
        }

        var segments = new List<ExtractedSegment>();
        var kvOut = kv.ToString();
        if (!string.IsNullOrWhiteSpace(kvOut))
        {
            segments.Add(new ExtractedSegment("structured:kv", kvOut));
        }

        var runOut = run.ToString();
        if (!string.IsNullOrWhiteSpace(runOut))
        {
            segments.Add(new ExtractedSegment("dockerfile:run", runOut));
        }

        if (segments.Count == 0)
        {
            segments.Add(new ExtractedSegment("body", text));
        }

        if (pspfComments.Length > 0)
        {
            segments.Add(new ExtractedSegment("kv:pspf-comments", pspfComments.ToString()));
        }

        return new ExtractionResult("dockerfile", bytesInspected, truncated, segments, [], []);
    }

    private static ExtractionResult ExtractGitOrSshConfig(string text, bool isSsh, int bytesInspected, bool truncated)
    {
        var kv = new StringBuilder(Math.Min(text.Length, 32768));
        var aux = new StringBuilder(Math.Min(text.Length, 16384));
        var pspfComments = new StringBuilder();

        using var reader = new StringReader(text);
        string? rawLine;
        while ((rawLine = reader.ReadLine()) is not null)
        {
            var trimmed = rawLine.Trim();
            if (trimmed.Length == 0) continue;

            if (trimmed.StartsWith('#') || (!isSsh && trimmed.StartsWith(';')))
            {
                pspfComments.AppendLine(trimmed.TrimStart('#', ';').Trim());
                continue;
            }

            if (!isSsh)
            {
                if (trimmed.StartsWith('[') && trimmed.EndsWith(']'))
                {
                    var inner = trimmed[1..^1].Trim();
                    var firstQuote = inner.IndexOf('"');
                    var lastQuote = inner.LastIndexOf('"');
                    if (firstQuote > 0 && lastQuote > firstQuote)
                    {
                        var section = inner[..firstQuote].Trim();
                        var sub = inner[(firstQuote + 1)..lastQuote].Trim();
                        if (!string.IsNullOrWhiteSpace(sub))
                        {
                            aux.Append(NormalisePlistKey(section)).Append('=').AppendLine(sub);
                        }
                    }
                    continue;
                }

                var eqIdx = trimmed.IndexOf('=');
                if (eqIdx > 0)
                {
                    var k = trimmed[..eqIdx].Trim();
                    var v = trimmed[(eqIdx + 1)..].Trim().Trim('"', '\'');
                    if (!string.IsNullOrWhiteSpace(k) && !string.IsNullOrWhiteSpace(v))
                    {
                        kv.Append(NormalisePlistKey(k)).Append('=').AppendLine(v);
                    }
                }
            }
            else
            {
                var sepIdx = trimmed.IndexOfAny([' ', '\t', '=']);
                if (sepIdx <= 0) continue;
                var directive = trimmed[..sepIdx].Trim();
                var val = trimmed[(sepIdx + 1)..].Trim().TrimStart('=').Trim();
                if (string.IsNullOrWhiteSpace(val)) continue;

                if (directive.Equals("SetEnv", StringComparison.OrdinalIgnoreCase))
                {
                    foreach (var pair in ParseSystemdEnvironmentTokens(val))
                    {
                        var eqIdx = pair.IndexOf('=');
                        if (eqIdx <= 0) continue;
                        var ek = pair[..eqIdx].Trim();
                        var ev = pair[(eqIdx + 1)..].Trim();
                        if (!string.IsNullOrWhiteSpace(ek) && !string.IsNullOrWhiteSpace(ev))
                        {
                            kv.Append(NormalisePlistKey(ek)).Append('=').AppendLine(ev);
                        }
                    }
                }
                else if (directive.Equals("ProxyCommand", StringComparison.OrdinalIgnoreCase) ||
                         directive.Equals("LocalCommand", StringComparison.OrdinalIgnoreCase))
                {
                    aux.Append(NormalisePlistKey(directive)).Append('=').AppendLine(val);
                }
                else
                {
                    kv.Append(NormalisePlistKey(directive)).Append('=').AppendLine(val);
                }
            }
        }

        var segments = new List<ExtractedSegment>();
        var kvOut = kv.ToString();
        if (!string.IsNullOrWhiteSpace(kvOut))
        {
            segments.Add(new ExtractedSegment("structured:kv", kvOut));
        }

        var auxOut = aux.ToString();
        if (!string.IsNullOrWhiteSpace(auxOut))
        {
            segments.Add(new ExtractedSegment(isSsh ? "ssh:command" : "gitconfig:url", auxOut));
        }

        if (segments.Count == 0)
        {
            segments.Add(new ExtractedSegment("body", text));
        }

        if (pspfComments.Length > 0)
        {
            segments.Add(new ExtractedSegment("kv:pspf-comments", pspfComments.ToString()));
        }

        return new ExtractionResult(isSsh ? "sshconfig" : "gitconfig", bytesInspected, truncated, segments, [], []);
    }

    private static ExtractionResult ExtractCrontab(string text, int bytesInspected, bool truncated)
    {
        var kv = new StringBuilder(Math.Min(text.Length, 32768));
        var cmds = new StringBuilder(Math.Min(text.Length, 32768));
        var pspfComments = new StringBuilder();

        using var reader = new StringReader(text);
        string? rawLine;
        while ((rawLine = reader.ReadLine()) is not null)
        {
            var trimmed = rawLine.Trim();
            if (trimmed.Length == 0) continue;

            if (trimmed.StartsWith('#'))
            {
                pspfComments.AppendLine(trimmed.TrimStart('#').Trim());
                continue;
            }

            if (trimmed.StartsWith('@'))
            {
                var sp = trimmed.IndexOfAny([' ', '\t']);
                if (sp > 0)
                {
                    var cmd = trimmed[(sp + 1)..].Trim();
                    if (!string.IsNullOrWhiteSpace(cmd)) cmds.AppendLine(cmd);
                }
                continue;
            }

            // Environment variable assignment: KEY=VALUE (key contains no whitespace)
            var eqIdx = trimmed.IndexOf('=');
            var firstWs = trimmed.IndexOfAny([' ', '\t']);
            if (eqIdx > 0 && (firstWs < 0 || eqIdx < firstWs))
            {
                var k = trimmed[..eqIdx].Trim();
                var v = trimmed[(eqIdx + 1)..].Trim().Trim('"', '\'');
                if (!string.IsNullOrWhiteSpace(k) && !string.IsNullOrWhiteSpace(v))
                {
                    kv.Append(NormalisePlistKey(k)).Append('=').AppendLine(v);
                }
                continue;
            }

            // Standard 5-field cron schedule: min hour dom month dow command...
            var pos = 0;
            var fields = 0;
            while (fields < 5 && pos < trimmed.Length)
            {
                while (pos < trimmed.Length && char.IsWhiteSpace(trimmed[pos])) pos++;
                var start = pos;
                while (pos < trimmed.Length && !char.IsWhiteSpace(trimmed[pos])) pos++;
                if (pos > start) fields++;
            }

            if (fields == 5 && pos < trimmed.Length)
            {
                var cmd = trimmed[pos..].Trim();
                if (!string.IsNullOrWhiteSpace(cmd)) cmds.AppendLine(cmd);
            }
            else
            {
                cmds.AppendLine(trimmed);
            }
        }

        var segments = new List<ExtractedSegment>();
        var kvOut = kv.ToString();
        if (!string.IsNullOrWhiteSpace(kvOut))
        {
            segments.Add(new ExtractedSegment("structured:kv", kvOut));
        }

        var cmdsOut = cmds.ToString();
        if (!string.IsNullOrWhiteSpace(cmdsOut))
        {
            segments.Add(new ExtractedSegment("cron:command", cmdsOut));
        }

        if (segments.Count == 0)
        {
            segments.Add(new ExtractedSegment("body", text));
        }

        if (pspfComments.Length > 0)
        {
            segments.Add(new ExtractedSegment("kv:pspf-comments", pspfComments.ToString()));
        }

        return new ExtractionResult("crontab", bytesInspected, truncated, segments, [], []);
    }

    private static ExtractionResult ExtractWebServerConfig(string text, bool isApache, int bytesInspected, bool truncated)
    {
        var kv = new StringBuilder(Math.Min(text.Length, 32768));
        var upstreams = new StringBuilder(Math.Min(text.Length, 16384));
        var pspfComments = new StringBuilder();

        using var reader = new StringReader(text);
        string? rawLine;
        while ((rawLine = reader.ReadLine()) is not null)
        {
            var trimmed = rawLine.Trim();
            if (trimmed.Length == 0 || trimmed is "{" or "}") continue;

            if (trimmed.StartsWith('#'))
            {
                pspfComments.AppendLine(trimmed.TrimStart('#').Trim());
                continue;
            }

            // Strip trailing semicolon and optional inline brace
            var stmt = trimmed.TrimEnd(';', '{', ' ', '\t');
            if (stmt.Length == 0) continue;

            var tokens = ParseSystemdEnvironmentTokens(stmt);
            if (tokens.Count < 2) continue;

            var directive = tokens[0];
            if (directive.Equals("proxy_set_header", StringComparison.OrdinalIgnoreCase) ||
                directive.Equals("add_header", StringComparison.OrdinalIgnoreCase) ||
                directive.Equals("fastcgi_param", StringComparison.OrdinalIgnoreCase) ||
                directive.Equals("uwsgi_param", StringComparison.OrdinalIgnoreCase) ||
                directive.Equals("SetEnv", StringComparison.OrdinalIgnoreCase))
            {
                if (tokens.Count >= 3)
                {
                    var key = tokens[1];
                    var val = string.Join(' ', tokens.Skip(2)).Trim('"', '\'');
                    if (!string.IsNullOrWhiteSpace(key) && !string.IsNullOrWhiteSpace(val))
                    {
                        kv.Append(NormalisePlistKey(key)).Append('=').AppendLine(val);
                    }
                }
            }
            else if (directive.Equals("set", StringComparison.OrdinalIgnoreCase) && tokens.Count >= 3)
            {
                var key = tokens[1].TrimStart('$');
                var val = string.Join(' ', tokens.Skip(2)).Trim('"', '\'');
                if (!string.IsNullOrWhiteSpace(key) && !string.IsNullOrWhiteSpace(val))
                {
                    kv.Append(NormalisePlistKey(key)).Append('=').AppendLine(val);
                }
            }
            else if ((directive.Equals("RequestHeader", StringComparison.OrdinalIgnoreCase) ||
                      directive.Equals("Header", StringComparison.OrdinalIgnoreCase)) &&
                     tokens.Count >= 4 &&
                     (tokens[1].Equals("set", StringComparison.OrdinalIgnoreCase) ||
                      tokens[1].Equals("add", StringComparison.OrdinalIgnoreCase) ||
                      tokens[1].Equals("append", StringComparison.OrdinalIgnoreCase)))
            {
                var key = tokens[2];
                var val = string.Join(' ', tokens.Skip(3)).Trim('"', '\'');
                if (!string.IsNullOrWhiteSpace(key) && !string.IsNullOrWhiteSpace(val))
                {
                    kv.Append(NormalisePlistKey(key)).Append('=').AppendLine(val);
                }
            }
            else if (directive.Equals("proxy_pass", StringComparison.OrdinalIgnoreCase) ||
                     directive.Equals("fastcgi_pass", StringComparison.OrdinalIgnoreCase) ||
                     directive.Equals("ProxyPass", StringComparison.OrdinalIgnoreCase) ||
                     directive.Equals("ProxyPassReverse", StringComparison.OrdinalIgnoreCase) ||
                     directive.Equals("RewriteRule", StringComparison.OrdinalIgnoreCase))
            {
                var lineVal = string.Join(' ', tokens.Skip(1));
                if (!string.IsNullOrWhiteSpace(lineVal))
                {
                    upstreams.AppendLine(lineVal);
                }
            }
        }

        var segments = new List<ExtractedSegment>();
        var kvOut = kv.ToString();
        if (!string.IsNullOrWhiteSpace(kvOut))
        {
            segments.Add(new ExtractedSegment("structured:kv", kvOut));
        }

        var upstreamOut = upstreams.ToString();
        if (!string.IsNullOrWhiteSpace(upstreamOut))
        {
            segments.Add(new ExtractedSegment("webserver:upstream", upstreamOut));
        }

        if (segments.Count == 0)
        {
            segments.Add(new ExtractedSegment("body", text));
        }

        if (pspfComments.Length > 0)
        {
            segments.Add(new ExtractedSegment("kv:pspf-comments", pspfComments.ToString()));
        }

        return new ExtractionResult(isApache ? "apache" : "nginx", bytesInspected, truncated, segments, [], []);
    }

    [GeneratedRegex(@"\s+", RegexOptions.CultureInvariant)]
    private static partial Regex WhitespaceCollapseRegex();

    [GeneratedRegex(@"<x:xmpmeta[\s\S]*?</x:xmpmeta>", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PdfXmpRegex();

    [GeneratedRegex(@"\(((?:\\.|[^\\()]){2,512})\)", RegexOptions.CultureInvariant)]
    private static partial Regex PdfLiteralStringRegex();

    [GeneratedRegex(
        @"(?<=^|\s)(?<key>[A-Za-z][A-Za-z0-9_.\-]{1,48})=(?:""(?<qval>(?:\\.|[^""\\]){1,512})""|(?<uval>[^\s]{1,512}))",
        RegexOptions.CultureInvariant)]
    private static partial Regex LogfmtPairRegex();

    [GeneratedRegex(
        @"\?(?<qs>[A-Za-z0-9_.\-%+]+=[^\s""'<>]{1,1024})",
        RegexOptions.CultureInvariant)]
    private static partial Regex UrlQueryStringRegex();

    [GeneratedRegex(
        @"\b(?<name>[A-Za-z][A-Za-z0-9_\-]{1,48})\s*=\s*""(?<val>[^""\r\n]{4,1024})""",
        RegexOptions.CultureInvariant)]
    private static partial Regex XmlAttrFallbackRegex();

    [GeneratedRegex(
        @"^(<\?xml\s+[^>]*?\bversion\s*=\s*['""])1\.1(['""])",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Xml11PrologRegex();
}
