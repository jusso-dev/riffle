using System.Text;
using Riffle.Core.Models;

namespace Riffle.Classifiers;

public sealed record StreamClassifyOptions(
    int ChunkBytes = 64 * 1024,
    int OverlapBytes = 2048,
    int MaxTotalBytes = 4 * 1024 * 1024,
    int MaxHitsPerRule = 50,
    IReadOnlyList<CustomClassifierRule>? CustomRules = null);

/// <summary>
/// Bounded-memory sliding-window streaming classifier for large text, CSV, and log streams.
/// Automatically preserves CSV column headers across chunk boundaries and deduplicates hits
/// that fall inside the sliding overlap window.
/// </summary>
public static class StreamClassifier
{
    public static async Task<ClassificationResult> ClassifyStreamAsync(
        Stream stream,
        string filename,
        string? mimeType = null,
        StreamClassifyOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        var opts = options ?? new StreamClassifyOptions();
        var ext = Path.GetExtension(filename).ToLowerInvariant();

        // Structured archive/document formats (OOXML, ZIP, PDF) must be inspected as a single bounded buffer
        if (ext is ".docx" or ".xlsx" or ".pptx" or ".pdf" or ".zip")
        {
            using var ms = new MemoryStream();
            var buf = new byte[16 * 1024];
            var total = 0;
            int read;
            while ((read = await stream.ReadAsync(buf.AsMemory(0, Math.Min(buf.Length, opts.MaxTotalBytes - total)), cancellationToken)) > 0)
            {
                ms.Write(buf, 0, read);
                total += read;
                if (total >= opts.MaxTotalBytes) break;
            }

            return AustralianClassifierEngine.ClassifyBuffer(
                ms.ToArray(),
                filename,
                mimeType,
                new ClassifyOptions(MaxBytes: opts.MaxTotalBytes, MaxHitsPerRule: opts.MaxHitsPerRule, CustomRules: opts.CustomRules));
        }

        var isCsv = ext is ".csv" or ".tsv" ||
                    string.Equals(mimeType, "text/csv", StringComparison.OrdinalIgnoreCase);

        var chunkSize = Math.Max(4096, opts.ChunkBytes);
        var overlap = Math.Clamp(opts.OverlapBytes, 256, chunkSize / 2);

        var readBuffer = new byte[chunkSize];
        var carryTail = Array.Empty<byte>();
        string? csvHeaderLine = null;

        var totalRead = 0;
        var totalTextLen = 0;
        var truncated = false;
        var format = "text";

        var mergedHits = new List<ClassifierHit>();
        var seenHitKeys = new HashSet<string>(StringComparer.Ordinal);
        var levelsDetected = new HashSet<string>(StringComparer.Ordinal);
        var caveatsDetected = new HashSet<string>(StringComparer.Ordinal);
        var mipLabels = new List<MipLabelInfo>();
        var warnings = new List<string>();
        var chunkIndex = 0;

        while (true)
        {
            var allowed = Math.Min(readBuffer.Length, opts.MaxTotalBytes - totalRead);
            if (allowed <= 0)
            {
                // Check if stream still has unread data
                var probe = new byte[1];
                if (await stream.ReadAsync(probe.AsMemory(0, 1), cancellationToken) > 0)
                {
                    truncated = true;
                }

                break;
            }

            var bytesRead = await ReadFullChunkAsync(stream, readBuffer.AsMemory(0, allowed), cancellationToken);
            if (bytesRead == 0) break;

            totalRead += bytesRead;

            // Combine carry-over tail + newly read bytes
            byte[] windowBytes;
            if (chunkIndex == 0)
            {
                windowBytes = readBuffer[..bytesRead];
                if (isCsv)
                {
                    var preview = Encoding.UTF8.GetString(windowBytes);
                    var nl = preview.IndexOf('\n');
                    if (nl > 0)
                    {
                        var firstLine = preview[..nl].TrimEnd('\r');
                        if (firstLine.Contains(ext == ".tsv" ? '\t' : ','))
                        {
                            csvHeaderLine = firstLine + "\n";
                        }
                    }
                }
            }
            else if (isCsv && csvHeaderLine is not null)
            {
                var headerBytes = Encoding.UTF8.GetBytes(csvHeaderLine);
                windowBytes = new byte[headerBytes.Length + carryTail.Length + bytesRead];
                Buffer.BlockCopy(headerBytes, 0, windowBytes, 0, headerBytes.Length);
                Buffer.BlockCopy(carryTail, 0, windowBytes, headerBytes.Length, carryTail.Length);
                Buffer.BlockCopy(readBuffer, 0, windowBytes, headerBytes.Length + carryTail.Length, bytesRead);
            }
            else
            {
                windowBytes = new byte[carryTail.Length + bytesRead];
                Buffer.BlockCopy(carryTail, 0, windowBytes, 0, carryTail.Length);
                Buffer.BlockCopy(readBuffer, 0, windowBytes, carryTail.Length, bytesRead);
            }

            var chunkResult = AustralianClassifierEngine.ClassifyBuffer(
                windowBytes,
                filename,
                mimeType,
                new ClassifyOptions(MaxBytes: windowBytes.Length + 64, MaxHitsPerRule: opts.MaxHitsPerRule, CustomRules: opts.CustomRules));

            if (chunkIndex == 0)
            {
                format = chunkResult.FormatInspected;
                if (format.StartsWith("binary-skipped:", StringComparison.Ordinal))
                {
                    return chunkResult;
                }
            }

            totalTextLen += chunkResult.TextLength;
            foreach (var w in chunkResult.Warnings)
            {
                if (!warnings.Contains(w, StringComparer.Ordinal)) warnings.Add(w);
            }

            foreach (var l in chunkResult.Pspf.LevelsDetected) levelsDetected.Add(l);
            foreach (var c in chunkResult.Pspf.Caveats) caveatsDetected.Add(c);
            foreach (var m in chunkResult.Pspf.MipLabels) mipLabels.Add(m);

            foreach (var hit in chunkResult.Hits)
            {
                // Deduplicate hits seen across the overlap boundary
                var dedupeKey = $"{hit.RuleId}:{hit.ValueFingerprint}:{hit.SourceSegment}";
                if (seenHitKeys.Add(dedupeKey))
                {
                    mergedHits.Add(hit);
                }
            }

            // Prepare carry-over tail for next chunk boundary
            if (bytesRead >= overlap)
            {
                carryTail = readBuffer[(bytesRead - overlap)..bytesRead];
            }
            else
            {
                carryTail = readBuffer[..bytesRead];
            }

            chunkIndex++;
        }

        string? highestLevel = null;
        var highestRank = 0;
        foreach (var level in levelsDetected)
        {
            var r = PspfLevels.Rank(level);
            if (r > highestRank)
            {
                highestRank = r;
                highestLevel = level;
            }
        }

        var pspf = new PspfMarkingSummary(
            HighestLevel: highestLevel,
            HighestRank: highestRank,
            LevelsDetected: levelsDetected.OrderByDescending(PspfLevels.Rank).ToList(),
            Caveats: caveatsDetected.OrderBy(static c => c, StringComparer.Ordinal).ToList(),
            MipLabels: mipLabels);

        return AustralianClassifierEngine.BuildResult(
            format,
            totalRead,
            totalTextLen,
            truncated,
            mergedHits,
            mergedHits.DistinctBy(static h => (h.RuleId, h.ValueFingerprint)).CountBy(static h => h.RuleId, StringComparer.Ordinal).ToDictionary(StringComparer.Ordinal),
            pspf,
            warnings);
    }

    private static async Task<int> ReadFullChunkAsync(Stream stream, Memory<byte> destination, CancellationToken ct)
    {
        var total = 0;
        while (total < destination.Length)
        {
            var read = await stream.ReadAsync(destination[total..], ct);
            if (read == 0) break;
            total += read;
        }

        return total;
    }
}
