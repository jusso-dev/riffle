using System.Text.RegularExpressions;
using System.Xml.Linq;
using Riffle.Core.Models;
using Riffle.Core.Security;

namespace Riffle.Classifiers;

public sealed record PspfDetectionOutput(
    PspfMarkingSummary Summary,
    IReadOnlyList<ClassifierHit> Hits);

/// <summary>
/// Detects Australian Government Protective Security Policy Framework (PSPF) markings,
/// AGSVA email/document headers (SEC=, CAVEAT=, ACCESS=), caveats/DLMs, and
/// Microsoft Purview Information Protection (MIP) XML labels.
/// </summary>
public static partial class PspfDetector
{
    private static readonly string[] KnownCaveats =
    [
        "AUSTEO",
        "AGAO",
        "CABINET",
        "NATIONAL CABINET",
        "LEGAL PRIVILEGE",
        "PERSONAL PRIVACY",
        "LEGISLATIVE SECRECY",
        "COMMERCIAL-IN-CONFIDENCE",
        "FOR OFFICIAL USE ONLY",
        "FOUO",
        "EYES ONLY",
        "REL FVEY",
        "FIVE EYES",
        "ORIGINATOR CONTROLLED",
        "ORCON",
        "SENSITIVE: LEGAL",
        "SENSITIVE: PERSONAL",
        "SENSITIVE: CABINET",
        "NV1",
        "NV2",
        "PV",
    ];

    public static PspfDetectionOutput Detect(
        IReadOnlyList<ExtractedSegment> segments,
        IReadOnlyList<MipLabelInfo>? mipLabels = null,
        string? filename = null,
        IReadOnlyDictionary<string, string>? purviewLabelPspfMap = null)
    {
        var hits = new List<ClassifierHit>();
        var levelsDetected = new HashSet<string>(StringComparer.Ordinal);
        var caveatsDetected = new HashSet<string>(StringComparer.Ordinal);
        var collectedMip = new List<MipLabelInfo>(mipLabels ?? []);

        // 0. Check uppercase PSPF prefix in filename (e.g. PROTECTED-Cabinet-Brief.docx, never lowercase prose filenames)
        if (!string.IsNullOrWhiteSpace(filename))
        {
            var baseName = Path.GetFileNameWithoutExtension(filename);
            var fnMatch = FilenamePspfPrefixRegex().Match(baseName);
            if (fnMatch.Success)
            {
                var mapped = MapTextToPspfLevel(fnMatch.Groups["level"].Value);
                if (mapped is not null && mapped != PspfLevels.Official)
                {
                    var fnCaveats = ExtractCaveats(baseName.Replace('_', ' ').Replace('-', ' '));
                    levelsDetected.Add(mapped);
                    foreach (var c in fnCaveats) caveatsDetected.Add(c);

                    var display = fnCaveats.Count > 0
                        ? $"{mapped} // {string.Join(" // ", fnCaveats)}"
                        : mapped;

                    hits.Add(new ClassifierHit(
                        RuleId: ClassifierRuleIds.PspfMarking,
                        RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.PspfMarking),
                        Category: "pspf",
                        Severity: PspfLevels.Severity(mapped),
                        Confidence: "medium",
                        MaskedValue: display,
                        ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.PspfMarking, $"filename:{display}"),
                        ChecksumVerified: false,
                        ContextMatched: true,
                        Jurisdiction: "AU-COMMONWEALTH",
                        SourceSegment: "filename",
                        OffsetStart: 0,
                        OffsetEnd: 0,
                        PspfLevel: mapped,
                        Caveats: fnCaveats.OrderBy(static c => c, StringComparer.Ordinal).ToList()));
                }
            }
        }

        // 1. Map any extracted Microsoft Purview MIP labels to PSPF levels (honouring tenant custom GUID/name overrides)
        for (var i = 0; i < collectedMip.Count; i++)
        {
            var mip = collectedMip[i];
            if (!mip.Enabled) continue;

            var customMapped = ResolveCustomPurviewLabel(mip.Guid, purviewLabelPspfMap)
                ?? ResolveCustomPurviewLabel(mip.Name, purviewLabelPspfMap);
            var mapped = customMapped ?? mip.MappedLevel ?? MapTextToPspfLevel(mip.Name);
            if (mapped is null) continue;

            if (!string.Equals(mip.MappedLevel, mapped, StringComparison.Ordinal))
            {
                mip = mip with { MappedLevel = mapped };
                collectedMip[i] = mip;
            }

            levelsDetected.Add(mapped);
            var labelText = string.IsNullOrWhiteSpace(mip.Name)
                ? $"{mapped} (MIP GUID: {mip.Guid})"
                : $"{mapped} (MIP: {mip.Name})";
            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.PspfMarking,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.PspfMarking),
                Category: "pspf",
                Severity: PspfLevels.Severity(mapped),
                Confidence: "high",
                MaskedValue: labelText,
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.PspfMarking, $"{mapped}:{mip.Guid}"),
                ChecksumVerified: false,
                ContextMatched: true,
                Jurisdiction: "AU-COMMONWEALTH",
                SourceSegment: mip.Source,
                OffsetStart: 0,
                OffsetEnd: 0,
                PspfLevel: mapped,
                Caveats: []));
        }

        // 2. Scan extracted text segments for AGSVA headers and PSPF banners/markings
        foreach (var segment in segments)
        {
            var text = segment.Text;
            if (string.IsNullOrWhiteSpace(text)) continue;

            // 2a. AGSVA email/document header format: parses ALL CAVEAT= and ACCESS= tokens on the line
            foreach (Match m in AgsvaSecRegex().Matches(text))
            {
                var secRaw = m.Groups["sec"].Value;
                var mapped = MapTextToPspfLevel(secRaw);
                if (mapped is null) continue;

                var headerLine = GetLine(text, m.Index, m.Length);
                var localCaveats = ExtractCaveats(headerLine);

                foreach (Match cavMatch in AgsvaCaveatOrAccessRegex().Matches(headerLine))
                {
                    var normCaveat = NormaliseAgsvaCaveat(cavMatch.Groups["val"].Value);
                    if (!string.IsNullOrWhiteSpace(normCaveat))
                    {
                        localCaveats.Add(normCaveat);
                    }
                }

                levelsDetected.Add(mapped);
                foreach (var c in localCaveats) caveatsDetected.Add(c);

                var display = localCaveats.Count > 0
                    ? $"{mapped} // {string.Join(" // ", localCaveats.OrderBy(static c => c, StringComparer.Ordinal))}"
                    : mapped;

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.PspfMarking,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.PspfMarking),
                    Category: "pspf",
                    Severity: PspfLevels.Severity(mapped),
                    Confidence: "high",
                    MaskedValue: display,
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.PspfMarking, display),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: "AU-COMMONWEALTH",
                    SourceSegment: segment.Source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length,
                    PspfLevel: mapped,
                    Caveats: localCaveats.OrderBy(static c => c, StringComparer.Ordinal).ToList()));
            }

            // 2b. Explicit PSPF marking banners and labelled classification lines
            foreach (Match m in PspfMarkingRegex().Matches(text))
            {
                var rawLevel = m.Groups["level"].Value;
                var mapped = MapTextToPspfLevel(rawLevel);
                if (mapped is null) continue;

                var hasPrefixLabel = m.Groups["prefix"].Success && !string.IsNullOrWhiteSpace(m.Groups["prefix"].Value);
                var hasSlashCaveat = m.Groups["tail"].Success && m.Groups["tail"].Value.Contains("//", StringComparison.Ordinal);

                if (IsLikelyCodeOrProseFalsePositive(text, m.Index, m.Length, rawLevel, mapped, hasPrefixLabel, hasSlashCaveat))
                {
                    continue;
                }

                var localCaveats = ExtractCaveats(m.Value);
                if (m.Groups["tail"].Success)
                {
                    foreach (var part in m.Groups["tail"].Value.Split("//", StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                    {
                        var upper = part.ToUpperInvariant();
                        if (upper.StartsWith("REL TO ", StringComparison.Ordinal) ||
                            upper.StartsWith("RELEASABLE TO ", StringComparison.Ordinal))
                        {
                            localCaveats.Add(upper);
                        }
                    }
                }

                levelsDetected.Add(mapped);
                foreach (var c in localCaveats) caveatsDetected.Add(c);

                var display = localCaveats.Count > 0
                    ? $"{mapped} // {string.Join(" // ", localCaveats)}"
                    : mapped;

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.PspfMarking,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.PspfMarking),
                    Category: "pspf",
                    Severity: PspfLevels.Severity(mapped),
                    Confidence: hasPrefixLabel || hasSlashCaveat || mapped != PspfLevels.Official ? "high" : "medium",
                    MaskedValue: display,
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.PspfMarking, display),
                    ChecksumVerified: false,
                    ContextMatched: hasPrefixLabel || hasSlashCaveat || IsBannerLine(text, m.Index, m.Length),
                    Jurisdiction: "AU-COMMONWEALTH",
                    SourceSegment: segment.Source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length,
                    PspfLevel: mapped,
                    Caveats: localCaveats.OrderBy(static c => c, StringComparer.Ordinal).ToList()));
            }
        }

        // Deduplicate overlapping PSPF hits per segment/offset
        var deduped = DeduplicatePspfHits(hits);
        string? highestLevel = null;
        var highestRank = 0;
        foreach (var level in levelsDetected)
        {
            var rank = PspfLevels.Rank(level);
            if (rank > highestRank)
            {
                highestRank = rank;
                highestLevel = level;
            }
        }

        var orderedLevels = levelsDetected
            .OrderByDescending(PspfLevels.Rank)
            .ToList();

        var summary = new PspfMarkingSummary(
            HighestLevel: highestLevel,
            HighestRank: highestRank,
            LevelsDetected: orderedLevels,
            Caveats: caveatsDetected.OrderBy(static c => c, StringComparer.Ordinal).ToList(),
            MipLabels: collectedMip);

        return new PspfDetectionOutput(summary, deduped);
    }

    /// <summary>
    /// Parse Microsoft Purview Information Protection XML from OOXML docProps/custom.xml or docMetadata/LabelInfo.xml.
    /// </summary>
    public static IReadOnlyList<MipLabelInfo> ParseMipXml(string xmlContent, string source)
    {
        var results = new List<MipLabelInfo>();
        if (string.IsNullOrWhiteSpace(xmlContent)) return results;

        try
        {
            var doc = SafeXml.Parse(xmlContent.TrimStart('\uFEFF'));
            var byGuid = new Dictionary<string, (string? Name, bool Enabled)>(StringComparer.OrdinalIgnoreCase);

            // Pattern 1: docProps/custom.xml -> <property name="MSIP_Label_<guid>_Name"><vt:lpwstr>PROTECTED</vt:lpwstr></property>
            foreach (var prop in doc.Descendants().Where(static e => e.Name.LocalName == "property"))
            {
                var propName = prop.Attribute("name")?.Value;
                if (string.IsNullOrWhiteSpace(propName)) continue;

                var m = MipCustomPropertyRegex().Match(propName);
                if (!m.Success) continue;

                var guid = m.Groups["guid"].Value;
                var suffix = m.Groups["suffix"].Value;
                var val = prop.Value.Trim();

                byGuid.TryGetValue(guid, out var entry);
                if (suffix.Equals("Enabled", StringComparison.OrdinalIgnoreCase))
                {
                    entry.Enabled = val.Equals("true", StringComparison.OrdinalIgnoreCase) || val == "1";
                }
                else if (suffix.Equals("Name", StringComparison.OrdinalIgnoreCase))
                {
                    entry.Name = val;
                }

                byGuid[guid] = entry;
            }

            foreach (var (guid, entry) in byGuid)
            {
                results.Add(new MipLabelInfo(
                    Guid: guid,
                    Name: entry.Name,
                    Enabled: entry.Enabled,
                    MappedLevel: MapTextToPspfLevel(entry.Name),
                    Source: source));
            }

            // Pattern 2: docMetadata/LabelInfo.xml -> <clbl:label id="..." enabled="1" name="..." />
            foreach (var label in doc.Descendants().Where(static e => e.Name.LocalName == "label"))
            {
                var id = label.Attribute("id")?.Value;
                if (string.IsNullOrWhiteSpace(id)) continue;

                var enabledRaw = label.Attribute("enabled")?.Value ?? "1";
                var enabled = enabledRaw.Equals("true", StringComparison.OrdinalIgnoreCase) || enabledRaw == "1";
                var name = label.Attribute("name")?.Value ?? label.Attribute("method")?.Value;
                results.Add(new MipLabelInfo(
                    Guid: id,
                    Name: name,
                    Enabled: enabled,
                    MappedLevel: MapTextToPspfLevel(name),
                    Source: source));
            }
        }
        catch (System.Xml.XmlException)
        {
            // Malformed XML is ignored cleanly without throwing.
        }

        return results;
    }

    public static string? MapTextToPspfLevel(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var norm = raw.Trim().ToUpperInvariant().Replace('_', ' ').Replace('-', ' ');
        norm = MultiSpaceRegex().Replace(norm, " ");

        if (norm.Contains("TOP SECRET", StringComparison.Ordinal)) return PspfLevels.TopSecret;
        if (norm.Contains("OFFICIAL: SENSITIVE", StringComparison.Ordinal) ||
            norm.Contains("OFFICIAL SENSITIVE", StringComparison.Ordinal) ||
            norm.Contains("OFFICIAL:SENSITIVE", StringComparison.Ordinal))
        {
            return PspfLevels.OfficialSensitive;
        }

        if (norm == "SECRET" || norm.StartsWith("SECRET ", StringComparison.Ordinal) || norm.StartsWith("SECRET/", StringComparison.Ordinal))
        {
            return PspfLevels.Secret;
        }

        if (norm == "PROTECTED" || norm.StartsWith("PROTECTED ", StringComparison.Ordinal) || norm.StartsWith("PROTECTED/", StringComparison.Ordinal))
        {
            return PspfLevels.Protected;
        }

        if (norm == "OFFICIAL" || norm.StartsWith("OFFICIAL ", StringComparison.Ordinal) || norm.StartsWith("OFFICIAL/", StringComparison.Ordinal))
        {
            return PspfLevels.Official;
        }

        return null;
    }

    public static string? ResolveCustomPurviewLabel(
        string? guidOrName,
        IReadOnlyDictionary<string, string>? purviewLabelPspfMap)
    {
        if (string.IsNullOrWhiteSpace(guidOrName) || purviewLabelPspfMap is null || purviewLabelPspfMap.Count == 0)
        {
            return null;
        }

        var key = guidOrName.Trim();
        if (purviewLabelPspfMap.TryGetValue(key, out var exact))
        {
            return PspfLevels.TryParseExact(exact);
        }

        foreach (var (k, v) in purviewLabelPspfMap)
        {
            if (string.Equals(k.Trim(), key, StringComparison.OrdinalIgnoreCase))
            {
                return PspfLevels.TryParseExact(v);
            }
        }

        return null;
    }

    private static HashSet<string> ExtractCaveats(string text)
    {
        var found = new HashSet<string>(StringComparer.Ordinal);
        var upper = text.ToUpperInvariant();
        foreach (var caveat in KnownCaveats)
        {
            if (upper.Contains(caveat, StringComparison.Ordinal))
            {
                found.Add(caveat);
            }
        }

        return found;
    }

    private static bool IsLikelyCodeOrProseFalsePositive(
        string text,
        int matchStart,
        int matchLength,
        string rawLevel,
        string mappedLevel,
        bool hasPrefixLabel,
        bool hasSlashCaveat)
    {
        // Always honour explicit classification headers (e.g., "Classification: PROTECTED")
        // or double-slash PSPF caveat banners ("PROTECTED // CABINET").
        if (hasPrefixLabel || hasSlashCaveat)
        {
            return false;
        }

        // Reject code identifier tokens directly adjacent to underscores or dots (e.g. SECRET_KEY, AWS_SECRET, this.protected)
        if (matchStart > 0 && (text[matchStart - 1] is '_' or '.' or '-' or '$' or '\'' or '"'))
        {
            return true;
        }

        var endIdx = matchStart + matchLength;
        if (endIdx < text.Length && (text[endIdx] is '_' or '=' or '('))
        {
            return true;
        }

        // OFFICIAL: Sensitive is very specific; allow mixed case ("OFFICIAL: Sensitive")
        if (mappedLevel == PspfLevels.OfficialSensitive)
        {
            return !rawLevel.StartsWith("OFFICIAL", StringComparison.Ordinal);
        }

        // Single-word markings (OFFICIAL, PROTECTED, SECRET, TOP SECRET) must be ALL CAPS
        // AND sit on a banner-like line (not mid-sentence lowercase prose or code declarations)
        if (!IsAllUppercaseLetters(rawLevel))
        {
            return true;
        }

        if (!IsBannerLine(text, matchStart, matchLength))
        {
            return true;
        }

        // Reject ALL-CAPS environment / code assignments like "SECRET = 'foo'" or "export SECRET"
        var line = GetLine(text, matchStart, matchLength);
        if (CodeConstantLineRegex().IsMatch(line))
        {
            return true;
        }

        return IsListMemberInCode(text, matchStart);
    }

    /// <summary>
    /// True for a bare word that continues a list opened on an earlier line, such as the last member
    /// of an enum { PUBLIC, PROTECTED }. A marking stands apart from the text around it.
    /// </summary>
    private static bool IsListMemberInCode(string text, int matchStart)
    {
        var lineStart = Nearby.Line(text, matchStart, matchStart).Start - 1;
        if (lineStart <= 0 || text[lineStart] != '\n') return false;
        var previous = text.AsSpan(0, lineStart).TrimEnd();
        return previous.Length > 0 && previous[^1] is (',' or '{' or '(' or '[' or '|');
    }

    private static bool IsAllUppercaseLetters(string text)
    {
        var hasLetter = false;
        foreach (var ch in text)
        {
            if (char.IsLetter(ch))
            {
                hasLetter = true;
                if (!char.IsUpper(ch)) return false;
            }
        }

        return hasLetter;
    }

    private static bool IsBannerLine(string text, int matchStart, int matchLength)
    {
        var line = GetLine(text, matchStart, matchLength).Trim();
        if (line.Length == 0 || line.Length > 120) return false;

        // Strip common comment / markdown banner prefixes (#, //, --, *, [)
        var stripped = line.TrimStart('#', '*', '-', '=', '[', '(', ' ', '\t');
        if (stripped.StartsWith(text.AsSpan(matchStart, matchLength).Trim(), StringComparison.Ordinal))
        {
            // Make sure the rest of the line is either empty, punctuation, or uppercase caveats/header words
            var remainder = stripped[text.AsSpan(matchStart, matchLength).Trim().Length..].Trim();
            if (remainder.Length == 0 || PageNumberRegex().IsMatch(remainder) || IsCaveatList(remainder)) return true;
            if (remainder.StartsWith("//", StringComparison.Ordinal) ||
                remainder.StartsWith(":", StringComparison.Ordinal) ||
                remainder.StartsWith("-", StringComparison.Ordinal) ||
                remainder.StartsWith("]", StringComparison.Ordinal) ||
                remainder.StartsWith(")", StringComparison.Ordinal))
            {
                return true;
            }
        }

        // A footer often puts the page number first: "Page 2 of 9    PROTECTED".
        var marking = text.Substring(matchStart, matchLength).Trim();
        return line.EndsWith(marking, StringComparison.Ordinal) && PageNumberRegex().IsMatch(line[..^marking.Length].Trim());
    }

    /// <summary>True when the text is only caveats, as in "SECRET AUSTEO".</summary>
    private static bool IsCaveatList(string text)
    {
        foreach (var caveat in KnownCaveats.OrderByDescending(static c => c.Length))
        {
            text = text.Replace(caveat, " ", StringComparison.Ordinal);
        }

        return text.Trim(' ', '\t', ',', '/').Length == 0;
    }

    private static string GetLine(string text, int start, int length)
    {
        var (lineStart, lineEnd) = Nearby.Line(text, start, start + length);
        return text[lineStart..lineEnd];
    }

    private static List<ClassifierHit> DeduplicatePspfHits(List<ClassifierHit> hits)
    {
        var ordered = hits
            .OrderBy(static h => h.SourceSegment, StringComparer.Ordinal)
            .ThenBy(static h => h.OffsetStart)
            .ThenByDescending(static h => h.OffsetEnd - h.OffsetStart)
            .ToList();

        var kept = new List<ClassifierHit>();
        foreach (var hit in ordered)
        {
            // They are in order and do not overlap each other, so only the last one can reach this far.
            var overlaps = kept.Count > 0 && kept[^1] is var last &&
                last.SourceSegment == hit.SourceSegment &&
                last.OffsetEnd > 0 &&
                hit.OffsetEnd > 0 &&
                !(hit.OffsetEnd <= last.OffsetStart || hit.OffsetStart >= last.OffsetEnd);

            if (!overlaps)
            {
                kept.Add(hit);
            }
        }

        return kept;
    }

    private static string NormaliseAgsvaCaveat(string raw)
    {
        var upper = raw.Trim().ToUpperInvariant();
        if (upper.StartsWith("SH:", StringComparison.Ordinal) ||
            upper.StartsWith("RI:", StringComparison.Ordinal) ||
            upper.StartsWith("FG:", StringComparison.Ordinal) ||
            upper.StartsWith("CI:", StringComparison.Ordinal))
        {
            upper = upper[3..];
        }

        return upper.Replace('-', ' ').Replace('_', ' ').Trim();
    }

    [GeneratedRegex(
        @"\bSEC\s*=\s*(?<sec>TOP[\s\-]SECRET|SECRET|PROTECTED|OFFICIAL[:\s\-]+SENSITIVE|OFFICIAL)\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AgsvaSecRegex();

    [GeneratedRegex(
        @"\b(?:CAVEAT|ACCESS)\s*=\s*(?<val>[A-Za-z0-9:_\-\/ ]{2,48}?)(?=[,;]|$|\s+(?:CAVEAT|ACCESS|EXPIRES|VER|NS|SEC)\s*=)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AgsvaCaveatOrAccessRegex();

    [GeneratedRegex(
        @"^(?<level>TOP[_\-\s]SECRET|SECRET|PROTECTED|OFFICIAL[_\-\s]SENSITIVE)(?:[_\-\s]|$)",
        RegexOptions.CultureInvariant)]
    private static partial Regex FilenamePspfPrefixRegex();

    [GeneratedRegex(
        @"(?<prefix>(?:Security\s+)?Classification\s*[:=]\s*|PSPF\s*(?:Marking|Level)?\s*[:=]\s*|Protective\s+Marking\s*[:=]\s*)?(?<level>TOP\s+SECRET|OFFICIAL\s*:\s*Sensitive|OFFICIAL\s*:\s*SENSITIVE|OFFICIAL\s+SENSITIVE|PROTECTED|SECRET|OFFICIAL)(?<tail>(?:\s*\/\/\s*[A-Za-z0-9:\-\s]{2,40}){1,4})?",
        RegexOptions.CultureInvariant)]
    private static partial Regex PspfMarkingRegex();

    [GeneratedRegex(
        @"^MSIP_Label_(?<guid>[0-9a-fA-F\-]{36})_(?<suffix>Enabled|Name)$",
        RegexOptions.CultureInvariant)]
    private static partial Regex MipCustomPropertyRegex();

    [GeneratedRegex(@"^(?:page\s+)?\d{1,4}(?:\s*(?:of|/)\s*\d{1,4})?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PageNumberRegex();

    [GeneratedRegex(@"\s+", RegexOptions.CultureInvariant)]
    private static partial Regex MultiSpaceRegex();

    // Case matters here. These are keywords only in lower case, while PROTECTED is a marking.
    [GeneratedRegex(
        @"^\s*(?:const|let|var|export|public|private|protected|internal|static|final|def|class)\b|=",
        RegexOptions.CultureInvariant)]
    private static partial Regex CodeConstantLineRegex();
}
