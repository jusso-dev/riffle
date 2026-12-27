using System.Text;
using System.Xml;

namespace Riffle.Classifiers;

/// <summary>
/// What an Office file holds besides its pages and sheets. A pivot table keeps the rows it was made from, even once
/// their sheet is deleted. A chart keeps its numbers, and a workbook keeps the values it took from others, how it signs
/// in to a database, and where its links go.
/// </summary>
internal static class OfficeExtras
{
    /// <summary>One kind of content that was found.</summary>
    /// <param name="Kind">The kind of segment, as the rules know it.</param>
    internal sealed record Extra(string Part, string Kind, string Text, string Place);

    /// <param name="readPart">Reads one part, up to the limit for one.</param>
    public static IEnumerable<Extra> Read(ZipContainer container, Func<ZipContainer.Part, byte[]> readPart, int maxCharacters)
    {
        foreach (var part in container.Parts)
        {
            var name = part.Name;
            if (IsIn(name, "xl/pivotCache/pivotCacheDefinition"))
            {
                var records = container.Find(name.Replace("Definition", "Records", StringComparison.OrdinalIgnoreCase));
                yield return new Extra(name, "csv:rows", PivotRows(readPart(part), records is null ? null : readPart(records), maxCharacters), "Rows kept by a pivot table");
            }
            else if (IsIn(name, "xl/externalLinks/externalLink"))
            {
                yield return new Extra(name, "csv:rows", OfficeXmlReader.ReadWorksheet(new MemoryStream(readPart(part)), 0, [], maxCharacters).Rows, "Values kept from another workbook");
            }
            else if (name.Contains("/charts/chart", StringComparison.OrdinalIgnoreCase) && name.EndsWith(".xml", StringComparison.OrdinalIgnoreCase))
            {
                yield return new Extra(name, "body", ChartText(readPart(part)), "Chart");
            }
            else if (IsIn(name, "xl/connections") || IsIn(name, "word/settings"))
            {
                yield return new Extra(name, "structured:kv", Connections(readPart(part)), "Database connections");
            }
            else if (IsIn(name, "docProps/core"))
            {
                yield return new Extra(name, "structured:kv", Properties(readPart(part)), "Document properties");
            }
            else if (name.EndsWith(".rels", StringComparison.OrdinalIgnoreCase))
            {
                yield return new Extra(name, "body", LinksTo(readPart(part)), "Links");
            }
        }
    }

    private static bool IsIn(string name, string start) => name.StartsWith(start, StringComparison.OrdinalIgnoreCase) && name.EndsWith(".xml", StringComparison.OrdinalIgnoreCase);

    /// <summary>The rows behind a pivot table. Each record has one value for each field, or points to one in a list of those that repeat.</summary>
    private static string PivotRows(byte[] definition, byte[]? records, int maxCharacters)
    {
        var fields = new List<(string Name, List<string> Repeated)>();
        var isInField = false;
        OfficeXmlReader.Read(definition, reader =>
        {
            if (reader.LocalName == "cacheField")
            {
                isInField = reader is { NodeType: XmlNodeType.Element, IsEmptyElement: false };

                // A field that is worked out from the others is not in the records.
                if (reader.NodeType == XmlNodeType.Element && reader.GetAttribute("databaseField") != "0") fields.Add((reader.GetAttribute("name") ?? string.Empty, []));
                else if (reader.NodeType == XmlNodeType.Element) isInField = false;
            }
            else if (isInField && reader.NodeType == XmlNodeType.Element && reader.LocalName is "s" or "n" or "d" or "b" or "e" or "m")
            {
                fields[^1].Repeated.Add(OfficeXmlReader.PlainNumber(reader.GetAttribute("v") ?? string.Empty));
            }

            return true;
        });

        var output = new StringBuilder();
        var headings = TableText.HeadersOf(fields.ConvertAll(static f => f.Name));
        var row = new List<string>();
        if (records is not null)
        {
            OfficeXmlReader.Read(records, reader =>
            {
                if (reader.LocalName == "r")
                {
                    if (reader.NodeType == XmlNodeType.EndElement) TableText.AppendRow(output, headings, row);
                    row.Clear();
                }
                else if (reader.NodeType == XmlNodeType.Element && reader.LocalName is "x" or "s" or "n" or "d" or "b" or "e" or "m" && row.Count < fields.Count)
                {
                    var value = reader.GetAttribute("v") ?? string.Empty;
                    var repeated = fields[row.Count].Repeated;
                    row.Add(reader.LocalName != "x" ? OfficeXmlReader.PlainNumber(value) : int.TryParse(value, out var index) && index >= 0 && index < repeated.Count ? repeated[index] : string.Empty);
                }

                return output.Length < maxCharacters;
            });
        }

        // The rows can be left out of the file. The values that repeat are still there.
        if (output.Length == 0)
        {
            foreach (var (name, repeated) in fields)
            {
                foreach (var value in repeated.TakeWhile(_ => output.Length < maxCharacters)) TableText.AppendRow(output, TableText.HeadersOf([name]), [value]);
            }
        }

        return output.ToString();
    }

    private static string ChartText(byte[] xml)
    {
        var output = new StringBuilder();
        OfficeXmlReader.Read(xml, reader =>
        {
            if (reader.NodeType == XmlNodeType.Element && reader.LocalName is "v" or "t") output.Append(OfficeXmlReader.ReadText(reader)).Append('\n');
            return true;
        });
        return output.ToString();
    }

    /// <summary>How the file signs in to a database for its data, which can hold a password.</summary>
    private static string Connections(byte[] xml)
    {
        var output = new StringBuilder();
        OfficeXmlReader.Read(xml, reader =>
        {
            if (reader.NodeType != XmlNodeType.Element) return true;
            var isSetting = reader.LocalName is "connectString" or "query";
            for (var more = reader.MoveToFirstAttribute(); more; more = reader.MoveToNextAttribute())
            {
                if (reader.LocalName is "connection" or "command" or "url" or "sourceFile" || (isSetting && reader.LocalName == "val")) output.Append("connection: ").Append(reader.Value.Replace('\n', ' ')).Append('\n');
            }

            reader.MoveToElement();
            return true;
        });
        return output.ToString();
    }

    private static string Properties(byte[] xml)
    {
        var output = new StringBuilder();
        OfficeXmlReader.Read(xml, reader =>
        {
            if (reader.NodeType == XmlNodeType.Element && reader.LocalName is "title" or "subject" or "keywords" or "description" or "category") output.Append(reader.LocalName).Append(": ").Append(OfficeXmlReader.ReadText(reader).Replace('\n', ' ')).Append('\n');
            return true;
        });
        return output.ToString();
    }

    /// <summary>Addresses outside the file. One that shares a file can hold the key to it.</summary>
    private static string LinksTo(byte[] xml)
    {
        var output = new StringBuilder();
        OfficeXmlReader.Read(xml, reader =>
        {
            if (reader.NodeType == XmlNodeType.Element && reader.GetAttribute("TargetMode") == "External" && reader.GetAttribute("Target") is { } target) output.Append(target).Append('\n');
            return true;
        });
        return output.ToString();
    }
}
