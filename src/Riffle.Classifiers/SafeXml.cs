using System.Xml;
using System.Xml.Linq;

namespace Riffle.Classifiers;

/// <summary>Reads XML that could come from anyone. Nothing outside the file is ever fetched.</summary>
internal static class SafeXml
{
    /// <summary>
    /// Real files nest a few dozen elements. The time to build a document grows with the square of the depth,
    /// so a small file of nothing but opening tags could take minutes.
    /// </summary>
    private const int Deepest = 500;

    private static XmlReaderSettings Settings(bool readsDefinitions) => new()
    {
        DtdProcessing = readsDefinitions ? DtdProcessing.Parse : DtdProcessing.Ignore,
        MaxCharactersFromEntities = 1_000_000,
        XmlResolver = null,
        IgnoreWhitespace = true,
    };

    /// <exception cref="XmlException">The text is not XML, or is nested more deeply than any real file.</exception>
    public static XDocument Parse(string xml, bool readsDefinitions = true)
    {
        using (var check = XmlReader.Create(new StringReader(xml), Settings(readsDefinitions)))
        {
            while (check.Read())
            {
                if (check.Depth > Deepest) throw new XmlException("The file is nested too deeply.");
            }
        }

        using var reader = XmlReader.Create(new StringReader(xml), Settings(readsDefinitions));
        return XDocument.Load(reader);
    }
}
