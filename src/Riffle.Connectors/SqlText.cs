using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace Riffle.Connectors;

/// <summary>Writes the few questions Riffle asks of databases, and the rows that come back.</summary>
internal static class SqlText
{
    private static readonly JsonWriterOptions AsWritten = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    /// <summary>
    /// Quotes the parts of a name and joins them with dots. Returns null when a part holds something
    /// that could end the quoted text or start another command, because such a name is never sent.
    /// </summary>
    public static string? Name(char quote, params string?[] parts) =>
        parts.All(static p => !string.IsNullOrWhiteSpace(p) && p.IndexOfAny(['"', '`', ';', '\\', '\'']) < 0 && !p.Contains("--", StringComparison.Ordinal) && !p.Any(char.IsControl))
            ? string.Join('.', parts.Select(p => $"{quote}{p}{quote}"))
            : null;

    /// <summary>Records tables that were left out because of their names.</summary>
    public static void SkippedName(PagedApi api, string where) =>
        api.Missed(Core.Models.CoverageScopes.Inventory, $"Some tables in {where} have names with characters that Riffle does not put in a question, so they were not read");

    /// <summary>Writes a row as one line of JSON, so that each value keeps the name of its column.</summary>
    public static void AppendRow(StringBuilder text, IReadOnlyList<string> columns, IEnumerable<JsonElement> cells) =>
        AppendRow(text, columns, cells, static (writer, cell) => cell.WriteTo(writer));

    /// <summary>Writes a row of values that were all sent as text.</summary>
    public static void AppendRow(StringBuilder text, IReadOnlyList<string> columns, IEnumerable<string?> cells) =>
        AppendRow(text, columns, cells, static (writer, cell) => writer.WriteStringValue(cell));

    /// <summary>One row of values that were all sent as text, as a line of JSON.</summary>
    public static string Row(IReadOnlyList<string> columns, IEnumerable<string?> cells)
    {
        var line = new StringBuilder();
        AppendRow(line, columns, cells);
        return line.ToString(0, line.Length - 1);
    }

    private static void AppendRow<T>(StringBuilder text, IReadOnlyList<string> columns, IEnumerable<T> cells, Action<Utf8JsonWriter, T> write)
    {
        using var line = new MemoryStream();
        using (var writer = new Utf8JsonWriter(line, AsWritten))
        {
            writer.WriteStartObject();
            var index = 0;
            foreach (var cell in cells)
            {
                writer.WritePropertyName(index < columns.Count ? columns[index] : $"column_{index}");
                write(writer, cell);
                index++;
            }

            writer.WriteEndObject();
        }

        text.Append(Encoding.UTF8.GetString(line.GetBuffer(), 0, (int)line.Length)).Append('\n');
    }
}
