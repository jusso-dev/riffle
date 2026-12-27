using System.Buffers.Binary;
using System.Globalization;
using System.Numerics;
using System.Text;
using System.Text.Json;

namespace Riffle.Classifiers;

/// <summary>
/// Reads the records of an Apache Avro file, which event streams and exports often use. The columns are
/// described at the start, so a file that was cut short can still be read up to the cut.
/// </summary>
internal static class AvroReader
{
    private const int MarkerLength = 16;
    private const int MaxDepth = 48;

    public static bool IsMatch(ReadOnlySpan<byte> start) => start.StartsWith("Obj\u0001"u8);

    public static ExtractionResult Read(ReadOnlyMemory<byte> file, int limit, List<(string Name, byte[] Content)>? files = null) =>
        DataFileRows.Read("Avro", file.Length, limit, rows => ReadRecords(file, rows), files);

    private static void ReadRecords(ReadOnlyMemory<byte> file, DataFileRows rows)
    {
        var span = file.Span;
        var at = 4;
        var details = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        for (var count = BlockCompression.ReadZigZag(span, ref at); count != 0; count = BlockCompression.ReadZigZag(span, ref at))
        {
            if (count < 0) BlockCompression.ReadZigZag(span, ref at);
            for (var i = Math.Abs(count); i > 0; i--)
            {
                var name = Encoding.UTF8.GetString(Take(span, ref at));
                details[name] = Take(span, ref at).ToArray();
            }
        }

        at += MarkerLength;
        var codec = details.TryGetValue("avro.codec", out var named) ? Encoding.UTF8.GetString(named) : "null";
        if (codec is not ("null" or "deflate" or "snappy" or "zstandard"))
        {
            throw new DataFileRows.UnreadableException($"The Avro file is compressed with {codec}, which Riffle does not read");
        }

        using var schema = JsonDocument.Parse(details["avro.schema"]);
        var type = AvroType.From(schema.RootElement, [], 0);
        while (at < span.Length && !rows.WasCut)
        {
            var records = BlockCompression.ReadZigZag(span, ref at);
            var length = checked((int)BlockCompression.ReadZigZag(span, ref at));
            if (length > span.Length - at)
            {
                rows.WasCut = true;
                break;
            }

            var packed = file.Slice(at, length);
            at += length + MarkerLength;
            var block = codec switch
            {
                "deflate" => BlockCompression.Deflate(packed),
                "snappy" => BlockCompression.Snappy(packed.Span[..^4]), // A checksum follows.
                "zstandard" => BlockCompression.Zstandard(packed),
                _ => packed,
            };
            var inside = 0;
            if (records > Math.Max(1, block.Length)) throw new InvalidDataException("The number of records is wrong.");
            for (; records > 0; records--)
            {
                if (rows.IsFull)
                {
                    rows.StopEarly();
                    break;
                }

                ReadValue(type, string.Empty, block.Span, ref inside, rows, 0);
                rows.EndRow();
            }
        }
    }

    private static ReadOnlySpan<byte> Take(ReadOnlySpan<byte> data, ref int at)
    {
        var length = checked((int)BlockCompression.ReadZigZag(data, ref at));
        at += length;
        return data.Slice(at - length, length);
    }

    private static void ReadValue(AvroType type, string column, ReadOnlySpan<byte> data, ref int at, DataFileRows rows, int depth)
    {
        if (depth > MaxDepth) throw new InvalidDataException("The file is nested too deeply.");
        var name = column.Length > 0 ? column : "value";
        switch (type.Kind)
        {
            case "record":
                foreach (var (field, fieldType) in type.Fields) ReadValue(fieldType, column.Length > 0 ? $"{column} {field}" : field, data, ref at, rows, depth + 1);
                break;
            case "union":
                ReadValue(type.Branches[checked((int)BlockCompression.ReadZigZag(data, ref at))], column, data, ref at, rows, depth + 1);
                break;
            case "array" or "map":
                for (var count = BlockCompression.ReadZigZag(data, ref at); count != 0; count = BlockCompression.ReadZigZag(data, ref at))
                {
                    // A negative count is followed by the size of the block, for readers that skip it.
                    if (count < 0) BlockCompression.ReadZigZag(data, ref at);
                    if (Math.Abs(count) > data.Length - at) throw new InvalidDataException("A list in the file is damaged.");
                    for (var i = Math.Abs(count); i > 0; i--)
                    {
                        var item = type.Kind == "map" ? $"{name} {DataFileRows.Readable(Encoding.UTF8.GetString(Take(data, ref at)))}" : column;
                        ReadValue(type.Branches[0], item, data, ref at, rows, depth + 1);
                    }
                }

                break;
            case "enum":
                rows.Add(name, type.Symbols[checked((int)BlockCompression.ReadZigZag(data, ref at))]);
                break;
            case "boolean":
                rows.Add(name, data[at++] == 1 ? "true" : "false");
                break;
            case "int" or "long":
                var value = BlockCompression.ReadZigZag(data, ref at);
                rows.Add(name, type.Logical switch
                {
                    "date" => DataFileRows.Date(value),
                    "timestamp-millis" or "local-timestamp-millis" => DataFileRows.Time(value, 1_000),
                    "timestamp-micros" or "local-timestamp-micros" => DataFileRows.Time(value, 1_000_000),
                    "timestamp-nanos" or "local-timestamp-nanos" => DataFileRows.Time(value, 1_000_000_000),
                    "time-millis" or "time-micros" => null,
                    _ => value.ToString(CultureInfo.InvariantCulture),
                });
                break;
            case "float":
                rows.Add(name, BinaryPrimitives.ReadSingleLittleEndian(data[at..]).ToString("R", CultureInfo.InvariantCulture));
                at += 4;
                break;
            case "double":
                rows.Add(name, DataFileRows.Number(BinaryPrimitives.ReadDoubleLittleEndian(data[at..])));
                at += 8;
                break;
            case "string" or "bytes" or "fixed":
                var bytes = type.Kind == "fixed" ? data.Slice(at, type.Size) : Take(data, ref at);
                if (type.Kind == "fixed") at += type.Size;
                if (type.Logical == "decimal") rows.Add(name, DataFileRows.Decimal(new BigInteger(bytes, isBigEndian: true), type.Places));
                else if (type.Logical == "uuid" && bytes.Length == 16) rows.Add(name, new Guid(bytes, bigEndian: true).ToString());
                else if (type.Logical == "duration") break;
                else rows.Add(name, name, bytes);
                break;
        }
    }

    /// <summary>The type of a value, worked out once from the schema and not again for every record.</summary>
    private sealed class AvroType(string kind)
    {
        private static readonly HashSet<string> Simple = new(StringComparer.Ordinal) { "null", "boolean", "int", "long", "float", "double", "bytes", "string" };

        public string Kind { get; } = kind;

        public string? Logical { get; private init; }

        public int Places { get; private init; }

        public int Size { get; private init; }

        public string[] Symbols { get; private init; } = [];

        public List<(string Name, AvroType Type)> Fields { get; } = [];

        public List<AvroType> Branches { get; } = [];

        public static AvroType From(JsonElement schema, Dictionary<string, AvroType> named, int depth)
        {
            if (depth > MaxDepth) throw new InvalidDataException("The file is nested too deeply.");
            if (schema.ValueKind == JsonValueKind.String)
            {
                var name = schema.GetString()!;
                return Simple.Contains(name) ? new AvroType(name) : named.GetValueOrDefault(Short(name)) ?? throw new InvalidDataException($"The type {name} is not described.");
            }

            if (schema.ValueKind == JsonValueKind.Array)
            {
                var union = new AvroType("union");
                union.Branches.AddRange(schema.EnumerateArray().Select(branch => From(branch, named, depth + 1)));
                return union;
            }

            // A type can be wrapped, as in {"type": {"type": "string"}}.
            var inner = schema.GetProperty("type");
            if (inner.ValueKind != JsonValueKind.String) return From(inner, named, depth + 1);
            var kind = inner.GetString()!;
            if (kind != "record" && kind != "error" && kind is not ("enum" or "fixed" or "array" or "map") && !Simple.Contains(kind)) return From(inner, named, depth + 1);
            var type = new AvroType(kind == "error" ? "record" : kind)
            {
                Logical = schema.TryGetProperty("logicalType", out var logical) && logical.ValueKind == JsonValueKind.String ? logical.GetString() : null,
                Places = schema.TryGetProperty("scale", out var scale) && scale.TryGetInt32(out var places) ? places : 0,
                Size = schema.TryGetProperty("size", out var size) && size.TryGetInt32(out var bytes) ? bytes : 0,
                Symbols = schema.TryGetProperty("symbols", out var symbols) ? symbols.EnumerateArray().Select(static s => s.GetString() ?? string.Empty).ToArray() : [],
            };

            // Named before its fields are read, because a record can refer to itself.
            if (schema.TryGetProperty("name", out var own) && own.GetString() is { } ownName) named[Short(ownName)] = type;
            if (type.Kind == "record")
            {
                foreach (var field in schema.GetProperty("fields").EnumerateArray())
                {
                    type.Fields.Add((DataFileRows.Readable(field.GetProperty("name").GetString() ?? string.Empty), From(field.GetProperty("type"), named, depth + 1)));
                }
            }
            else if (type.Kind is "array" or "map")
            {
                type.Branches.Add(From(schema.GetProperty(type.Kind == "array" ? "items" : "values"), named, depth + 1));
            }

            return type;
        }

        private static string Short(string name) => name[(name.LastIndexOf('.') + 1)..];
    }
}
