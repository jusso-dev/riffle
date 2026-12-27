namespace Riffle.Connectors;

internal static class HttpContentReader
{
    /// <summary>
    /// Reads at most <paramref name="maxBytes"/> of a response. A ranged request is only a request:
    /// a server may ignore it and send the whole file, which must never be buffered in memory.
    /// </summary>
    public static async Task<byte[]> ReadUpToAsync(HttpContent content, int maxBytes, CancellationToken cancellationToken)
    {
        await using var stream = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        return await ReadUpToAsync(stream, maxBytes, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Reads the part of a file that was asked for. A server that sends the whole file instead has not sent that part.</summary>
    public static async Task<byte[]> ReadPartAsync(HttpResponseMessage response, long from, int length, CancellationToken cancellationToken) =>
        from == 0 || response.StatusCode == System.Net.HttpStatusCode.PartialContent
            ? await ReadUpToAsync(response.Content, length, cancellationToken).ConfigureAwait(false)
            : throw new InvalidOperationException("The server cannot send part of a file, which a file this large needs.");

    public static async Task<byte[]> ReadUpToAsync(Stream stream, int maxBytes, CancellationToken cancellationToken)
    {
        using var buffer = new MemoryStream();
        var chunk = new byte[Math.Min(81920, Math.Max(1, maxBytes))];
        while (buffer.Length < maxBytes)
        {
            var wanted = (int)Math.Min(chunk.Length, maxBytes - buffer.Length);
            var read = await stream.ReadAsync(chunk.AsMemory(0, wanted), cancellationToken).ConfigureAwait(false);
            if (read == 0) break;
            buffer.Write(chunk, 0, read);
        }

        return buffer.ToArray();
    }
}
