using System.Net.Sockets;

namespace Riffle.Tests;

/// <summary>
/// A client for a server started by a test. A busy computer can run out of ports for a moment, which says
/// nothing about Riffle, so the client waits for one instead of failing the test.
/// </summary>
internal static class LocalClient
{
    private static readonly TimeSpan Longest = TimeSpan.FromSeconds(30);

    public static HttpClient For(string address) =>
        new(new SocketsHttpHandler { UseProxy = false, ConnectCallback = ConnectAsync }) { BaseAddress = new Uri(address) };

    private static async ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext context, CancellationToken cancellationToken)
    {
        var giveUp = DateTime.UtcNow + Longest;
        while (true)
        {
            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(context.DnsEndPoint, cancellationToken);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch (SocketException ex) when (ex.SocketErrorCode == SocketError.AddressNotAvailable && DateTime.UtcNow < giveUp)
            {
                socket.Dispose();
                await Task.Delay(50, cancellationToken);
            }
        }
    }
}
