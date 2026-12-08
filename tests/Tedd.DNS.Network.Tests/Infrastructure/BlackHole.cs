using System.Net;
using System.Net.Sockets;

namespace Tedd.DNS.Network.Tests.Infrastructure;

/// <summary>A bound UDP port that receives datagrams and never answers: an unresponsive server.</summary>
public sealed class BlackHole : IDisposable
{
    private readonly Socket _socket;
    private readonly CancellationTokenSource _stop = new();
    private int _datagrams;

    public BlackHole()
    {
        _socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        _socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        EndPoint = (IPEndPoint)_socket.LocalEndPoint!;
        _ = ReceiveLoopAsync();
    }

    public IPEndPoint EndPoint { get; }

    /// <summary>The number of datagrams that arrived.</summary>
    public int Datagrams => Volatile.Read(ref _datagrams);

    private async Task ReceiveLoopAsync()
    {
        byte[] buffer = new byte[4096];
        var remote = new SocketAddress(AddressFamily.InterNetwork);
        try
        {
            while (true)
            {
                await _socket.ReceiveFromAsync(buffer.AsMemory(), SocketFlags.None, remote, _stop.Token).ConfigureAwait(false);
                Interlocked.Increment(ref _datagrams);
            }
        }
        catch (Exception e) when (e is OperationCanceledException or SocketException or ObjectDisposedException)
        {
            // Disposed.
        }
    }

    public void Dispose()
    {
        _stop.Cancel();
        _socket.Dispose();
        _stop.Dispose();
    }
}
