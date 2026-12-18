using System.Buffers;
using System.Diagnostics;
using System.Runtime.CompilerServices;

namespace Tedd.DNS.Client;

/// <summary>How a multi-server forwarding client selects which upstream DNS servers to query.</summary>
public enum DnsUpstreamMode
{
    /// <summary>Ask the first server; try the next servers in order when one fails or does not answer.</summary>
    Failover = 0,
    /// <summary>Rotate the starting server for each query, failing over to the remaining servers on error.</summary>
    RoundRobin = 1,
    /// <summary>Send each query to all servers concurrently and accept the first valid answer while collecting statistics for all.</summary>
    Parallel = 2,
}

/// <summary>A named upstream DNS client for multi-server forwarding and per-server metrics.</summary>
public sealed record NamedDnsClient(string Name, IDnsClient Client);

/// <summary>
/// Coordinates queries across one or more named upstream <see cref="IDnsClient"/> instances using
/// primary-with-failover, round-robin, or parallel (first-answer-wins) selection, while recording
/// per-server latency and failure metrics into <see cref="DnsTrafficMetrics"/>.
/// </summary>
public sealed class UpstreamDnsClient : IDnsClient
{
    private readonly NamedDnsClient[] _servers;
    private readonly DnsUpstreamMode _mode;
    private readonly DnsTrafficMetrics? _metrics;
    private readonly int _attempts;
    private readonly bool _failoverOnServerFailure;
    private int _next = -1;

    public UpstreamDnsClient(
        IReadOnlyList<NamedDnsClient> servers,
        DnsUpstreamMode mode = DnsUpstreamMode.Failover,
        DnsTrafficMetrics? metrics = null,
        int attempts = 2,
        bool failoverOnServerFailure = true)
    {
        ArgumentNullException.ThrowIfNull(servers);
        if (servers.Count == 0) throw new ArgumentException("At least one upstream server is required.", nameof(servers));
        _servers = [.. servers];
        _mode = mode;
        _metrics = metrics;
        _attempts = Math.Max(1, attempts);
        _failoverOnServerFailure = failoverOnServerFailure;
    }

    public DnsUpstreamMode Mode => _mode;

    public IReadOnlyList<NamedDnsClient> Servers => _servers;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsFailureResponse(ReadOnlySpan<byte> response)
        => response.Length >= 4 && (response[3] & 0x0F) is 2 or 5;

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    public async ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default)
    {
        if (_mode == DnsUpstreamMode.Parallel && _servers.Length > 1)
            return await QueryParallelAsync(query, responseBuffer, cancellationToken).ConfigureAwait(false);

        DnsClientException? failure = null;
        int count = _servers.Length;
        int first = _mode == DnsUpstreamMode.RoundRobin
            ? (int)((uint)Interlocked.Increment(ref _next) % (uint)count)
            : 0;
        int attempts = _mode == DnsUpstreamMode.Parallel ? 1 : _attempts;
        for (int attempt = 0; attempt < attempts; attempt++)
        {
            for (int i = 0; i < count; i++)
            {
                NamedDnsClient server = _servers[(first + i) % count];
                long start = Stopwatch.GetTimestamp();
                try
                {
                    int length = await server.Client.QueryAsync(query, responseBuffer, cancellationToken).ConfigureAwait(false);
                    bool isFailure = IsFailureResponse(responseBuffer.Span[..length]);
                    if (!cancellationToken.IsCancellationRequested)
                        _metrics?.RecordUpstreamServer(server.Name, start, isFailure);

                    bool lastChance = attempt == attempts - 1 && i == count - 1;
                    if (_failoverOnServerFailure && count > 1 && !lastChance && isFailure)
                    {
                        int rcode = responseBuffer.Span[3] & 0x0F;
                        failure = new DnsClientException($"DNS server {server.Name} answered {((DnsResponseCode)rcode).ToMnemonic()}.");
                        continue;
                    }
                    return length;
                }
                catch (DnsClientException e)
                {
                    if (!cancellationToken.IsCancellationRequested)
                        _metrics?.RecordUpstreamServer(server.Name, start, failed: true);
                    failure = e;
                }
            }
        }
        throw failure ?? new DnsClientException("The DNS query failed.");
    }

    private readonly record struct ParallelResult(byte[] Buffer, int Length);

    private sealed class ParallelState(byte[] queryCopy, int queryLength, int totalServers)
    {
        private readonly Lock _lock = new();
        private byte[]? _fallbackBuffer;
        private int _fallbackLength;
        private DnsClientException? _lastException;

        public readonly byte[] QueryCopy = queryCopy;
        public readonly int QueryLength = queryLength;
        public readonly TaskCompletionSource<ParallelResult> Winner = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public int Won;
        public int Remaining = totalServers;

        public void RecordFailureResponse(byte[] buffer, int length)
        {
            byte[]? old;
            lock (_lock)
            {
                old = _fallbackBuffer;
                _fallbackBuffer = buffer;
                _fallbackLength = length;
            }
            if (old is not null) ArrayPool<byte>.Shared.Return(old);
        }

        public void RecordException(DnsClientException exception)
        {
            lock (_lock) _lastException = exception;
        }

        public void CompleteAsFailure(CancellationToken callerToken)
        {
            byte[]? fallback;
            int fallbackLength;
            DnsClientException? exception;
            lock (_lock)
            {
                fallback = _fallbackBuffer;
                fallbackLength = _fallbackLength;
                _fallbackBuffer = null;
                exception = _lastException;
            }

            if (fallback is not null)
            {
                if (!Winner.TrySetResult(new ParallelResult(fallback, fallbackLength)))
                    ArrayPool<byte>.Shared.Return(fallback);
            }
            else if (exception is not null)
            {
                Winner.TrySetException(exception);
            }
            else if (callerToken.IsCancellationRequested)
            {
                Winner.TrySetCanceled(callerToken);
            }
            else
            {
                Winner.TrySetException(new DnsClientException("The DNS query failed."));
            }
        }

        public void ReturnRemainingBuffers()
        {
            byte[]? fallback;
            lock (_lock)
            {
                fallback = _fallbackBuffer;
                _fallbackBuffer = null;
            }
            if (fallback is not null) ArrayPool<byte>.Shared.Return(fallback);
            ArrayPool<byte>.Shared.Return(QueryCopy);
        }
    }

    private async ValueTask<int> QueryParallelAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken)
    {
        byte[] queryCopy = ArrayPool<byte>.Shared.Rent(query.Length);
        query.Span.CopyTo(queryCopy);
        var state = new ParallelState(queryCopy, query.Length, _servers.Length);
        int maxResponseLength = responseBuffer.Length;

        CancellationTokenRegistration registration = cancellationToken.CanBeCanceled
            ? cancellationToken.Register(static s =>
            {
                var (parallelState, token) = ((ParallelState, CancellationToken))s!;
                parallelState.Winner.TrySetCanceled(token);
            }, (state, cancellationToken))
            : default;

        try
        {
            ReadOnlyMemory<byte> queryMemory = state.QueryCopy.AsMemory(0, state.QueryLength);
            foreach (NamedDnsClient server in _servers)
                _ = QuerySingleParallelAsync(server, queryMemory, maxResponseLength, state, cancellationToken);

            ParallelResult result = await state.Winner.Task.ConfigureAwait(false);
            try
            {
                result.Buffer.AsSpan(0, result.Length).CopyTo(responseBuffer.Span);
                return result.Length;
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(result.Buffer);
            }
        }
        finally
        {
            registration.Dispose();
        }
    }

    private async Task QuerySingleParallelAsync(
        NamedDnsClient server,
        ReadOnlyMemory<byte> query,
        int maxResponseLength,
        ParallelState state,
        CancellationToken callerToken)
    {
        byte[]? buffer = ArrayPool<byte>.Shared.Rent(Math.Max(512, maxResponseLength));
        long start = Stopwatch.GetTimestamp();
        try
        {
            int length = await server.Client.QueryAsync(query, buffer.AsMemory(0, maxResponseLength), callerToken).ConfigureAwait(false);
            bool isFailure = IsFailureResponse(buffer.AsSpan(0, length));
            if (!callerToken.IsCancellationRequested)
                _metrics?.RecordUpstreamServer(server.Name, start, isFailure);

            if (!isFailure || !_failoverOnServerFailure)
            {
                if (Interlocked.Exchange(ref state.Won, 1) == 0)
                {
                    byte[] winnerBuffer = buffer;
                    buffer = null;
                    if (!state.Winner.TrySetResult(new ParallelResult(winnerBuffer, length)))
                        ArrayPool<byte>.Shared.Return(winnerBuffer);
                }
            }
            else
            {
                byte[] fallbackBuffer = buffer;
                buffer = null;
                state.RecordFailureResponse(fallbackBuffer, length);
            }
        }
        catch (DnsClientException e)
        {
            if (!callerToken.IsCancellationRequested)
                _metrics?.RecordUpstreamServer(server.Name, start, failed: true);
            state.RecordException(e);
        }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException)
        {
            // Caller cancelled or client was disposed while slower upstream requests were finishing.
        }
        finally
        {
            if (buffer is not null) ArrayPool<byte>.Shared.Return(buffer);
            if (Interlocked.Decrement(ref state.Remaining) == 0)
            {
                if (Interlocked.Exchange(ref state.Won, 1) == 0)
                    state.CompleteAsFailure(callerToken);
                state.ReturnRemainingBuffers();
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        foreach (NamedDnsClient server in _servers)
            await server.Client.DisposeAsync().ConfigureAwait(false);
    }
}
