using System.Buffers;
using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;

namespace Tedd.DNS.Modular;

/// <summary>
/// The buffered query log. A request thread copies one record into a memory buffer under a short lock and never waits for
/// storage. A background task gives full buffers, and all buffers at each flush interval, to the storage module.
/// </summary>
/// <remarks>
/// The buffers are striped by thread, so that request threads seldom contend for the same lock. If the storage module is
/// slower than the request load, new buffers are discarded and counted instead of queued without limit.
/// </remarks>
internal sealed class QueryLogWriter : IDnsQueryLog, IAsyncDisposable
{
    private sealed class Stripe
    {
        public readonly Lock Lock = new();
        public byte[]? Buffer;
        public int Position;
        public int Count;
    }

    private readonly record struct Batch(byte[] Buffer, int Length, int Count);

    private const int MaxPendingBatches = 64;

    private readonly IDnsIoModule _io;
    private readonly ILogger _logger;
    private readonly Stripe[] _stripes;
    private readonly ConcurrentQueue<Batch> _pending = new();
    private readonly SemaphoreSlim _signal = new(0);
    private readonly SemaphoreSlim _flushLock = new(1, 1);
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _loop;
    private volatile bool _enabled = true;
    private int _bufferBytes = 262_144;
    private int _responseBytes = 512;
    private long _flushMilliseconds = 5_000;
    private int _pendingCount;
    private long _lastWrittenAt;
    private long _records, _dropped, _batches;

    public QueryLogWriter(IDnsIoModule io, ILogger logger)
    {
        _io = io;
        _logger = logger;
        _stripes = new Stripe[Math.Clamp(Environment.ProcessorCount, 1, 16)];
        for (int i = 0; i < _stripes.Length; i++) _stripes[i] = new Stripe();
        _loop = Task.Run(FlushLoopAsync);
    }

    public bool Enabled => _enabled;
    /// <summary>The number of records given to the storage module.</summary>
    public long RecordsWritten => Interlocked.Read(ref _records);
    /// <summary>The number of records discarded because the storage module was too slow or failed.</summary>
    public long RecordsDropped => Interlocked.Read(ref _dropped);
    public long BatchesWritten => Interlocked.Read(ref _batches);

    public void Configure(bool enabled, int flushSeconds, int bufferBytes, int responseBytes)
    {
        _enabled = enabled;
        // No upper limit: a full buffer is stored at once, so a long interval does not use more memory.
        long flushMilliseconds = Math.Max(1, flushSeconds) * 1000L;
        // A changed interval wakes the flush loop, so a shorter value applies at once and not after the current step.
        if (Interlocked.Exchange(ref _flushMilliseconds, flushMilliseconds) != flushMilliseconds) _signal.Release();
        // A buffer must hold at least one record of the largest size.
        _bufferBytes = Math.Clamp(bufferBytes, DnsQueryLogFormat.MaxOverhead + ushort.MaxValue + 1, 64 * 1024 * 1024);
        _responseBytes = Math.Clamp(responseBytes, 0, ushort.MaxValue);
    }

    public void Write(DnsScriptRequest request, DnsScriptResponse response)
    {
        if (!_enabled) return;
        ReadOnlySpan<byte> stored = response.Length <= _responseBytes ? response.Buffer.Span[..response.Length]
            : response.Length >= DnsHeader.Size ? response.Buffer.Span[..DnsHeader.Size] : default;
        long now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        long elapsed = request.Elapsed.Ticks;

        Stripe stripe = _stripes[(uint)Environment.CurrentManagedThreadId % (uint)_stripes.Length];
        lock (stripe.Lock)
        {
            for (int attempt = 0; attempt < 2; attempt++)
            {
                stripe.Buffer ??= ArrayPool<byte>.Shared.Rent(_bufferBytes);
                int written = DnsQueryLogFormat.Write(stripe.Buffer.AsSpan(stripe.Position), now, elapsed, request.RemoteAddress, request.Protocol,
                    response.Status, response.Tag, request.QuestionType, request.QuestionNameWire, stored);
                if (written != 0)
                {
                    stripe.Position += written;
                    stripe.Count++;
                    return;
                }
                // The buffer is full: hand it to the flush task and continue in a new one.
                Rotate(stripe);
            }
        }
    }

    /// <summary>Moves the content of a stripe to the pending queue. The caller holds the stripe lock.</summary>
    private void Rotate(Stripe stripe)
    {
        if (stripe.Buffer is null || stripe.Count == 0) return;
        if (Volatile.Read(ref _pendingCount) >= MaxPendingBatches)
        {
            Interlocked.Add(ref _dropped, stripe.Count);
            stripe.Position = 0;
            stripe.Count = 0;
            return;
        }
        Interlocked.Increment(ref _pendingCount);
        _pending.Enqueue(new Batch(stripe.Buffer, stripe.Position, stripe.Count));
        stripe.Buffer = null;
        stripe.Position = 0;
        stripe.Count = 0;
        _signal.Release();
    }

    private async Task FlushLoopAsync()
    {
        CancellationToken stop = _stop.Token;
        long lastFull = Environment.TickCount64;
        while (!stop.IsCancellationRequested)
        {
            try
            {
                // The wait is in steps and reads the interval again after each step: an interval of any length works,
                // and a shorter value applies during a long wait.
                long left = lastFull + Volatile.Read(ref _flushMilliseconds) - Environment.TickCount64;
                bool signalled = await _signal.WaitAsync((int)Math.Clamp(left, 0, LongWait.StepMilliseconds), stop).ConfigureAwait(false);
                if (Environment.TickCount64 >= lastFull + Volatile.Read(ref _flushMilliseconds))
                {
                    await FlushAsync(stop).ConfigureAwait(false);
                    lastFull = Environment.TickCount64;
                }
                else if (signalled) await DrainAsync(stop).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested)
            {
                break;
            }
            catch (Exception e)
            {
                _logger.LogError(e, "The query log flush failed.");
            }
        }
    }

    public async ValueTask FlushAsync(CancellationToken cancellationToken = default)
    {
        foreach (Stripe stripe in _stripes)
            lock (stripe.Lock) Rotate(stripe);
        await DrainAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Gives all pending buffers to the storage module. One caller at a time, so that batch times increase.</summary>
    private async ValueTask DrainAsync(CancellationToken cancellationToken)
    {
        await _flushLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            while (_pending.TryDequeue(out Batch batch))
            {
                Interlocked.Decrement(ref _pendingCount);
                try
                {
                    // Readers page by this time, so each batch of this server gets a later time than the one before.
                    long writtenAt = Math.Max(DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), _lastWrittenAt + 1);
                    _lastWrittenAt = writtenAt;
                    await _io.AppendQueryLogAsync(writtenAt, batch.Count, batch.Buffer.AsMemory(0, batch.Length), cancellationToken).ConfigureAwait(false);
                    Interlocked.Add(ref _records, batch.Count);
                    Interlocked.Increment(ref _batches);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    Interlocked.Add(ref _dropped, batch.Count);
                    _logger.LogError(e, "The storage module rejected a query log batch of {Count} records.", batch.Count);
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(batch.Buffer);
                }
            }
        }
        finally
        {
            _flushLock.Release();
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_stop.IsCancellationRequested) return;
        _stop.Cancel();
        try
        {
            await _loop.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }
        // The last flush runs without the stop token: the records in memory must reach the store.
        try
        {
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            await FlushAsync(limit.Token).ConfigureAwait(false);
        }
        catch (Exception e)
        {
            _logger.LogError(e, "The last query log flush failed.");
        }
        foreach (Stripe stripe in _stripes)
            lock (stripe.Lock)
            {
                if (stripe.Buffer is not null) ArrayPool<byte>.Shared.Return(stripe.Buffer);
                stripe.Buffer = null;
            }
        _stop.Dispose();
    }
}
