using System.Globalization;
using Tedd.DNS.Client;

namespace Tedd.DNS.Modular;

/// <summary>
/// A request to remove cached answers on each DNS server that uses the store: the value of
/// <see cref="DnsConfigKeys.CacheFlush"/>.
/// </summary>
/// <remarks>
/// <para>The value is "<c>number.time pattern</c>": the number of the request, the time of the request in Unix
/// milliseconds, a space, and the name pattern. The store has only the last request. Each server reads it at its next
/// look at the store and removes the answers of the pattern.</para>
/// <para>The number is one more than the number of the request before. A server that reads a number that is not the
/// next one did not see a request (two requests came between two looks at the store). It does not know the names of
/// that request, so it removes all answers.</para>
/// <para>The time lets a server refuse an answer from the shared cache store that another server stored before the
/// request and wrote after it.</para>
/// <para>The first part has no space. A server of an earlier version, which reads the text after the first space as
/// the pattern, handles this value too.</para>
/// </remarks>
/// <param name="Sequence">The number of the request, 1 or more.</param>
/// <param name="UnixMilliseconds">The time of the request on the clock of the server that made it.</param>
/// <param name="Pattern">The names to remove.</param>
public readonly record struct DnsCacheFlushRequest(long Sequence, long UnixMilliseconds, DnsNamePattern Pattern)
{
    /// <summary>One request at a time in this process: the second request reads the number of the first.</summary>
    private static readonly SemaphoreSlim WriteLock = new(1, 1);

    /// <summary>The value for <see cref="DnsConfigKeys.CacheFlush"/>.</summary>
    public string ToConfigValue() => string.Create(CultureInfo.InvariantCulture, $"{Sequence}.{UnixMilliseconds} {Pattern.Text}");

    /// <summary>Reads a value of <see cref="DnsConfigKeys.CacheFlush"/>. False for an empty value and for the form of an earlier version.</summary>
    public static bool TryParse(string? value, out DnsCacheFlushRequest request)
    {
        request = default;
        if (string.IsNullOrEmpty(value)) return false;
        int space = value.IndexOf(' ');
        if (space <= 0) return false;
        ReadOnlySpan<char> head = value.AsSpan(0, space);
        int dot = head.IndexOf('.');
        if (dot <= 0
            || !long.TryParse(head[..dot], NumberStyles.None, CultureInfo.InvariantCulture, out long sequence)
            || !long.TryParse(head[(dot + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out long time)
            || !DnsNamePattern.TryParse(value[(space + 1)..], out DnsNamePattern? pattern, out _))
            return false;
        request = new DnsCacheFlushRequest(sequence, time, pattern);
        return true;
    }

    /// <summary>
    /// Stores a request with the next number. This is the only code that writes <see cref="DnsConfigKeys.CacheFlush"/>.
    /// The number comes from the value in the store at this time, not from a local copy: another server can have made a
    /// request since the last look at the store.
    /// </summary>
    /// <remarks>
    /// The storage modules have no conditional write. Two processes that store a request in the same instant can read the
    /// same number: then one request replaces the other, and a server that looks at the store after both sees only the
    /// second one. A server that looks between the two sees the same number with another text and removes all answers.
    /// </remarks>
    public static async ValueTask<DnsCacheFlushRequest> WriteAsync(IDnsIoModule io, DnsNamePattern pattern, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(io);
        ArgumentNullException.ThrowIfNull(pattern);
        await WriteLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            IReadOnlyDictionary<string, string> config = await io.GetConfigAsync(cancellationToken).ConfigureAwait(false);
            long sequence = config.TryGetValue(DnsConfigKeys.CacheFlush, out string? stored) && TryParse(stored, out DnsCacheFlushRequest last) && last.Sequence is > 0 and < long.MaxValue
                ? last.Sequence + 1
                : 1;
            var request = new DnsCacheFlushRequest(sequence, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), pattern);
            await io.SetConfigAsync(DnsConfigKeys.CacheFlush, request.ToConfigValue(), cancellationToken).ConfigureAwait(false);
            return request;
        }
        finally
        {
            WriteLock.Release();
        }
    }
}
