using System.Buffers;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace Tedd.DNS.Client;

/// <summary>
/// The common interface of all DNS client transports: UDP, TCP, TLS, HTTPS, and the composite clients.
/// The contract is "bring your own buffer": the caller owns both the query and the response memory, and a
/// call allocates nothing in the steady state. <see cref="DnsClientExtensions"/> adds the convenient object API.
/// </summary>
public interface IDnsClient : IAsyncDisposable
{
    /// <summary>Sends a complete DNS query message and writes the response message to <paramref name="responseBuffer"/>.</summary>
    /// <param name="query">A complete query message. The memory must stay valid and unchanged until the call completes.</param>
    /// <param name="responseBuffer">The destination. 4096 octets hold every UDP response to a query with the default EDNS(0) size; 65535 octets hold every response.</param>
    /// <param name="cancellationToken">Cancels the query.</param>
    /// <returns>The length of the response.</returns>
    /// <exception cref="DnsTimeoutException">No server answered in time.</exception>
    /// <exception cref="DnsClientException">The transport failed or the response does not fit the buffer.</exception>
    ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default);
}

/// <summary>A DNS query failed in the transport.</summary>
public class DnsClientException : Exception
{
    public DnsClientException(string message) : base(message) { }
    public DnsClientException(string message, Exception? inner) : base(message, inner) { }
}

/// <summary>No response arrived before the timeout.</summary>
public sealed class DnsTimeoutException : DnsClientException
{
    public DnsTimeoutException(string server) : base($"The DNS query to {server} timed out.") { }
}

/// <summary>The response is larger than the caller's response buffer.</summary>
public sealed class DnsResponseTooLargeException : DnsClientException
{
    public DnsResponseTooLargeException(string server, int responseLength, int bufferLength)
        : base($"The response of {responseLength} octets from {server} does not fit the response buffer of {bufferLength} octets.") { }
}

/// <summary>A response in memory rented from the shared array pool. Dispose it to return the memory.</summary>
public struct DnsResponseLease : IDisposable
{
    private byte[]? _buffer;

    internal DnsResponseLease(byte[] buffer, int length)
    {
        _buffer = buffer;
        Length = length;
    }

    public int Length { get; }

    /// <summary>The response message. Do not use it after <see cref="Dispose"/>.</summary>
    public readonly ReadOnlyMemory<byte> Memory => _buffer.AsMemory(0, Length);
    public readonly ReadOnlySpan<byte> Span => _buffer.AsSpan(0, Length);

    /// <summary>Creates an allocation-free reader over the response.</summary>
    public readonly DnsMessageReader CreateReader()
    {
        DnsMessageReader.TryCreate(Span, out DnsMessageReader reader);
        return reader;
    }

    /// <summary>Converts the response to the object model. Allocates.</summary>
    public readonly DnsMessage ToMessage() => DnsMessage.Parse(Span);

    public void Dispose()
    {
        byte[]? buffer = _buffer;
        _buffer = null;
        if (buffer is not null) ArrayPool<byte>.Shared.Return(buffer);
    }
}

/// <summary>Writes query messages without allocation.</summary>
public static class DnsQuery
{
    /// <summary>The largest query this helper writes: header, a 255-octet name, type, class, and an OPT record.</summary>
    public const int MaxLength = DnsHeader.Size + DnsName.MaxWireLength + 4 + 11;

    /// <summary>Writes a query with a random identifier.</summary>
    /// <param name="destination">At least <see cref="MaxLength"/> octets hold every query.</param>
    /// <param name="wireName">The question name in uncompressed wire format.</param>
    /// <param name="udpPayloadSize">The EDNS(0) payload size, or 0 for a query without an OPT record.</param>
    /// <returns>The query length.</returns>
    public static int Write(Span<byte> destination, ReadOnlySpan<byte> wireName, DnsRecordType type, DnsClass cls = DnsClass.IN,
        bool recursionDesired = true, ushort udpPayloadSize = DnsEdns.DefaultUdpPayloadSize, bool dnssecOk = false, bool checkingDisabled = false)
    {
        Span<byte> id = stackalloc byte[2];
        RandomNumberGenerator.Fill(id);
        var header = new DnsHeader();
        if (recursionDesired) header.Flags |= DnsHeaderFlags.RecursionDesired;
        if (checkingDisabled) header.Flags |= DnsHeaderFlags.CheckingDisabled;
        var writer = new DnsMessageWriter(destination, (ushort)((id[0] << 8) | id[1]), header.RawFlags, compress: false);
        if (!writer.TryAddQuestion(wireName, type, cls)) throw new ArgumentException("The destination is too small for the query.", nameof(destination));
        if ((udpPayloadSize != 0 || dnssecOk) && !writer.TryAddOpt(udpPayloadSize == 0 ? DnsEdns.DefaultUdpPayloadSize : udpPayloadSize, dnssecOk: dnssecOk))
            throw new ArgumentException("The destination is too small for the query.", nameof(destination));
        return writer.Complete();
    }

    public static int Write(Span<byte> destination, DnsName name, DnsRecordType type, DnsClass cls = DnsClass.IN,
        bool recursionDesired = true, ushort udpPayloadSize = DnsEdns.DefaultUdpPayloadSize, bool dnssecOk = false, bool checkingDisabled = false)
        => Write(destination, name.Wire, type, cls, recursionDesired, udpPayloadSize, dnssecOk, checkingDisabled);
}

/// <summary>The convenient API on top of <see cref="IDnsClient"/>. These methods allocate.</summary>
public static class DnsClientExtensions
{
    /// <summary>
    /// Forwards a request from another party to this client's servers, in place and without a copy: gives the request a
    /// new random identifier (the original identifier of an untrusted requester must not go upstream), limits its EDNS(0)
    /// payload size to the response buffer, and restores the original identifier in the response.
    /// </summary>
    /// <param name="request">The request. Changed during the call and restored at the end.</param>
    /// <param name="response">The destination for the response.</param>
    /// <returns>The response length.</returns>
    [System.Runtime.CompilerServices.AsyncMethodBuilder(typeof(System.Runtime.CompilerServices.PoolingAsyncValueTaskMethodBuilder<>))]
    public static async ValueTask<int> ForwardAsync(this IDnsClient client, Memory<byte> request, Memory<byte> response, CancellationToken cancellationToken = default)
    {
        if (request.Length < DnsHeader.Size) throw new ArgumentException("The request is shorter than a DNS header.", nameof(request));
        ushort originalId = DnsHeader.ReadId(request.Span);
        DnsHeader.WriteId(request.Span, (ushort)RandomNumberGenerator.GetInt32(65536));
        ushort originalPayloadSize = 0;
        if (response.Length < DnsMessage.MaxLength && DnsMessageInfo.TryGetEdnsPayloadSize(request.Span, out originalPayloadSize, out int payloadOffset)
            && originalPayloadSize > response.Length)
            System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(request.Span[payloadOffset..], (ushort)response.Length);
        else originalPayloadSize = 0;
        try
        {
            int length = await client.QueryAsync(request, response, cancellationToken).ConfigureAwait(false);
            DnsHeader.WriteId(response.Span, originalId);
            return length;
        }
        finally
        {
            DnsHeader.WriteId(request.Span, originalId);
            if (originalPayloadSize != 0 && DnsMessageInfo.TryGetEdnsPayloadSize(request.Span, out _, out int offset))
                System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(request.Span[offset..], originalPayloadSize);
        }
    }

    /// <summary>
    /// Sends a query and returns the response in memory rented from the shared array pool.
    /// Dispose the lease to return the memory.
    /// </summary>
    public static async ValueTask<DnsResponseLease> QueryLeasedAsync(this IDnsClient client, ReadOnlyMemory<byte> query, CancellationToken cancellationToken = default)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(DnsMessage.MaxLength);
        try
        {
            int length = await client.QueryAsync(query, buffer, cancellationToken).ConfigureAwait(false);
            return new DnsResponseLease(buffer, length);
        }
        catch
        {
            ArrayPool<byte>.Shared.Return(buffer);
            throw;
        }
    }

    /// <summary>Sends a query message and returns the parsed response.</summary>
    public static async ValueTask<DnsMessage> QueryAsync(this IDnsClient client, DnsMessage query, CancellationToken cancellationToken = default)
    {
        byte[] queryBuffer = ArrayPool<byte>.Shared.Rent(DnsMessage.MaxLength);
        byte[] responseBuffer = ArrayPool<byte>.Shared.Rent(DnsMessage.MaxLength);
        try
        {
            int queryLength = query.Write(queryBuffer);
            int length = await client.QueryAsync(queryBuffer.AsMemory(0, queryLength), responseBuffer, cancellationToken).ConfigureAwait(false);
            return DnsMessage.Parse(responseBuffer.AsSpan(0, length));
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(queryBuffer);
            ArrayPool<byte>.Shared.Return(responseBuffer);
        }
    }

    /// <summary>Queries one name and type and returns the parsed response.</summary>
    /// <param name="dnssecOk">Request DNSSEC records (the DO bit).</param>
    public static ValueTask<DnsMessage> QueryAsync(this IDnsClient client, string name, DnsRecordType type, DnsClass cls = DnsClass.IN,
        bool dnssecOk = false, CancellationToken cancellationToken = default)
        => client.QueryAsync(DnsMessage.CreateQuery(DnsName.Parse(name), type, cls, edns: true, dnssecOk), cancellationToken);

    public static ValueTask<DnsMessage> QueryAsync(this IDnsClient client, DnsName name, DnsRecordType type, DnsClass cls = DnsClass.IN,
        bool dnssecOk = false, CancellationToken cancellationToken = default)
        => client.QueryAsync(DnsMessage.CreateQuery(name, type, cls, edns: true, dnssecOk), cancellationToken);

    /// <summary>
    /// Resolves a host name to its addresses. Queries A and AAAA in parallel and follows CNAME records in the answers.
    /// </summary>
    /// <param name="family">Limit the result to one address family, or <see cref="AddressFamily.Unspecified"/> for both.</param>
    public static async ValueTask<IPAddress[]> ResolveAsync(this IDnsClient client, string hostName, AddressFamily family = AddressFamily.Unspecified,
        CancellationToken cancellationToken = default)
    {
        if (IPAddress.TryParse(hostName, out IPAddress? literal)) return [literal];
        DnsName name = DnsName.Parse(hostName);
        Task<DnsMessage>? v4 = family is AddressFamily.Unspecified or AddressFamily.InterNetwork
            ? client.QueryAsync(name, DnsRecordType.A, cancellationToken: cancellationToken).AsTask() : null;
        Task<DnsMessage>? v6 = family is AddressFamily.Unspecified or AddressFamily.InterNetworkV6
            ? client.QueryAsync(name, DnsRecordType.AAAA, cancellationToken: cancellationToken).AsTask() : null;
        var addresses = new List<IPAddress>();
        Exception? failure = null;
        foreach (Task<DnsMessage>? task in new[] { v4, v6 })
        {
            if (task is null) continue;
            try
            {
                DnsMessage response = await task.ConfigureAwait(false);
                foreach (DnsRecord record in response.Answers)
                {
                    if (record.Data is ARecordData a) addresses.Add(a.Address);
                    else if (record.Data is AaaaRecordData aaaa) addresses.Add(aaaa.Address);
                }
            }
            catch (DnsClientException e)
            {
                failure = e;
            }
        }
        if (addresses.Count == 0 && failure is not null) throw failure;
        return addresses.ToArray();
    }

    /// <summary>Resolves an address to host names through a PTR query in in-addr.arpa or ip6.arpa.</summary>
    public static async ValueTask<string[]> ResolveReverseAsync(this IDnsClient client, IPAddress address, CancellationToken cancellationToken = default)
    {
        DnsMessage response = await client.QueryAsync(GetReverseName(address), DnsRecordType.PTR, cancellationToken: cancellationToken).ConfigureAwait(false);
        return response.Answers.Where(r => r.Data is NameRecordData { Type: DnsRecordType.PTR }).Select(r => ((NameRecordData)r.Data).Target.ToString()).ToArray();
    }

    /// <summary>The reverse-lookup name of an address, for example "1.2.0.192.in-addr.arpa".</summary>
    public static DnsName GetReverseName(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        byte[] bytes = address.GetAddressBytes();
        var sb = new System.Text.StringBuilder(80);
        if (bytes.Length == 4)
        {
            for (int i = 3; i >= 0; i--) sb.Append(bytes[i]).Append('.');
            sb.Append("in-addr.arpa");
        }
        else
        {
            for (int i = 15; i >= 0; i--)
                sb.Append("0123456789abcdef"[bytes[i] & 0xF]).Append('.').Append("0123456789abcdef"[bytes[i] >> 4]).Append('.');
            sb.Append("ip6.arpa");
        }
        return DnsName.Parse(sb.ToString());
    }
}
