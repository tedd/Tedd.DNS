using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using Tedd.DNS.Client;

namespace Tedd.DNS.Modular;

/// <summary>
/// A server plugin. The server compiles each stored C# script and creates one instance of each public class that
/// implements this interface. The instance lives until the scripts are loaded again, so instance fields and static
/// fields are shared by all requests. All methods can run on many threads at the same time.
/// </summary>
/// <remarks>
/// The request path follows the model of Varnish VCL: <see cref="OnRequestAsync"/> runs for each script in order until one
/// script marks the response as handled, then <see cref="OnResponseAsync"/> runs for each script.
/// Most scripts derive from <see cref="DnsScript"/> and override only the methods they need.
/// </remarks>
public interface IDnsScript
{
    /// <summary>
    /// Runs one time after the script is loaded and before it receives requests. Keep the host, get the stores and lists
    /// the script needs, and register timers here.
    /// </summary>
    ValueTask StartupAsync(IDnsScriptHost host, CancellationToken cancellationToken) => default;

    /// <summary>
    /// Runs for each DNS request. To answer, fill the response and set <see cref="DnsScriptResponse.Handled"/> (the helper
    /// methods of the response do this). To pass the request to the next script, return without a change.
    /// </summary>
    ValueTask OnRequestAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken) => default;

    /// <summary>Runs for each request after the response is known. Use it to write the query log or to change the response.</summary>
    ValueTask OnResponseAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken) => default;

    /// <summary>
    /// Runs one time for each changed synchronization token, and one time for each token at startup with
    /// <see cref="DnsSyncEvent.IsStartup"/> set.
    /// </summary>
    ValueTask OnSyncAsync(DnsSyncEvent syncEvent, CancellationToken cancellationToken) => default;

    /// <summary>Runs when a timer of this script elapses. The server does not start a timer again before this call has ended.</summary>
    ValueTask OnTimerAsync(IDnsScriptTimer timer, CancellationToken cancellationToken) => default;

    /// <summary>Runs when the server observes a host announcement or response on mDNS, LLMNR, or NetBIOS Name Service.</summary>
    ValueTask OnDiscoveryAsync(DnsDiscoveryEvent discoveryEvent, CancellationToken cancellationToken) => default;

    /// <summary>Runs before the script is unloaded.</summary>
    ValueTask ShutdownAsync(CancellationToken cancellationToken) => default;
}

/// <summary>The convenient base class for scripts: it keeps the host and gives each event an empty default.</summary>
public abstract class DnsScript : IDnsScript
{
    /// <summary>The services of the server. Available from <see cref="StartupAsync"/> on.</summary>
    protected IDnsScriptHost Host { get; private set; } = null!;

    ValueTask IDnsScript.StartupAsync(IDnsScriptHost host, CancellationToken cancellationToken)
    {
        Host = host;
        return StartupAsync(cancellationToken);
    }

    /// <inheritdoc cref="IDnsScript.StartupAsync"/>
    public virtual ValueTask StartupAsync(CancellationToken cancellationToken) => default;
    /// <summary>
    /// Optional synchronous fast path for scripts that complete request handling without awaiting.
    /// Return <see langword="true"/> when complete (whether handled or passed through); return <see langword="false"/>
    /// to run <see cref="OnRequestAsync"/>.
    /// </summary>
    [EditorBrowsable(EditorBrowsableState.Advanced)]
    public virtual bool TryOnRequest(DnsScriptRequest request, DnsScriptResponse response) => false;
    /// <inheritdoc/>
    public virtual ValueTask OnRequestAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken) => default;
    /// <inheritdoc/>
    public virtual ValueTask OnResponseAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken) => default;
    /// <inheritdoc/>
    public virtual ValueTask OnSyncAsync(DnsSyncEvent syncEvent, CancellationToken cancellationToken) => default;
    /// <inheritdoc/>
    public virtual ValueTask OnTimerAsync(IDnsScriptTimer timer, CancellationToken cancellationToken) => default;
    /// <inheritdoc/>
    public virtual ValueTask OnDiscoveryAsync(DnsDiscoveryEvent discoveryEvent, CancellationToken cancellationToken) => default;
    /// <inheritdoc/>
    public virtual ValueTask ShutdownAsync(CancellationToken cancellationToken) => default;
}

/// <summary>A local network name-discovery protocol handled by the server.</summary>
public enum DnsDiscoveryProtocol
{
    Mdns = 0,
    Llmnr = 1,
    NetBios = 2,
}

/// <summary>A host announcement, registration, or response observed on mDNS, LLMNR, or NetBIOS Name Service.</summary>
/// <param name="Protocol">The protocol that delivered the announcement.</param>
/// <param name="HostName">The announced host name (for example "nas.local" or "DESKTOP-01").</param>
/// <param name="Address">The IPv4 or IPv6 address announced for the host.</param>
/// <param name="Ttl">The time to live in seconds from the packet, or 0 for a removal/goodbye.</param>
/// <param name="Source">The network endpoint that sent the packet.</param>
/// <param name="IsRemoval">True when the host explicitly withdrew the record (for example mDNS goodbye TTL=0 or NetBIOS Release).</param>
public sealed record DnsDiscoveryEvent(
    DnsDiscoveryProtocol Protocol,
    string HostName,
    IPAddress Address,
    uint Ttl,
    NetEndPoint Source,
    bool IsRemoval = false);

/// <summary>A change of a synchronization token.</summary>
/// <param name="Token">The token name: <c>config</c>, <c>scripts</c>, <c>kv:&lt;store&gt;</c>, <c>list:&lt;store&gt;</c>, or a custom name.</param>
/// <param name="Version">The new version of the token.</param>
/// <param name="IsStartup">True for the calls at startup, where each existing token is reported one time.</param>
public readonly record struct DnsSyncEvent(string Token, long Version, bool IsStartup)
{
    /// <summary>True if the token belongs to the key-value store <paramref name="store"/>.</summary>
    public bool IsKeyValueStore(string store) => Token.Length == DnsSyncTokens.KeyValuePrefix.Length + store.Length
        && Token.StartsWith(DnsSyncTokens.KeyValuePrefix, StringComparison.Ordinal) && Token.EndsWith(store, StringComparison.Ordinal);

    /// <summary>True if the token belongs to the value list <paramref name="store"/>.</summary>
    public bool IsList(string store) => Token.Length == DnsSyncTokens.ListPrefix.Length + store.Length
        && Token.StartsWith(DnsSyncTokens.ListPrefix, StringComparison.Ordinal) && Token.EndsWith(store, StringComparison.Ordinal);

    /// <summary>The store name if the token belongs to a key-value store, else null.</summary>
    public string? KeyValueStore => Token.StartsWith(DnsSyncTokens.KeyValuePrefix, StringComparison.Ordinal) ? Token[DnsSyncTokens.KeyValuePrefix.Length..] : null;

    /// <summary>The store name if the token belongs to a value list, else null.</summary>
    public string? List => Token.StartsWith(DnsSyncTokens.ListPrefix, StringComparison.Ordinal) ? Token[DnsSyncTokens.ListPrefix.Length..] : null;
}

/// <summary>
/// A DNS request as a script sees it. The server reuses the object for later requests: do not keep it, and do not keep
/// its spans, after the event method has returned.
/// </summary>
public sealed class DnsScriptRequest
{
    private readonly byte[] _nameWire = new byte[DnsName.MaxWireLength];
    private readonly char[] _nameChars = new char[DnsName.MaxWireLength * 4];
    private int _nameWireLength;
    private int _nameCharsLength;
    private long _timestamp;
    private string? _nameString;
    private DnsMessage? _message;
    private Dictionary<string, object?>? _items;
    private Memory<byte> _data;
    private NetAddress _remoteAddress;
    private NetEndPoint _localEndPoint;
    private DnsHeader _header;

    /// <summary>End offset of a simple uncompressed non-root single question (0 otherwise), for fast response writers.</summary>
    internal int SimpleQuestionEnd { get; private set; }

    /// <summary>Direct reference to <see cref="RemoteAddress"/> for zero-copy internal callers.</summary>
    internal ref readonly NetAddress RemoteAddressRef
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get => ref _remoteAddress;
    }

    /// <summary>Direct reference to the lower-cased wire name buffer for zero-bounds-check internal callers.</summary>
    internal ref byte QuestionNameWireRef
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get => ref MemoryMarshal.GetArrayDataReference(_nameWire);
    }

    /// <summary>Length in bytes of <see cref="QuestionNameWire"/>.</summary>
    internal int QuestionNameWireLength
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get => _nameWireLength;
    }

    /// <summary>Span over the raw request wire bytes without Span-to-ReadOnlySpan conversion overhead.</summary>
    internal Span<byte> BufferSpan
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get => _data.Span;
    }

    /// <summary>The address of the requester. IPv4-mapped IPv6 addresses are given as IPv4.</summary>
    public NetAddress RemoteAddress => _remoteAddress;
    public int RemotePort { get; private set; }
    /// <summary>The server address that received the request.</summary>
    public NetAddress LocalAddress => _localEndPoint.Address.Unmap();
    public int LocalPort => _localEndPoint.Port;
    public DnsTransportProtocol Protocol { get; private set; }

    /// <summary>The request in wire format.</summary>
    public ReadOnlyMemory<byte> Data => _data;

    /// <summary>The request buffer. <c>ForwardAsync</c> changes the identifier in it during the call and restores it.</summary>
    public Memory<byte> Buffer => _data;

    public DnsHeader Header => _header;

    /// <summary>False if the request has no readable question. The question properties are empty in that case.</summary>
    public bool HasQuestion { get; private set; }
    public DnsRecordType QuestionType { get; private set; }
    public DnsClass QuestionClass { get; private set; }

    /// <summary>The question name in lower-case, uncompressed wire format.</summary>
    public ReadOnlySpan<byte> QuestionNameWire => _nameWire.AsSpan(0, _nameWireLength);

    /// <summary>The question name in lower case without the last period ("example.com"). Empty for the root. No allocation.</summary>
    public ReadOnlySpan<char> QuestionName
    {
        get
        {
            int len = _nameCharsLength;
            if (len < 0) len = FormatQuestionName();
            return _nameChars.AsSpan(0, len);
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private int FormatQuestionName()
    {
        int chars = 0;
        // The root name formats as "." or as nothing; scripts always see it as empty text.
        if (_nameWireLength > 1 && DnsNameWire.TryFormat(_nameWire.AsSpan(0, _nameWireLength), _nameChars, out int formatted))
            chars = formatted;
        _nameCharsLength = chars;
        return chars;
    }

    /// <summary>The question name as a string. The first use for each request allocates the string.</summary>
    public string QuestionNameString => _nameString ??= new string(QuestionName);

    /// <summary>The request as an object model. The first use for each request parses the message and allocates.</summary>
    /// <exception cref="DnsFormatException">The request is malformed.</exception>
    public DnsMessage Message => _message ??= DnsMessage.Parse(_data.Span);

    /// <summary>Values that scripts attach to this request, for example for a later script in the chain.</summary>
    public IDictionary<string, object?> Items => _items ??= [];

    /// <summary>The time of arrival from <see cref="Stopwatch.GetTimestamp"/>.</summary>
    public long Timestamp => _timestamp != 0 ? _timestamp : (_timestamp = Stopwatch.GetTimestamp());

    /// <summary>The time since arrival.</summary>
    public TimeSpan Elapsed => _timestamp != 0 ? Stopwatch.GetElapsedTime(_timestamp) : TimeSpan.Zero;

    /// <summary>True if the requester is in the network <paramref name="network"/>/<paramref name="prefixLength"/>.</summary>
    public bool IsFrom(NetAddress network, int prefixLength) => RemoteAddress.IsInSubnet(network, prefixLength);

    /// <summary>Loads a request into the object. For the server and for tests of scripts.</summary>
    [EditorBrowsable(EditorBrowsableState.Advanced)]
    public void Initialize(NetEndPoint remote, NetEndPoint local, DnsTransportProtocol protocol, Memory<byte> data)
        => Initialize(in remote, in local, protocol, data, captureTimestamp: true);

    /// <summary>Loads a request into a freshly <see cref="Reset"/> server-pooled object, skipping redundant reference clears.</summary>
    [EditorBrowsable(EditorBrowsableState.Advanced)]
    [SkipLocalsInit]
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void InitializePooled(in NetEndPoint remote, in NetEndPoint local, DnsTransportProtocol protocol, Memory<byte> data, bool captureTimestamp)
    {
        _remoteAddress = remote.Address;
        if (_remoteAddress.Length == 16 && _remoteAddress.IsIPv4MappedToIPv6) UnmapRemoteSlow();
        RemotePort = remote.Port;
        _localEndPoint = local;
        Protocol = protocol;
        _data = data;
        _timestamp = captureTimestamp ? Stopwatch.GetTimestamp() : 0;
        _nameCharsLength = -1;
        InitializeQuestionFast(data.Span);
    }

    /// <summary>Loads a request into the object, optionally skipping <see cref="Stopwatch.GetTimestamp"/> when no active script reads it.</summary>
    [EditorBrowsable(EditorBrowsableState.Advanced)]
    [SkipLocalsInit]
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Initialize(in NetEndPoint remote, in NetEndPoint local, DnsTransportProtocol protocol, Memory<byte> data, bool captureTimestamp)
    {
        _remoteAddress = remote.Address;
        if (_remoteAddress.Length == 16 && _remoteAddress.IsIPv4MappedToIPv6) UnmapRemoteSlow();
        RemotePort = remote.Port;
        _localEndPoint = local;
        Protocol = protocol;
        _data = data;
        _timestamp = captureTimestamp ? Stopwatch.GetTimestamp() : 0;
        _nameString = null;
        _message = null;
        if (_items is not null) ClearItemsSlow();
        _nameCharsLength = -1;
        InitializeQuestionFast(data.Span);
    }

    [SkipLocalsInit]
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void InitializeQuestionFast(Span<byte> span)
    {
        int spanLen = span.Length;
        if (spanLen < DnsHeader.Size)
        {
            _header = default;
            ClearQuestionSlow();
            return;
        }
        ref byte src = ref MemoryMarshal.GetReference(span);
        if (BitConverter.IsLittleEndian && Vector128.IsHardwareAccelerated && spanLen >= 16)
        {
            Vector128<byte> hVec = Vector128.Shuffle(
                Vector128.LoadUnsafe(ref src),
                Vector128.Create((byte)1, 0, 3, 2, 5, 4, 7, 6, 9, 8, 11, 10, 12, 13, 14, 15));
            Unsafe.As<DnsHeader, ulong>(ref _header) = hVec.AsUInt64().GetElement(0);
            Unsafe.Add(ref Unsafe.As<DnsHeader, uint>(ref _header), 2) = hVec.AsUInt32().GetElement(2);
        }
        else
        {
            ReadHeaderSlow(ref src);
        }
        ushort qCount = _header.QuestionCount;
        if (qCount == 0)
        {
            ClearQuestionSlow();
            return;
        }

        // Fast path: scan only label length bytes to locate the end of an uncompressed question name, then copy + ASCII-lowercase in one SIMD pass.
        int pos = DnsHeader.Size;
        while (true)
        {
            if (pos >= spanLen) { ClearQuestionSlow(); return; }
            byte labelLen = Unsafe.Add(ref src, pos);
            if (labelLen == 0) { pos++; break; }
            if (labelLen > 63)
            {
                ClearQuestionSlow();
                InitializeQuestionSlow(ref src, spanLen);
                return;
            }
            pos += 1 + labelLen;
        }
        int wireLen = pos - DnsHeader.Size;
        if (wireLen > DnsName.MaxWireLength || pos + 4 > spanLen)
        {
            ClearQuestionSlow();
            return;
        }

        // Label length bytes are in 0..63 (0x00..0x3F), disjoint from ASCII 'A'..'Z' (0x41..0x5A), so folding all bytes is exact.
        // Because pos + 4 <= spanLen, there are at least wireLen + 4 readable bytes at src + DnsHeader.Size, and _nameWire has 255 bytes.
        CopyLowerAscii(ref Unsafe.Add(ref src, DnsHeader.Size), ref MemoryMarshal.GetArrayDataReference(_nameWire), wireLen);
        _nameWireLength = wireLen;
        QuestionType = (DnsRecordType)BinaryPrimitives.ReverseEndianness(Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref src, pos)));
        QuestionClass = (DnsClass)BinaryPrimitives.ReverseEndianness(Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref src, pos + 2)));
        HasQuestion = true;
        // Encodes QuestionCount==1, AnswerCount==0, AuthorityCount==0, AdditionalCount==0, non-root uncompressed name.
        SimpleQuestionEnd = qCount == 1
            && (Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref src, 6)) | Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref src, 10))) == 0
            && wireLen > 1
            ? pos + 4
            : 0;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void ReadHeaderSlow(ref byte src)
    {
        _header.Id = BinaryPrimitives.ReverseEndianness(Unsafe.ReadUnaligned<ushort>(ref src));
        _header.RawFlags = BinaryPrimitives.ReverseEndianness(Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref src, 2)));
        _header.QuestionCount = BinaryPrimitives.ReverseEndianness(Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref src, 4)));
        _header.AnswerCount = BinaryPrimitives.ReverseEndianness(Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref src, 6)));
        _header.AuthorityCount = BinaryPrimitives.ReverseEndianness(Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref src, 8)));
        _header.AdditionalCount = BinaryPrimitives.ReverseEndianness(Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref src, 10)));
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void ClearQuestionSlow()
    {
        _nameWireLength = 0;
        SimpleQuestionEnd = 0;
        QuestionType = 0;
        QuestionClass = 0;
        HasQuestion = false;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void UnmapRemoteSlow() => _remoteAddress = _remoteAddress.Unmap();

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void ClearItemsSlow()
    {
        if (_items!.Count > 0) _items.Clear();
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void CopyLowerAscii(ref byte src, ref byte dst, int len)
    {
        if (Vector256.IsHardwareAccelerated && len >= 32)
        {
            Vector256<byte> vA = Vector256.Create((byte)'A');
            Vector256<byte> vRange = Vector256.Create((byte)('Z' - 'A'));
            Vector256<byte> vBit = Vector256.Create((byte)0x20);
            if (len <= 64)
            {
                Vector256<byte> v0 = Vector256.LoadUnsafe(ref src);
                (v0 | (Vector256.LessThanOrEqual(v0 - vA, vRange) & vBit)).StoreUnsafe(ref dst);
                if (len > 32)
                {
                    nuint last = (nuint)(len - 32);
                    Vector256<byte> v1 = Vector256.LoadUnsafe(ref src, last);
                    (v1 | (Vector256.LessThanOrEqual(v1 - vA, vRange) & vBit)).StoreUnsafe(ref dst, last);
                }
                return;
            }
            nuint i = 0;
            nuint end = (nuint)(len - 32);
            while (i < end)
            {
                Vector256<byte> v = Vector256.LoadUnsafe(ref src, i);
                (v | (Vector256.LessThanOrEqual(v - vA, vRange) & vBit)).StoreUnsafe(ref dst, i);
                i += 32;
            }
            Vector256<byte> tail = Vector256.LoadUnsafe(ref src, end);
            (tail | (Vector256.LessThanOrEqual(tail - vA, vRange) & vBit)).StoreUnsafe(ref dst, end);
            return;
        }
        if (Vector128.IsHardwareAccelerated && len >= 12)
        {
            Vector128<byte> vA = Vector128.Create((byte)'A');
            Vector128<byte> vRange = Vector128.Create((byte)('Z' - 'A'));
            Vector128<byte> vBit = Vector128.Create((byte)0x20);
            Vector128<byte> v0 = Vector128.LoadUnsafe(ref src);
            (v0 | (Vector128.LessThanOrEqual(v0 - vA, vRange) & vBit)).StoreUnsafe(ref dst);
            if (len > 16)
            {
                nuint last = (nuint)(len - 16);
                Vector128<byte> v1 = Vector128.LoadUnsafe(ref src, last);
                (v1 | (Vector128.LessThanOrEqual(v1 - vA, vRange) & vBit)).StoreUnsafe(ref dst, last);
            }
            return;
        }
        for (int i = 0; i < len; i++)
        {
            byte c = Unsafe.Add(ref src, i);
            if ((uint)(c - 'A') <= ('Z' - 'A')) c = (byte)(c | 0x20);
            Unsafe.Add(ref dst, i) = c;
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void InitializeQuestionSlow(ref byte src, int spanLen)
    {
        ReadOnlySpan<byte> span = MemoryMarshal.CreateReadOnlySpan(ref src, spanLen);
        if (!DnsMessageInfo.TryGetQuestion(span, out DnsQuestionView question) || !question.TryGetName(_nameWire, out int length)) return;
        DnsNameWire.ToLower(_nameWire.AsSpan(0, length), _nameWire);
        _nameWireLength = length;
        QuestionType = question.Type;
        QuestionClass = question.Class;
        HasQuestion = true;
    }

    /// <summary>Releases the references to the request memory.</summary>
    [EditorBrowsable(EditorBrowsableState.Advanced)]
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Reset()
    {
        _data = default;
        _message = null;
        _nameString = null;
        if (_items is not null) ClearItemsSlow();
    }
}

/// <summary>
/// The response to a request. Scripts fill it with the helper methods, or write wire data into <see cref="Buffer"/> and
/// set <see cref="Length"/>. The server reuses the object: do not keep it after the event method has returned.
/// </summary>
public sealed class DnsScriptResponse
{
    private DnsScriptRequest _request = null!;
    private Memory<byte> _buffer;

    /// <summary>The memory for the response in wire format.</summary>
    public Memory<byte> Buffer
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get => _buffer;
        private set => _buffer = value;
    }

    /// <summary>Direct reference to the response buffer memory without copying or creating a Span.</summary>
    internal ref readonly Memory<byte> BufferRef
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get => ref _buffer;
    }

    /// <summary>The length of the response in <see cref="Buffer"/>. 0 with <see cref="Handled"/> set sends no response.</summary>
    public int Length { get; set; }

    /// <summary>True: the request is answered, and the scripts later in the chain do not receive <c>OnRequestAsync</c>.</summary>
    public bool Handled { get; set; }

    /// <summary>What happened to the query. The query log stores it.</summary>
    public DnsQueryStatus Status { get; set; }

    /// <summary>A value that the script chooses. The query log stores it.</summary>
    public byte Tag { get; set; }

    /// <summary>The response in wire format.</summary>
    public ReadOnlyMemory<byte> Data => Buffer[..Length];

    /// <summary>The response code, or null if there is no response.</summary>
    public DnsResponseCode? ResponseCode => Length >= DnsHeader.Size ? DnsMessageInfo.GetResponseCode(Buffer.Span[..Length]) : null;

    /// <summary>Answers without records: NODATA for <see cref="DnsResponseCode.NoError"/>, or an error.</summary>
    public void SetEmpty(DnsResponseCode responseCode, DnsQueryStatus status = DnsQueryStatus.Local)
    {
        Length = DnsResponses.WriteEmpty(_request.Data.Span, Buffer.Span, responseCode);
        Status = status;
        Handled = true;
    }

    /// <summary>Answers "the name does not exist".</summary>
    public void SetNxDomain(DnsQueryStatus status = DnsQueryStatus.Local) => SetEmpty(DnsResponseCode.NameError, status);

    /// <summary>Answers "refused".</summary>
    public void SetRefused() => SetEmpty(DnsResponseCode.Refused, DnsQueryStatus.Refused);

    /// <summary>Answers "server failure".</summary>
    public void SetServerFailure() => SetEmpty(DnsResponseCode.ServerFailure, DnsQueryStatus.Error);

    /// <summary>
    /// Answers with one address. An address that does not fit the question type (IPv4 for AAAA, IPv6 for A, or any other
    /// type) gives a response without records.
    /// </summary>
    [SkipLocalsInit]
    [MethodImpl(MethodImplOptions.NoInlining)]
    public void SetAddress(NetAddress address, uint ttl = 60, DnsQueryStatus status = DnsQueryStatus.Local)
    {
        DnsScriptRequest req = _request;
        int addrLen = address.Length;
        int qEnd = req.SimpleQuestionEnd;
        if (qEnd > 0 && ((addrLen == 4 && req.QuestionType == DnsRecordType.A) || (addrLen == 16 && req.QuestionType == DnsRecordType.AAAA)))
        {
            int written = DnsResponses.WriteSingleAddressFast(req.BufferSpan, _buffer.Span, qEnd, req.Header.RawFlags, in address, ttl);
            if (written > 0)
            {
                Length = written;
                Status = status;
                Handled = true;
                return;
            }
        }
        SetAddressSlow(in address, ttl, status);
    }

    [SkipLocalsInit]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private void SetAddressSlow(in NetAddress address, uint ttl, DnsQueryStatus status)
    {
        DnsScriptRequest req = _request;
        Span<byte> bytes = stackalloc byte[16];
        int length = address.WriteBytes(bytes);
        bool fits = (length == 4 && req.QuestionType == DnsRecordType.A) || (length == 16 && req.QuestionType == DnsRecordType.AAAA);
        Length = fits
            ? DnsResponses.WriteAddresses(req.Data.Span, Buffer.Span, bytes[..length], length, ttl)
            : DnsResponses.WriteEmpty(req.Data.Span, Buffer.Span, DnsResponseCode.NoError);
        Status = status;
        Handled = true;
    }

    /// <summary>Answers with the addresses that fit the question type (A or AAAA).</summary>
    public void SetAddresses(ReadOnlySpan<NetAddress> addresses, uint ttl = 60, DnsQueryStatus status = DnsQueryStatus.Local)
    {
        int addressLength = _request.QuestionType == DnsRecordType.AAAA ? 16 : _request.QuestionType == DnsRecordType.A ? 4 : 0;
        Span<byte> bytes = stackalloc byte[Math.Min(addresses.Length, 32) * 16];
        int used = 0;
        if (addressLength != 0)
            foreach (NetAddress address in addresses)
            {
                if (address.Length != addressLength) continue;
                if (used + addressLength > bytes.Length) break;
                used += address.WriteBytes(bytes[used..]);
            }
        Length = used > 0
            ? DnsResponses.WriteAddresses(_request.Data.Span, Buffer.Span, bytes[..used], addressLength, ttl)
            : DnsResponses.WriteEmpty(_request.Data.Span, Buffer.Span, DnsResponseCode.NoError);
        Status = status;
        Handled = true;
    }

    /// <inheritdoc cref="SetAddress(NetAddress, uint, DnsQueryStatus)"/>
    public void SetAddress(IPAddress address, uint ttl = 60, DnsQueryStatus status = DnsQueryStatus.Local) => SetAddress(new NetAddress(address), ttl, status);

    /// <summary>Answers with a message from the object model. The identifier of the request is used.</summary>
    public void SetMessage(DnsMessage message, DnsQueryStatus status = DnsQueryStatus.Local)
    {
        ArgumentNullException.ThrowIfNull(message);
        message.Id = _request.Header.Id;
        Length = message.Write(Buffer.Span);
        Status = status;
        Handled = true;
    }

    /// <summary>Answers with wire data. The identifier of the request is written into it.</summary>
    public void SetData(ReadOnlySpan<byte> response, DnsQueryStatus status = DnsQueryStatus.Local)
    {
        if (response.Length < DnsHeader.Size || response.Length > Buffer.Length) throw new ArgumentException("The response is shorter than a DNS header or longer than the buffer.", nameof(response));
        response.CopyTo(Buffer.Span);
        DnsHeader.WriteId(Buffer.Span, _request.Header.Id);
        Length = response.Length;
        Status = status;
        Handled = true;
    }

    /// <summary>Sends no response.</summary>
    public void Drop(DnsQueryStatus status = DnsQueryStatus.Dropped)
    {
        Length = 0;
        Status = status;
        Handled = true;
    }

    /// <summary>
    /// Sends the request to the servers of <paramref name="client"/> and uses their response. If no server answers, the
    /// response is "server failure".
    /// </summary>
    /// <param name="forwardedStatus">The status for an answer from upstream. An answer from the cache of a <see cref="CachingDnsClient"/> gets <see cref="DnsQueryStatus.Cached"/>.</param>
    /// <returns>True if a server (or the cache) gave the response.</returns>
    /// <remarks>
    /// With a <see cref="CachingDnsClient"/>, the cache settings apply: a quick reply answers from the cache at once and
    /// refreshes the entry in the background, so the script continues without a wait for the upstream servers; and if
    /// the upstream servers fail or answer "server failure", a stale response within the grace period is the answer.
    /// </remarks>
    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    public async ValueTask<bool> ForwardAsync(IDnsClient client, DnsQueryStatus forwardedStatus = DnsQueryStatus.Forwarded, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(client);
        Handled = true;
        if (client is CachingDnsClient cache)
        {
            DnsQueryStatus cachedStatus = forwardedStatus == DnsQueryStatus.Forwarded ? DnsQueryStatus.Cached : forwardedStatus;
            int cached = cache.TryGetCached(_request.Data.Span, Buffer.Span);
            if (cached > 0)
            {
                Length = cached;
                Status = cachedStatus;
                return true;
            }
            int length = 0;
            try
            {
                length = await cache.Upstream.ForwardAsync(_request.Buffer, Buffer, cancellationToken).ConfigureAwait(false);
            }
            catch (DnsClientException)
            {
                // No upstream answer: a stale response, if the cache has one, is the answer.
            }
            if (length == 0 || CachingDnsClient.IsServerFailure(Buffer.Span[..length]))
            {
                int stale = cache.TryGetStale(_request.Data.Span, Buffer.Span);
                if (stale > 0)
                {
                    Length = stale;
                    Status = cachedStatus;
                    return true;
                }
                if (length == 0)
                {
                    SetServerFailure();
                    return false;
                }
            }
            Length = length;
            Status = forwardedStatus;
            return true;
        }
        try
        {
            Length = await client.ForwardAsync(_request.Buffer, Buffer, cancellationToken).ConfigureAwait(false);
            Status = forwardedStatus;
            return true;
        }
        catch (DnsClientException)
        {
            SetServerFailure();
            return false;
        }
    }

    /// <summary>Marks a pre-written wire response as handled without re-entering public wrappers.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal void SetFastResult(int length, DnsQueryStatus status)
    {
        Length = length;
        Status = status;
        Handled = true;
    }

    /// <summary>Removes the response, so that the next script in the chain can answer.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Clear()
    {
        Length = 0;
        Handled = false;
        Status = DnsQueryStatus.Unknown;
        Tag = 0;
    }

    /// <summary>Permanently pairs this response with a reused <see cref="DnsScriptRequest"/> owned by the server.</summary>
    [EditorBrowsable(EditorBrowsableState.Advanced)]
    public void BindRequest(DnsScriptRequest request) => _request = request;

    /// <summary>Prepares a pre-bound response object for a request without rewriting <c>_request</c>.</summary>
    [EditorBrowsable(EditorBrowsableState.Advanced)]
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void InitializeBound(Memory<byte> buffer)
    {
        Buffer = buffer;
        Length = 0;
        Handled = false;
        Status = DnsQueryStatus.Unknown;
        Tag = 0;
    }

    /// <summary>Prepares the object for a request. For the server and for tests of scripts.</summary>
    [EditorBrowsable(EditorBrowsableState.Advanced)]
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Initialize(DnsScriptRequest request, Memory<byte> buffer)
    {
        _request = request;
        Buffer = buffer;
        Clear();
    }

    /// <summary>Releases only the response memory buffer on a pre-bound response object.</summary>
    [EditorBrowsable(EditorBrowsableState.Advanced)]
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void ResetBound()
    {
        Buffer = default;
        Length = 0;
    }

    /// <summary>Releases the references to the request and to the response memory.</summary>
    [EditorBrowsable(EditorBrowsableState.Advanced)]
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Reset()
    {
        Buffer = default;
        Length = 0;
    }
}

/// <summary>The services that the server gives to one script.</summary>
public interface IDnsScriptHost
{
    /// <summary>The name of the script that owns this host object.</summary>
    string ScriptName { get; }

    /// <summary>The name of this server in a cluster.</summary>
    string NodeName { get; }

    /// <summary>
    /// The DNS client of the resolution mode (<see cref="DnsConfigKeys.Resolution"/>): <see cref="ForwardClient"/> in
    /// mode "forward", <see cref="GetRootClient"/> in mode "recursive". With the response cache if it is on.
    /// </summary>
    IDnsClient Client { get; }

    /// <summary>The DNS client for the configured upstream servers (<see cref="DnsConfigKeys.Upstreams"/>) in both resolution modes, with the response cache if it is on.</summary>
    IDnsClient ForwardClient { get; }

    /// <summary>
    /// The DNS client that resolves from the root servers (<see cref="DnsConfigKeys.RootServers"/>) in both resolution
    /// modes, with the response cache if it is on. Each zone on the way has a step cache with the same settings.
    /// </summary>
    /// <param name="dnssec">
    /// True: validate DNSSEC, and answer "server failure" for a bogus answer. False: do not validate. Null: the setting
    /// <see cref="DnsConfigKeys.RecursionDnssec"/>.
    /// </param>
    IDnsClient GetRootClient(bool? dnssec = null);

    /// <summary>
    /// Resolves a question from the root servers and validates DNSSEC, whatever the setting, and gives the answer with
    /// its status (secure, insecure, bogus, or indeterminate) to the script, which decides what to send. A bogus answer
    /// is returned too. The answer has the DNSSEC records. <see cref="DnsScriptResponse.SetMessage"/> sends it.
    /// </summary>
    ValueTask<DnssecResult> ResolveValidatedAsync(DnsName name, DnsRecordType type, CancellationToken cancellationToken = default);

    /// <summary>
    /// A DNS client for other servers, for example <c>"10.0.0.1, tls://9.9.9.9#dns.quad9.net"</c>. The server keeps one
    /// client for each server text and disposes it; scripts must not dispose it. The text "root" gives
    /// <see cref="GetRootClient"/> with the DNSSEC setting.
    /// </summary>
    IDnsClient GetClient(string servers);

    /// <summary>The configuration values.</summary>
    IDnsScriptConfig Config { get; }

    /// <summary>The query log.</summary>
    IDnsQueryLog Log { get; }

    /// <summary>The timers of this script.</summary>
    IDnsScriptTimers Timers { get; }

    /// <summary>Objects that all scripts share. The content survives until the scripts are loaded again.</summary>
    ConcurrentDictionary<string, object> Shared { get; }

    /// <summary>
    /// Gets a key-value store with a local copy of its data. The first call for a store loads it. The server loads the
    /// data again when the token <c>kv:&lt;store&gt;</c> changes, so a script can keep the object.
    /// </summary>
    ValueTask<IKeyValueStore> GetStoreAsync(string store, CancellationToken cancellationToken = default);

    /// <summary>
    /// Gets a value list with a local copy of its data. The first call for a list loads it. The server loads the data
    /// again when the token <c>list:&lt;store&gt;</c> changes, so a script can keep the object.
    /// </summary>
    ValueTask<IValueList> GetListAsync(string store, CancellationToken cancellationToken = default);

    /// <summary>
    /// Changes a synchronization token. Each server of the cluster, this one included, then calls
    /// <see cref="IDnsScript.OnSyncAsync"/> of each script one time at its next poll.
    /// </summary>
    ValueTask<long> TouchSyncTokenAsync(string name, CancellationToken cancellationToken = default);

    /// <summary>Writes a diagnostic message to the server output.</summary>
    void Trace(string message);
}

/// <summary>Read access to the configuration values, with a local copy that the server keeps current.</summary>
public interface IDnsScriptConfig
{
    /// <summary>The value of the key, or null.</summary>
    string? this[string key] { get; }

    string Get(string key, string defaultValue);
    int GetInt32(string key, int defaultValue);
    long GetInt64(string key, long defaultValue);
    bool GetBoolean(string key, bool defaultValue);

    /// <summary>A copy of all values.</summary>
    IReadOnlyDictionary<string, string> GetAll();

    /// <summary>Stores a value for the full cluster. Null removes the key.</summary>
    ValueTask SetAsync(string key, string? value, CancellationToken cancellationToken = default);
}

/// <summary>
/// A key-value store ("id, store, key, value") with a local copy. Reads use the copy and do not touch the storage module.
/// Writes go to the storage module, change the copy, and change the synchronization token of the store.
/// </summary>
public interface IKeyValueStore
{
    string Name { get; }
    int Count { get; }

    /// <summary>The value of the key, or null.</summary>
    string? this[string key] { get; }

    bool TryGetValue(string key, out string value);

    /// <summary>A lookup without a string allocation.</summary>
    bool TryGetValue(ReadOnlySpan<char> key, out string value);

    bool ContainsKey(ReadOnlySpan<char> key);

    /// <summary>A snapshot of all pairs.</summary>
    IReadOnlyCollection<KeyValuePair<string, string>> GetAll();

    ValueTask SetAsync(string key, string value, CancellationToken cancellationToken = default);
    ValueTask<bool> RemoveAsync(string key, CancellationToken cancellationToken = default);

    /// <summary>Loads the data again from the storage module.</summary>
    ValueTask ReloadAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// A value list ("id, store, value") with a local copy. The copy gives four views of the values, each built at first use
/// and kept until the list changes: the values in order, a case-insensitive set, compiled regular expressions, and
/// wildcard patterns.
/// </summary>
public interface IValueList
{
    string Name { get; }
    int Count { get; }

    /// <summary>A snapshot of the values in storage order.</summary>
    IReadOnlyList<string> Values { get; }

    /// <summary>True if the list has the value (ASCII case is ignored). No allocation.</summary>
    bool Contains(ReadOnlySpan<char> value);

    /// <summary>
    /// True if the list has the domain name or one of its parent domains: for "a.b.example.com" the list is searched for
    /// "a.b.example.com", "b.example.com", "example.com", and "com". No allocation.
    /// </summary>
    bool ContainsDomain(ReadOnlySpan<char> name);

    /// <summary>
    /// True if one of the values, used as a regular expression (case is ignored), matches the input. The expressions are
    /// compiled one time. Values that are not valid expressions are ignored; see <see cref="InvalidPatterns"/>. No allocation.
    /// </summary>
    bool IsRegexMatch(ReadOnlySpan<char> input);

    /// <summary>The values that are not valid regular expressions. Empty until the first use of <see cref="IsRegexMatch"/>.</summary>
    IReadOnlyList<string> InvalidPatterns { get; }

    /// <summary>
    /// True if one of the values, used as a wildcard pattern, matches the full input (ASCII case is ignored). In a pattern
    /// <c>*</c> is zero or more characters and <c>?</c> is one character: "*.example.com" matches "a.b.example.com" but not
    /// "example.com". Values without a wildcard and values of the form "*.name" are found in a set; the other patterns
    /// are tried one by one. No allocation.
    /// </summary>
    bool IsWildcardMatch(ReadOnlySpan<char> input);

    ValueTask AddAsync(string value, CancellationToken cancellationToken = default);
    ValueTask AddRangeAsync(IEnumerable<string> values, CancellationToken cancellationToken = default);
    ValueTask<int> RemoveAsync(string value, CancellationToken cancellationToken = default);
    ValueTask ReplaceAsync(IEnumerable<string> values, CancellationToken cancellationToken = default);

    /// <summary>Loads the data again from the storage module.</summary>
    ValueTask ReloadAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// The compact query log. A call writes one record into a memory buffer; the server stores the buffer through the storage
/// module at regular intervals, when it is full, and at shutdown. A script decides which requests are logged.
/// </summary>
public interface IDnsQueryLog
{
    /// <summary>False if the log is off in the configuration. <see cref="Write"/> then does nothing.</summary>
    bool Enabled { get; }

    /// <summary>Writes a record for the request with the current content of the response. No allocation.</summary>
    void Write(DnsScriptRequest request, DnsScriptResponse response);

    /// <summary>Stores all buffered records now.</summary>
    ValueTask FlushAsync(CancellationToken cancellationToken = default);
}

/// <summary>The timers of one script. The server calls <see cref="IDnsScript.OnTimerAsync"/> when a timer elapses.</summary>
public interface IDnsScriptTimers
{
    /// <summary>Adds a timer, or replaces the timer with the same name.</summary>
    /// <param name="interval">The time between calls. The minimum is 10 ms. There is no maximum.</param>
    /// <param name="start">False: the timer waits for <see cref="IDnsScriptTimer.Start"/>.</param>
    IDnsScriptTimer Add(string name, TimeSpan interval, bool start = true);

    IDnsScriptTimer? Get(string name);

    /// <summary>Stops and removes a timer.</summary>
    bool Remove(string name);

    IReadOnlyCollection<IDnsScriptTimer> All { get; }
}

/// <summary>A timer of a script.</summary>
public interface IDnsScriptTimer
{
    string Name { get; }

    /// <summary>The time between calls. A change applies from the next call.</summary>
    TimeSpan Interval { get; set; }

    bool IsRunning { get; }

    /// <summary>The number of completed calls.</summary>
    long Count { get; }

    void Start();
    void Stop();
}

/// <summary>The configuration keys that the server reads. Scripts and user interfaces can use other keys.</summary>
public static class DnsConfigKeys
{
    /// <summary>The listen endpoints, separated by commas, spaces, or line breaks. Default <see cref="DefaultListen"/>.</summary>
    public const string Listen = "server.listen";
    /// <summary>The DNS-over-HTTPS endpoints (address:port), separated like <see cref="Listen"/>. Default: none.</summary>
    public const string DohListen = "server.doh";
    /// <summary>
    /// "true" (default) or "false": DNS over HTTPS on the addresses of <see cref="DohListen"/>. "false" stops it and
    /// keeps the addresses. The start-up override of the addresses turns it on for its process.
    /// </summary>
    public const string DohEnabled = "server.dohEnabled";
    /// <summary>
    /// The HTTP versions of DNS over HTTPS: "http1", "http2", "http3", separated by commas or spaces. Default
    /// <see cref="DefaultDohProtocols"/>. HTTP/3 uses UDP on the same port number and needs QUIC support of the system.
    /// </summary>
    public const string DohProtocols = "server.dohProtocols";
    /// <summary>The upstream servers for <see cref="IDnsScriptHost.ForwardClient"/>. Default <see cref="DefaultUpstreams"/>.</summary>
    public const string Upstreams = "server.upstreams";
    /// <summary>
    /// How queries are sent when multiple upstream servers are configured:
    /// <see cref="UpstreamModeFailover"/> (primary with failover),
    /// <see cref="UpstreamModeRoundRobin"/> (rotate across servers), or
    /// <see cref="UpstreamModeParallel"/> (send to all and accept the first valid answer; the default,
    /// <see cref="DefaultUpstreamMode"/>).
    /// </summary>
    public const string UpstreamMode = "server.upstreamMode";
    /// <summary>
    /// The resolution mode of <see cref="IDnsScriptHost.Client"/>: "recursive" (the default,
    /// <see cref="DefaultResolution"/>) resolves the questions from the root servers; "forward" sends them to the
    /// upstream servers.
    /// </summary>
    public const string Resolution = "server.resolution";
    /// <summary>
    /// The root servers for the recursive resolution: IP addresses with an optional port, separated like <see cref="Listen"/>.
    /// An absent or empty value means the root servers of IANA (RootServerHints.Default), so that a later update of that
    /// list applies.
    /// </summary>
    public const string RootServers = "recursion.rootServers";
    /// <summary>"true" or "false" (default): validate DNSSEC in the recursive resolution, and answer "server failure" for a bogus answer.</summary>
    public const string RecursionDnssec = "recursion.dnssec";
    /// <summary>"true" or "false" (default): use the IPv6 addresses of the root servers and of the name servers.</summary>
    public const string RecursionIPv6 = "recursion.ipv6";
    /// <summary>
    /// QNAME minimisation: a name server gets only the labels that it needs, for names of up to this number of labels
    /// (the root servers get one label, the servers of a top-level domain two). Longer names go in full. Default
    /// <see cref="DefaultMinimiseLabels"/>; 0 is off.
    /// </summary>
    public const string RecursionMinimiseLabels = "recursion.minimiseLabels";
    /// <summary>The interval of the synchronization token poll in seconds. Default 60.</summary>
    public const string SyncSeconds = "server.syncSeconds";
    /// <summary>What a request gets that no script handled: "refused" (default), "servfail", or "drop".</summary>
    public const string Unhandled = "server.unhandled";
    /// <summary>The TLS certificate (PKCS #12, base64) for DNS over TLS and HTTPS. The server creates a self-signed one if the key is absent.</summary>
    public const string Certificate = "server.certificate";
    /// <summary>"true" (default) or "false": the response cache of <see cref="IDnsScriptHost.Client"/>.</summary>
    public const string CacheEnabled = "cache.enabled";
    /// <summary>
    /// The maximum number of cached responses, 16 or more. Default <see cref="DefaultCacheMaxEntries"/>. A count as text
    /// is also read (<see cref="DnsCount"/>: "125k", "10m").
    /// </summary>
    public const string CacheMaxEntries = "cache.maxEntries";
    /// <summary>
    /// The grace period in seconds after a cached response expires: the response stays in the cache for this time. With
    /// <see cref="CacheQuickReply"/> it is the answer at once and gets a refresh. Without it, a query for an expired
    /// response goes upstream first; if the upstream servers fail, the stale response is the answer. Default <see cref="DefaultCacheStaleSeconds"/> (three days).
    /// 0 removes responses at expiry.
    /// </summary>
    public const string CacheStaleSeconds = "cache.staleSeconds";
    /// <summary>
    /// "true" (default, <see cref="DefaultCacheQuickReply"/>) or "false": quick reply (serve stale). An expired response in
    /// the cache is the answer at once, and a refresh of the entry starts in the background at the same time.
    /// </summary>
    public const string CacheQuickReply = "cache.quickReply";
    /// <summary>The default of <see cref="CacheQuickReply"/>: on.</summary>
    public const bool DefaultCacheQuickReply = true;
    /// <summary>
    /// With quick reply: the longest time since expiry for an answer from the cache with a refresh. An absent value is the
    /// grace period (<see cref="CacheStaleSeconds"/>): each response that the cache still keeps is served.
    /// </summary>
    public const string CacheQuickReplySeconds = "cache.quickReplySeconds";
    /// <summary>
    /// Early refresh: the age in seconds at which a cached response that is not expired is the answer and gets a refresh in
    /// the background. Independent of quick reply. Default <see cref="DefaultCacheRefreshAgeSeconds"/>. 0 is off.
    /// </summary>
    public const string CacheRefreshAgeSeconds = "cache.refreshAgeSeconds";
    /// <summary>The default of <see cref="CacheRefreshAgeSeconds"/>: one hour.</summary>
    public const long DefaultCacheRefreshAgeSeconds = 3_600;
    /// <summary>
    /// Keep often used domains fresh: the number of most used cached answers that the server refreshes in the background
    /// in the last minute before they expire (checked every 30 seconds), without a request. Default
    /// <see cref="DefaultCacheKeepFreshCount"/>. 0 is off.
    /// </summary>
    public const string CacheKeepFreshCount = "cache.keepFreshCount";
    /// <summary>The default of <see cref="CacheKeepFreshCount"/>.</summary>
    public const int DefaultCacheKeepFreshCount = 1_000;
    /// <summary>The interval in seconds of the removal of responses past their grace period. Default 60.</summary>
    public const string CacheCleanupSeconds = "cache.cleanupSeconds";
    /// <summary>
    /// "true" (default) or "false": keep the response cache in the storage module, so that it stays over a restart and the
    /// servers of a cluster share it. Only for a storage module that has a shared cache store (the database modules).
    /// </summary>
    public const string CacheShare = "cache.share";
    /// <summary>
    /// The delay in seconds between two writes of the changed responses to the storage module. Default
    /// <see cref="DefaultCacheShareWriteSeconds"/> (five minutes). A flush of the cache, a change of this delay, and a stop
    /// of the server write at once.
    /// </summary>
    public const string CacheShareWriteSeconds = "cache.shareWriteSeconds";
    /// <summary>
    /// A request to flush the response caches: a unique value, a space, and a name pattern ("*" for all answers; see
    /// DnsNamePattern). Each server flushes when the value changes; the value that a server finds at start does nothing.
    /// </summary>
    public const string CacheFlush = "server.cacheFlush";
    /// <summary>
    /// "true" (default) or "false": emergency mode. The server keeps the name servers of the zones up to
    /// <see cref="EmergencyLevel"/> (and with "all" every answer) in an emergency cache without expiry, and uses them
    /// when the servers above them do not answer, for example when the servers of a top-level domain are attacked.
    /// "false" empties the emergency cache.
    /// </summary>
    public const string EmergencyEnabled = "emergency.enabled";
    /// <summary>The default of <see cref="EmergencyEnabled"/>: on.</summary>
    public const bool DefaultEmergencyEnabled = true;
    /// <summary>The default of <see cref="EmergencyLevel"/>: "1", the name servers of the top-level domains.</summary>
    public const string DefaultEmergencyLevel = "1";
    /// <summary>
    /// The depth of the emergency cache: "1" (default) the name servers of the top-level domains, "2" also those of the
    /// domains, <see cref="EmergencyLevelAll"/> the name servers of every zone and every answer, for ever.
    /// </summary>
    public const string EmergencyLevel = "emergency.level";
    /// <summary>The value of <see cref="EmergencyLevel"/> that keeps everything.</summary>
    public const string EmergencyLevelAll = "all";
    /// <summary>
    /// "true" or "false" (default): forced emergency mode. The emergency cache answers at once, without a question to the
    /// servers that it replaces. "false" uses it only after those servers fail (no answer in time, or server failure).
    /// </summary>
    public const string EmergencyForce = "emergency.force";
    /// <summary>"true" (default) or "false": the query log.</summary>
    public const string LogEnabled = "log.enabled";
    /// <summary>The interval of the query log flush in seconds. Default 5.</summary>
    public const string LogFlushSeconds = "log.flushSeconds";
    /// <summary>The size of one query log buffer in octets. Default 262144.</summary>
    public const string LogBufferBytes = "log.bufferBytes";
    /// <summary>The largest response that the log stores in full; of a longer response only the header is stored. Default 512. 0 stores only headers.</summary>
    public const string LogResponseBytes = "log.responseBytes";
    /// <summary>The age in days at which the server deletes query log data. Default 30. 0 keeps the data.</summary>
    public const string LogRetentionDays = "log.retentionDays";
    /// <summary>
    /// How often the server runs storage maintenance (vacuum, index rebuild, statistics update, or journal compaction):
    /// "never", "daily", "weekly", "monthly" (default), or "yearly".
    /// </summary>
    public const string StorageMaintenanceInterval = "storage.maintenanceInterval";
    /// <summary>The default value of <see cref="StorageMaintenanceInterval"/>.</summary>
    public const string DefaultStorageMaintenanceInterval = "monthly";
    /// <summary>"true" or "false" (default): listen for mDNS (RFC 6762, UDP 5353) announcements and queries on the local network.</summary>
    public const string MdnsEnabled = "discovery.mdns.enabled";
    /// <summary>"true" or "false" (default): listen for LLMNR (RFC 4795, UDP 5355) responses and queries on the local network.</summary>
    public const string LlmnrEnabled = "discovery.llmnr.enabled";
    /// <summary>"true" or "false" (default): listen for NetBIOS Name Service (RFC 1001/1002, UDP 137) registrations and queries on the local network.</summary>
    public const string NetBiosEnabled = "discovery.netbios.enabled";
    /// <summary>"true" (default) or "false": automatically answer forward DNS (A and AAAA) for discovered network hosts.</summary>
    public const string DiscoveryAutoForward = "discovery.autoForward";
    /// <summary>"true" (default) or "false": automatically answer reverse DNS (PTR) for discovered network hosts.</summary>
    public const string DiscoveryAutoReverse = "discovery.autoReverse";
    /// <summary>The domain suffix appended to discovered host names (default <see cref="DefaultDiscoveryDomain"/>).</summary>
    public const string DiscoveryDomain = "discovery.domain";
    /// <summary>The TTL in seconds for DNS answers from discovered hosts (0 to <see cref="MaxTtl"/>; default <see cref="DefaultDiscoveryTtl"/>).</summary>
    public const string DiscoveryTtl = "discovery.ttl";
    /// <summary>Interval in seconds between active mDNS DNS-SD browse queries (default <see cref="DefaultDiscoveryBrowseSeconds"/>; 0 is passive only).</summary>
    public const string DiscoveryBrowseSeconds = "discovery.browseSeconds";

    public const string DefaultListen = "*";
    public const string DefaultDohProtocols = "http1, http2";
    /// <summary>The default of <see cref="Upstreams"/>: the IPv4 servers of Cloudflare, Google, and OpenDNS.</summary>
    public const string DefaultUpstreams = "1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4, 208.67.222.222, 208.67.220.220";
    public const string DefaultDiscoveryDomain = "home.lan";
    public const int DefaultDiscoveryTtl = 300;
    /// <summary>
    /// The largest TTL in seconds that a setting can have: 2147483647, the largest TTL of the DNS protocol (RFC 2181
    /// section 8). No setting of a TTL has a smaller limit.
    /// </summary>
    public const int MaxTtl = int.MaxValue;
    public const int DefaultDiscoveryBrowseSeconds = 300;
    /// <summary>The value of <see cref="Resolution"/> for the upstream servers.</summary>
    public const string ResolutionForward = "forward";
    /// <summary>The value of <see cref="Resolution"/> for the resolution from the root servers.</summary>
    public const string ResolutionRecursive = "recursive";
    /// <summary>The default of <see cref="Resolution"/>: the resolution from the root servers.</summary>
    public const string DefaultResolution = ResolutionRecursive;
    /// <summary>The value of <see cref="UpstreamMode"/> for primary with failover.</summary>
    public const string UpstreamModeFailover = "failover";
    /// <summary>The value of <see cref="UpstreamMode"/> for round-robin across upstream servers.</summary>
    public const string UpstreamModeRoundRobin = "round-robin";
    /// <summary>The value of <see cref="UpstreamMode"/> for sending to all upstream servers and accepting the first valid answer.</summary>
    public const string UpstreamModeParallel = "parallel";
    /// <summary>The default of <see cref="UpstreamMode"/>: send to all upstream servers.</summary>
    public const string DefaultUpstreamMode = UpstreamModeParallel;
    /// <summary>The default of <see cref="RecursionMinimiseLabels"/>: the root, the top-level domain, and the domain below it.</summary>
    public const int DefaultMinimiseLabels = 3;
    /// <summary>The default of <see cref="CacheMaxEntries"/>: 100000 responses.</summary>
    public const int DefaultCacheMaxEntries = 100_000;
    /// <summary>The default of <see cref="CacheShareWriteSeconds"/>: five minutes.</summary>
    public const int DefaultCacheShareWriteSeconds = 300;
    /// <summary>The default of <see cref="CacheStaleSeconds"/>: three days.</summary>
    public const long DefaultCacheStaleSeconds = 259_200;
}
