using System.Buffers.Binary;
using System.ComponentModel;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics.X86;

namespace Tedd.DNS;

/// <summary>
/// An IPv4 or IPv6 address as a value type. Unlike <see cref="IPAddress"/> it needs no heap allocation,
/// so a server can pass it to a handler for every packet.
/// </summary>
[StructLayout(LayoutKind.Auto)]
public readonly struct NetAddress : IEquatable<NetAddress>, IComparable<NetAddress>, ISpanFormattable
{
    private static readonly ulong s_hashSeed = (ulong)Random.Shared.NextInt64();

    private readonly ulong _high;
    private readonly ulong _low;
    private readonly uint _scopeId;
    private readonly byte _length;

    private NetAddress(ulong high, ulong low, byte length, uint scopeId)
    {
        _high = high;
        _low = low;
        _length = length;
        _scopeId = scopeId;
    }

    /// <summary>Creates an address from 4 or 16 octets in network order.</summary>
    public NetAddress(ReadOnlySpan<byte> bytes, uint scopeId = 0)
    {
        if (bytes.Length == 4)
        {
            _high = (ulong)BinaryPrimitives.ReadUInt32BigEndian(bytes) << 32;
            _low = 0;
            _length = 4;
            _scopeId = 0;
        }
        else if (bytes.Length == 16)
        {
            _high = BinaryPrimitives.ReadUInt64BigEndian(bytes);
            _low = BinaryPrimitives.ReadUInt64BigEndian(bytes[8..]);
            _length = 16;
            _scopeId = scopeId;
        }
        else throw new ArgumentException("An address has 4 or 16 octets.", nameof(bytes));
    }

    public NetAddress(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        Span<byte> bytes = stackalloc byte[16];
        address.TryWriteBytes(bytes, out int written);
        this = new NetAddress(bytes[..written], written == 16 ? (uint)address.ScopeId : 0);
    }

    /// <summary>The value is not an address (the default value).</summary>
    public bool IsEmpty => _length == 0;
    public bool IsIPv4 => _length == 4;
    public bool IsIPv6 => _length == 16;
    public AddressFamily AddressFamily => _length == 4 ? AddressFamily.InterNetwork : _length == 16 ? AddressFamily.InterNetworkV6 : AddressFamily.Unspecified;

    /// <summary>The number of address octets: 0, 4, or 16.</summary>
    public int Length => _length;
    public uint ScopeId => _scopeId;

    /// <summary>True for an IPv4-mapped IPv6 address (::ffff:a.b.c.d).</summary>
    public bool IsIPv4MappedToIPv6 => _length == 16 && _high == 0 && (_low >> 32) == 0xFFFF;

    /// <summary>Converts an IPv4-mapped IPv6 address to IPv4. Other addresses are returned as they are.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public NetAddress Unmap() => IsIPv4MappedToIPv6 ? new NetAddress(_low << 32, 0, 4, 0) : this;

    public bool IsLoopback => _length == 4 ? (_high >> 56) == 127 : _length == 16 && ((_high == 0 && _low == 1) || (IsIPv4MappedToIPv6 && ((_low >> 24) & 0xFF) == 127));

    /// <summary>Writes the address octets in network order and returns the count.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public int WriteBytes(Span<byte> destination)
    {
        if (_length == 4)
        {
            BinaryPrimitives.WriteUInt32BigEndian(destination, (uint)(_high >> 32));
            return 4;
        }
        if (_length == 16)
        {
            BinaryPrimitives.WriteUInt64BigEndian(destination, _high);
            BinaryPrimitives.WriteUInt64BigEndian(destination[8..], _low);
            return 16;
        }
        return 0;
    }

    /// <summary>Writes 4 or 16 address octets in network order directly to a pre-validated destination reference without creating a Span.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal void WriteBytesUnchecked(ref byte dst)
    {
        if (_length == 4)
        {
            Unsafe.WriteUnaligned(ref dst, BinaryPrimitives.ReverseEndianness((uint)(_high >> 32)));
        }
        else if (_length == 16)
        {
            Unsafe.WriteUnaligned(ref dst, BinaryPrimitives.ReverseEndianness(_high));
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref dst, 8), BinaryPrimitives.ReverseEndianness(_low));
        }
    }

    public byte[] GetAddressBytes()
    {
        byte[] bytes = new byte[_length];
        WriteBytes(bytes);
        return bytes;
    }

    /// <summary>True if the first <paramref name="prefixLength"/> bits of both addresses are equal and the families match.</summary>
    public bool IsInSubnet(NetAddress network, int prefixLength)
    {
        // The empty value is not an address, so it is in no subnet (not even in the empty network with prefix 0).
        if (_length == 0 || _length != network._length || prefixLength < 0 || prefixLength > _length * 8) return false;
        if (prefixLength == 0) return true;
        if (prefixLength <= 64) return (_high ^ network._high) >> (64 - prefixLength) == 0;
        return _high == network._high && (prefixLength == 128 ? _low == network._low : (_low ^ network._low) >> (128 - prefixLength) == 0);
    }

    /// <summary>Converts to <see cref="IPAddress"/>. Allocates.</summary>
    public IPAddress ToIPAddress()
    {
        Span<byte> bytes = stackalloc byte[16];
        int n = WriteBytes(bytes);
        return n == 16 ? new IPAddress(bytes, _scopeId) : n == 4 ? new IPAddress(bytes[..4]) : IPAddress.None;
    }

    public static bool TryParse(ReadOnlySpan<char> text, out NetAddress address)
    {
        if (IPAddress.TryParse(text, out IPAddress? ip))
        {
            address = new NetAddress(ip);
            return true;
        }
        address = default;
        return false;
    }

    public static NetAddress Parse(ReadOnlySpan<char> text)
        => TryParse(text, out NetAddress a) ? a : throw new FormatException($"'{text}' is not an IP address.");

    public static implicit operator NetAddress(IPAddress address) => new(address);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool Equals(NetAddress other) => _length == other._length && _high == other._high && (_length == 4 || (_low == other._low && _scopeId == other._scopeId));

    /// <summary>By-reference equality check avoiding 24-byte struct copies on hot lookup paths.</summary>
    [EditorBrowsable(EditorBrowsableState.Advanced)]
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool Equals(in NetAddress other) => _length == other._length && _high == other._high && (_length == 4 || (_low == other._low && _scopeId == other._scopeId));
    public override bool Equals(object? obj) => obj is NetAddress a && Equals(a);
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public override int GetHashCode() => (int)ComputeHash(s_hashSeed);

    /// <summary>Computes a non-zero 32-bit hash using a caller-supplied seed, avoiding static initialization checks on hot paths.</summary>
    [EditorBrowsable(EditorBrowsableState.Advanced)]
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public uint ComputeHash(ulong seed)
    {
        if (Sse42.X64.IsSupported)
        {
            ulong c = Sse42.X64.Crc32(seed, _high);
            if (_length != 4)
                c = Sse42.X64.Crc32(Sse42.X64.Crc32(c, _low), _scopeId | ((uint)_length << 24));
            uint r = (uint)c;
            return r == 0 ? 1u : r;
        }
        ulong h = (_high ^ seed) * 0x9E3779B97F4A7C15UL ^ _low;
        h = (h ^ (h >> 30)) * 0xBF58476D1CE4E5B9UL ^ _length;
        uint res = (uint)(h ^ (h >> 31));
        return res == 0 ? 1u : res;
    }
    public static bool operator ==(NetAddress a, NetAddress b) => a.Equals(b);
    public static bool operator !=(NetAddress a, NetAddress b) => !a.Equals(b);

    public int CompareTo(NetAddress other)
    {
        int cmp = _length.CompareTo(other._length);
        if (cmp != 0) return cmp;
        cmp = _high.CompareTo(other._high);
        if (cmp != 0) return cmp;
        cmp = _low.CompareTo(other._low);
        return cmp != 0 ? cmp : _scopeId.CompareTo(other._scopeId);
    }

    public bool TryFormat(Span<char> destination, out int charsWritten, ReadOnlySpan<char> format = default, IFormatProvider? provider = default)
    {
        if (_length == 0)
        {
            charsWritten = 0;
            return true;
        }
        if (_length == 4)
            return TryFormatIPv4((uint)(_high >> 32), destination, out charsWritten);
        return TryFormatIPv6(destination, out charsWritten);
    }

    private static bool TryFormatIPv4(uint value, Span<char> destination, out int charsWritten)
    {
        int pos = 0;
        for (int i = 0; i < 4; i++)
        {
            if (i > 0)
            {
                if (pos >= destination.Length) { charsWritten = 0; return false; }
                destination[pos++] = '.';
            }
            byte octet = (byte)(value >> (24 - i * 8));
            if (!octet.TryFormat(destination[pos..], out int w)) { charsWritten = 0; return false; }
            pos += w;
        }
        charsWritten = pos;
        return true;
    }

    private bool TryFormatIPv6(Span<char> destination, out int charsWritten)
    {
        int pos = 0;
        if (IsIPv4MappedToIPv6)
        {
            ReadOnlySpan<char> prefix = "::ffff:";
            if (destination.Length < prefix.Length) { charsWritten = 0; return false; }
            prefix.CopyTo(destination);
            pos = prefix.Length;
            if (!TryFormatIPv4((uint)_low, destination[pos..], out int v4Written)) { charsWritten = 0; return false; }
            pos += v4Written;
        }
        else
        {
            Span<ushort> groups = stackalloc ushort[8];
            groups[0] = (ushort)(_high >> 48);
            groups[1] = (ushort)(_high >> 32);
            groups[2] = (ushort)(_high >> 16);
            groups[3] = (ushort)_high;
            groups[4] = (ushort)(_low >> 48);
            groups[5] = (ushort)(_low >> 32);
            groups[6] = (ushort)(_low >> 16);
            groups[7] = (ushort)_low;

            int bestStart = -1, bestLen = 1;
            int runStart = -1, runLen = 0;
            for (int i = 0; i < 8; i++)
            {
                if (groups[i] == 0)
                {
                    if (runStart < 0) { runStart = i; runLen = 1; }
                    else runLen++;
                    if (runLen > bestLen) { bestStart = runStart; bestLen = runLen; }
                }
                else
                {
                    runStart = -1;
                    runLen = 0;
                }
            }

            int bestEnd = bestStart >= 0 ? bestStart + bestLen : -1;
            for (int i = 0; i < 8; i++)
            {
                if (i == bestStart)
                {
                    if (pos + 2 > destination.Length) { charsWritten = 0; return false; }
                    destination[pos++] = ':';
                    destination[pos++] = ':';
                    i = bestEnd - 1;
                    continue;
                }
                if (i > 0 && i != bestEnd)
                {
                    if (pos >= destination.Length) { charsWritten = 0; return false; }
                    destination[pos++] = ':';
                }
                if (!groups[i].TryFormat(destination[pos..], out int w, "x")) { charsWritten = 0; return false; }
                pos += w;
            }
        }

        if (_scopeId != 0)
        {
            if (pos >= destination.Length) { charsWritten = 0; return false; }
            destination[pos++] = '%';
            if (!_scopeId.TryFormat(destination[pos..], out int w)) { charsWritten = 0; return false; }
            pos += w;
        }
        charsWritten = pos;
        return true;
    }

    string IFormattable.ToString(string? format, IFormatProvider? formatProvider) => ToString();

    public override string ToString()
    {
        if (_length == 0) return "";
        Span<char> buffer = stackalloc char[64];
        return TryFormat(buffer, out int written) ? new string(buffer[..written]) : ToIPAddress().ToString();
    }
}

/// <summary>An address and a port as a value type.</summary>
public readonly struct NetEndPoint : IEquatable<NetEndPoint>
{
    public NetEndPoint(NetAddress address, ushort port)
    {
        Address = address;
        Port = port;
    }

    public NetEndPoint(IPEndPoint endPoint)
    {
        ArgumentNullException.ThrowIfNull(endPoint);
        Address = new NetAddress(endPoint.Address);
        Port = (ushort)endPoint.Port;
    }

    public NetAddress Address { get; }
    public ushort Port { get; }

    /// <summary>
    /// Reads the address and port from a <see cref="SocketAddress"/> without allocation. The layout of the port and
    /// address fields of sockaddr_in and sockaddr_in6 is the same on Windows, Linux, and macOS.
    /// </summary>
    public static bool TryFromSocketAddress(SocketAddress socketAddress, out NetEndPoint endPoint)
    {
        ArgumentNullException.ThrowIfNull(socketAddress);
        ReadOnlySpan<byte> b = socketAddress.Buffer.Span;
        if (socketAddress.Family == AddressFamily.InterNetwork && b.Length >= 8)
        {
            endPoint = new NetEndPoint(new NetAddress(b.Slice(4, 4)), BinaryPrimitives.ReadUInt16BigEndian(b[2..]));
            return true;
        }
        if (socketAddress.Family == AddressFamily.InterNetworkV6 && b.Length >= 28)
        {
            endPoint = new NetEndPoint(new NetAddress(b.Slice(8, 16), BinaryPrimitives.ReadUInt32LittleEndian(b[24..])), BinaryPrimitives.ReadUInt16BigEndian(b[2..]));
            return true;
        }
        endPoint = default;
        return false;
    }

    /// <summary>Converts to <see cref="IPEndPoint"/>. Allocates.</summary>
    public IPEndPoint ToIPEndPoint() => new(Address.ToIPAddress(), Port);

    public static implicit operator NetEndPoint(IPEndPoint endPoint) => new(endPoint);

    public bool Equals(NetEndPoint other) => Port == other.Port && Address.Equals(other.Address);
    public override bool Equals(object? obj) => obj is NetEndPoint e && Equals(e);
    public override int GetHashCode() => HashCode.Combine(Address, Port);
    public static bool operator ==(NetEndPoint a, NetEndPoint b) => a.Equals(b);
    public static bool operator !=(NetEndPoint a, NetEndPoint b) => !a.Equals(b);

    public override string ToString() => Address.IsIPv6 ? $"[{Address}]:{Port}" : $"{Address}:{Port}";
}
