using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Tedd.DNS;

/// <summary>
/// A forward reader over a DNS message. The reader keeps the complete message so that it can follow compression pointers,
/// and it limits ordinary reads to the range [start, end). Read methods throw <see cref="DnsFormatException"/> on underrun.
/// </summary>
public ref struct DnsWireReader
{
    private readonly ReadOnlySpan<byte> _message;
    private readonly int _end;
    private int _pos;

    public DnsWireReader(ReadOnlySpan<byte> message) : this(message, 0, message.Length) { }

    public DnsWireReader(ReadOnlySpan<byte> message, int start, int end)
    {
        if ((uint)end > (uint)message.Length || (uint)start > (uint)end) throw new ArgumentOutOfRangeException(nameof(start));
        _message = message;
        _pos = start;
        _end = end;
    }

    public readonly ReadOnlySpan<byte> Message => _message;
    public readonly int Position => _pos;
    public readonly int End => _end;
    public readonly int Remaining => _end - _pos;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private readonly void Require(int count)
    {
        if (count < 0 || _end - _pos < count) DnsFormatException.Throw("Unexpected end of DNS data.");
    }

    public byte ReadByte()
    {
        Require(1);
        return _message[_pos++];
    }

    public ushort ReadUInt16()
    {
        Require(2);
        ushort v = BinaryPrimitives.ReadUInt16BigEndian(_message[_pos..]);
        _pos += 2;
        return v;
    }

    public uint ReadUInt32()
    {
        Require(4);
        uint v = BinaryPrimitives.ReadUInt32BigEndian(_message[_pos..]);
        _pos += 4;
        return v;
    }

    public ulong ReadUInt48()
    {
        Require(6);
        ulong v = ((ulong)BinaryPrimitives.ReadUInt16BigEndian(_message[_pos..]) << 32) | BinaryPrimitives.ReadUInt32BigEndian(_message[(_pos + 2)..]);
        _pos += 6;
        return v;
    }

    public ulong ReadUInt64()
    {
        Require(8);
        ulong v = BinaryPrimitives.ReadUInt64BigEndian(_message[_pos..]);
        _pos += 8;
        return v;
    }

    public ReadOnlySpan<byte> ReadBytes(int count)
    {
        Require(count);
        ReadOnlySpan<byte> s = _message.Slice(_pos, count);
        _pos += count;
        return s;
    }

    public ReadOnlySpan<byte> ReadRemaining() => ReadBytes(_end - _pos);

    /// <summary>Reads a character-string: one length octet and that many octets.</summary>
    public ReadOnlySpan<byte> ReadCharString() => ReadBytes(ReadByte());

    public void Skip(int count)
    {
        Require(count);
        _pos += count;
    }

    /// <summary>Reads a possibly compressed name into <paramref name="destination"/> and returns the uncompressed length.</summary>
    public int ReadName(scoped Span<byte> destination)
    {
        if (!DnsNameWire.TryRead(_message, _pos, destination, out int written, out int consumed) || consumed > _end - _pos)
            DnsFormatException.Throw("Invalid domain name in DNS data.");
        _pos += consumed;
        return written;
    }

    /// <summary>Reads a possibly compressed name. Allocates the array that backs the result.</summary>
    [SkipLocalsInit]
    public DnsName ReadName()
    {
        Span<byte> buffer = stackalloc byte[DnsName.MaxWireLength];
        int written = ReadName(buffer);
        return written == 1 ? DnsName.Root : DnsName.FromWireUnchecked(buffer[..written].ToArray());
    }
}

[InlineArray(Length)]
internal struct NameOffsetTable
{
    public const int Length = 64;
    // Packed: low 16 bits = offset (< 0x4000), bits 16..23 = first label length (1..63), bits 24..31 = first label byte | 0x20.
    private uint _element0;
}

/// <summary>
/// A forward writer for DNS wire data with name compression. A write that does not fit sets <see cref="Overflowed"/>
/// and writes nothing; the writer does not throw. Check the flag at a record boundary and use <see cref="Rollback"/>.
/// </summary>
public ref struct DnsWireWriter
{
    private readonly Span<byte> _buffer;
    private int _pos;
    private int _limit;
    private NameOffsetTable _offsets;
    private int _offsetCount;

    public DnsWireWriter(Span<byte> buffer, bool compress = true)
    {
        _buffer = buffer;
        _limit = buffer.Length;
        Compress = compress;
    }

    /// <summary>Use compression pointers where a name permits them.</summary>
    public bool Compress { get; set; }

    /// <summary>Write all names in lower case. DNSSEC canonical form uses this together with <see cref="Compress"/> false.</summary>
    public bool LowercaseNames { get; set; }

    /// <summary>A write did not fit. Later writes are ignored until <see cref="Rollback"/>.</summary>
    public bool Overflowed { readonly get; private set; }

    public readonly int Position => _pos;

    /// <summary>The effective capacity. It can be lower than the buffer length to reserve space.</summary>
    public int Limit
    {
        readonly get => _limit;
        set => _limit = Math.Clamp(value, _pos, _buffer.Length);
    }

    public readonly ReadOnlySpan<byte> WrittenSpan => _buffer[.._pos];
    public readonly Span<byte> Buffer => _buffer;

    /// <summary>Returns to an earlier position, clears the overflow state, and removes compression targets after that position.</summary>
    public void Rollback(int position)
    {
        _pos = position;
        Overflowed = false;
        while (_offsetCount > 0 && (_offsets[_offsetCount - 1] & 0xFFFFu) >= (uint)position) _offsetCount--;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal void WriteEmptyHeader()
    {
        _buffer[..DnsHeader.Size].Clear();
        _pos = DnsHeader.Size;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private bool Reserve(int count)
    {
        if (Overflowed || _limit - _pos < count)
        {
            Overflowed = true;
            return false;
        }
        return true;
    }

    public void WriteByte(byte value)
    {
        if (Reserve(1)) _buffer[_pos++] = value;
    }

    public void WriteUInt16(ushort value)
    {
        if (!Reserve(2)) return;
        BinaryPrimitives.WriteUInt16BigEndian(_buffer[_pos..], value);
        _pos += 2;
    }

    public void WriteUInt32(uint value)
    {
        if (!Reserve(4)) return;
        BinaryPrimitives.WriteUInt32BigEndian(_buffer[_pos..], value);
        _pos += 4;
    }

    public void WriteUInt48(ulong value)
    {
        if (!Reserve(6)) return;
        BinaryPrimitives.WriteUInt16BigEndian(_buffer[_pos..], (ushort)(value >> 32));
        BinaryPrimitives.WriteUInt32BigEndian(_buffer[(_pos + 2)..], (uint)value);
        _pos += 6;
    }

    public void WriteUInt64(ulong value)
    {
        if (!Reserve(8)) return;
        BinaryPrimitives.WriteUInt64BigEndian(_buffer[_pos..], value);
        _pos += 8;
    }

    public void WriteBytes(scoped ReadOnlySpan<byte> value)
    {
        if (!Reserve(value.Length)) return;
        value.CopyTo(_buffer[_pos..]);
        _pos += value.Length;
    }

    /// <summary>Writes a character-string. The value must be at most 255 octets.</summary>
    public void WriteCharString(scoped ReadOnlySpan<byte> value)
    {
        if (value.Length > 255)
        {
            Overflowed = true;
            return;
        }
        if (!Reserve(1 + value.Length)) return;
        _buffer[_pos++] = (byte)value.Length;
        value.CopyTo(_buffer[_pos..]);
        _pos += value.Length;
    }

    /// <summary>Overwrites a 16-bit value at an earlier position.</summary>
    public readonly void PatchUInt16(int position, ushort value) => BinaryPrimitives.WriteUInt16BigEndian(_buffer[position..], value);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal void WriteQuestionTrailer(ushort type, ushort cls)
    {
        if (!Reserve(4)) return;
        BinaryPrimitives.WriteUInt32BigEndian(_buffer.Slice(_pos, 4), ((uint)type << 16) | cls);
        _pos += 4;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal int WriteRecordHeader(ushort type, ushort cls, uint ttl)
    {
        if (!Reserve(10)) return _pos;
        Span<byte> dst = _buffer.Slice(_pos, 10);
        BinaryPrimitives.WriteUInt64BigEndian(dst, ((ulong)type << 48) | ((ulong)cls << 32) | ttl);
        dst[8] = 0;
        dst[9] = 0;
        int rdLenPos = _pos + 8;
        _pos += 10;
        return rdLenPos;
    }

    public void WriteName(DnsName name, bool allowCompression = true) => WriteName(name.Wire, allowCompression);

    /// <summary>
    /// Writes an uncompressed wire-format name. With compression enabled, the longest suffix that the message already
    /// contains is replaced by a pointer. Names written without a pointer still become targets for later names.
    /// </summary>
    public void WriteName(scoped ReadOnlySpan<byte> name, bool allowCompression = true)
    {
        if (Overflowed) return;
        int start = _pos, startOffsets = _offsetCount;
        bool pointers = Compress && allowCompression && !LowercaseNames;
        int n = 0;
        while (true)
        {
            if (n >= name.Length)
            {
                Fail(start, startOffsets);
                return;
            }
            byte len = name[n];
            if (len == 0)
            {
                WriteByte(0);
                break;
            }
            if (len > DnsName.MaxLabelLength || n + 1 + len > name.Length)
            {
                Fail(start, startOffsets);
                return;
            }
            uint tag = ((uint)len << 16) | ((uint)(name[n + 1] | 0x20) << 24);
            if (pointers && _offsetCount > 0)
            {
                int target = FindSuffix(name[n..], tag);
                if (target >= 0)
                {
                    WriteUInt16((ushort)(0xC000 | target));
                    break;
                }
            }
            if (Compress && !LowercaseNames && _pos < 0x4000 && _offsetCount < NameOffsetTable.Length)
                _offsets[_offsetCount++] = (uint)_pos | tag;
        if (!Reserve(1 + len)) break;
            int labelTotal = 1 + len;
            if (!LowercaseNames)
            {
                Unsafe.CopyBlockUnaligned(
                    ref Unsafe.Add(ref MemoryMarshal.GetReference(_buffer), (nuint)_pos),
                    ref Unsafe.Add(ref MemoryMarshal.GetReference(name), (nuint)n),
                    (uint)labelTotal);
            }
            else
            {
                DnsNameWire.ToLower(name.Slice(n, labelTotal), _buffer[_pos..]);
            }
            _pos += labelTotal;
            n += labelTotal;
        }
        if (Overflowed)
        {
            // Leave no partial name behind: remove the labels already written and their compression targets.
            _pos = start;
            _offsetCount = startOffsets;
        }
    }

    private void Fail(int start, int startOffsets)
    {
        _pos = start;
        _offsetCount = startOffsets;
        Overflowed = true;
    }

    private readonly int FindSuffix(scoped ReadOnlySpan<byte> suffix, uint tag)
    {
        int count = _offsetCount;
        ReadOnlySpan<byte> written = _buffer[.._pos];
        ReadOnlySpan<uint> offsets = ((ReadOnlySpan<uint>)_offsets)[..count];
        for (int i = 0; i < offsets.Length; i++)
        {
            uint entry = offsets[i];
            if ((entry & 0xFFFF0000u) != tag) continue;
            int offset = (int)(entry & 0xFFFFu);
            if (DnsNameWire.CompressedEquals(written, offset, suffix)) return offset;
        }
        return -1;
    }
}
