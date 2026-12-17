using System.Buffers.Binary;
using System.Runtime.CompilerServices;

namespace Tedd.DNS.Llmnr;

/// <summary>
/// Header flags of an LLMNR message (RFC 4795 §2.1.1).
/// LLMNR reuses the 12-byte DNS header layout with Conflict (C), Truncation (TC), and Tentative (T) bits.
/// </summary>
[Flags]
public enum LlmnrHeaderFlags : ushort
{
    None = 0,
    /// <summary>QR: 0 for a query, 1 for a response.</summary>
    Response = 0x8000,
    /// <summary>
    /// C (Conflict): in a query, indicates the sender received multiple responses; in a response,
    /// 0 indicates the responder asserts uniqueness and 1 indicates the name is not unique.
    /// </summary>
    Conflict = 0x0400,
    /// <summary>TC (Truncation): MUST be 0 in queries; 1 in responses indicates truncation (retry over TCP).</summary>
    Truncated = 0x0200,
    /// <summary>T (Tentative): MUST be 0 in queries; 1 in responses indicates uniqueness is not yet verified.</summary>
    Tentative = 0x0100,
}

/// <summary>
/// The 12-octet LLMNR header (RFC 4795 §2.1.1). Zero-allocation value type for high-throughput packet processing.
/// </summary>
public struct LlmnrHeader
{
    /// <summary>The size of an LLMNR header in octets.</summary>
    public const int Size = DnsHeader.Size;

    private const ushort FlagMask = (ushort)(LlmnrHeaderFlags.Response | LlmnrHeaderFlags.Conflict | LlmnrHeaderFlags.Truncated | LlmnrHeaderFlags.Tentative);
    private const ushort OpCodeMask = 0x7800;
    private const ushort RCodeMask = 0x000F;

    public ushort Id;
    public ushort RawFlags;
    public ushort QuestionCount;
    public ushort AnswerCount;
    public ushort AuthorityCount;
    public ushort AdditionalCount;

    public LlmnrHeaderFlags Flags
    {
        readonly get => (LlmnrHeaderFlags)(RawFlags & FlagMask);
        set => RawFlags = (ushort)((RawFlags & ~FlagMask) | ((ushort)value & FlagMask));
    }

    public bool IsResponse
    {
        readonly get => (RawFlags & (ushort)LlmnrHeaderFlags.Response) != 0;
        set => SetFlag(LlmnrHeaderFlags.Response, value);
    }

    public DnsOpCode OpCode
    {
        readonly get => (DnsOpCode)((RawFlags & OpCodeMask) >> 11);
        set => RawFlags = (ushort)((RawFlags & ~OpCodeMask) | (((int)value & 0xF) << 11));
    }

    public bool IsConflict
    {
        readonly get => (RawFlags & (ushort)LlmnrHeaderFlags.Conflict) != 0;
        set => SetFlag(LlmnrHeaderFlags.Conflict, value);
    }

    public bool IsTruncated
    {
        readonly get => (RawFlags & (ushort)LlmnrHeaderFlags.Truncated) != 0;
        set => SetFlag(LlmnrHeaderFlags.Truncated, value);
    }

    public bool IsTentative
    {
        readonly get => (RawFlags & (ushort)LlmnrHeaderFlags.Tentative) != 0;
        set => SetFlag(LlmnrHeaderFlags.Tentative, value);
    }

    public DnsResponseCode ResponseCode
    {
        readonly get => (DnsResponseCode)(RawFlags & RCodeMask);
        set => RawFlags = (ushort)((RawFlags & ~RCodeMask) | ((int)value & RCodeMask));
    }

    /// <summary>
    /// True when the header conforms to RFC 4795 §2.1.1 for an LLMNR query:
    /// QR=0, Opcode=0, TC=0, T=0, RCODE=0, QDCOUNT=1, ANCOUNT=0, NSCOUNT=0.
    /// </summary>
    public readonly bool IsValidQuery
        => !IsResponse
        && OpCode == DnsOpCode.Query
        && !IsTruncated
        && !IsTentative
        && ResponseCode == DnsResponseCode.NoError
        && QuestionCount == 1
        && AnswerCount == 0
        && AuthorityCount == 0;

    /// <summary>
    /// True when the header conforms to RFC 4795 §2.1.1 for an LLMNR response:
    /// QR=1, Opcode=0, QDCOUNT=1.
    /// </summary>
    public readonly bool IsValidResponse
        => IsResponse
        && OpCode == DnsOpCode.Query
        && QuestionCount == 1;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void SetFlag(LlmnrHeaderFlags flag, bool value)
    {
        if (value) RawFlags |= (ushort)flag;
        else RawFlags &= (ushort)~flag;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryRead(ReadOnlySpan<byte> buffer, out LlmnrHeader header)
    {
        if (buffer.Length < Size)
        {
            header = default;
            return false;
        }
        header = new LlmnrHeader
        {
            Id = BinaryPrimitives.ReadUInt16BigEndian(buffer),
            RawFlags = BinaryPrimitives.ReadUInt16BigEndian(buffer.Slice(2)),
            QuestionCount = BinaryPrimitives.ReadUInt16BigEndian(buffer.Slice(4)),
            AnswerCount = BinaryPrimitives.ReadUInt16BigEndian(buffer.Slice(6)),
            AuthorityCount = BinaryPrimitives.ReadUInt16BigEndian(buffer.Slice(8)),
            AdditionalCount = BinaryPrimitives.ReadUInt16BigEndian(buffer.Slice(10)),
        };
        return true;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public readonly void Write(Span<byte> buffer)
    {
        BinaryPrimitives.WriteUInt16BigEndian(buffer, Id);
        BinaryPrimitives.WriteUInt16BigEndian(buffer.Slice(2), RawFlags);
        BinaryPrimitives.WriteUInt16BigEndian(buffer.Slice(4), QuestionCount);
        BinaryPrimitives.WriteUInt16BigEndian(buffer.Slice(6), AnswerCount);
        BinaryPrimitives.WriteUInt16BigEndian(buffer.Slice(8), AuthorityCount);
        BinaryPrimitives.WriteUInt16BigEndian(buffer.Slice(10), AdditionalCount);
    }
}
