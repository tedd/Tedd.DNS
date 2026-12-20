using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;

namespace Tedd.DNS;

/// <summary>Allocation-free writers for common complete responses.</summary>
public static class DnsResponses
{
    /// <summary>
    /// Writes a response without records: the identifier, opcode, RD and CD bits, and question of the request, and the given
    /// response code. An OPT record is added if the request has one.
    /// </summary>
    /// <returns>The response length, or 0 if the request has no valid header or the buffer is too small.</returns>
    [SkipLocalsInit]
    public static int WriteEmpty(ReadOnlySpan<byte> request, Span<byte> response, DnsResponseCode responseCode,
        DnsHeaderFlags flags = DnsHeaderFlags.RecursionAvailable)
    {
        if (request.Length < DnsHeader.Size || response.Length < DnsHeader.Size) return 0;

        // Fast path: standard single-question uncompressed query (no answers/authorities, 0 or 1 OPT additional).
        if (responseCode != DnsResponseCode.FormatError && TryParseSimpleQuery(request, out int qEnd, out int _, out bool hasEdns, out bool dnssecOk))
        {
            int extended = (int)responseCode >> 4;
            bool opt = hasEdns || extended != 0;
            int totalLen = qEnd + (opt ? 11 : 0);
            if (totalLen <= response.Length)
            {
                request[..qEnd].CopyTo(response);
                ushort reqFlags = BinaryPrimitives.ReadUInt16BigEndian(request.Slice(2, 2));
                ushort respFlags = (ushort)((reqFlags & 0x7910u) | 0x8000u | ((ushort)flags & 0x87F0u) | ((ushort)responseCode & 0x000Fu));
                BinaryPrimitives.WriteUInt16BigEndian(response.Slice(2, 2), respFlags);
                BinaryPrimitives.WriteUInt16BigEndian(response.Slice(4, 2), 1);
                BinaryPrimitives.WriteUInt32BigEndian(response.Slice(6, 4), 0); // AnswerCount=0, AuthorityCount=0
                BinaryPrimitives.WriteUInt16BigEndian(response.Slice(10, 2), opt ? (ushort)1 : (ushort)0);
                if (opt) WriteOptRecord(response.Slice(qEnd, 11), (byte)extended, hasEdns && dnssecOk);
                return totalLen;
            }
        }

        return WriteEmptySlow(request, response, responseCode, flags);
    }

    [SkipLocalsInit]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static int WriteEmptySlow(ReadOnlySpan<byte> request, Span<byte> response, DnsResponseCode responseCode, DnsHeaderFlags flags)
    {
        if (!DnsHeader.TryRead(request, out DnsHeader header) || response.Length < DnsHeader.Size) return 0;
        DnsMessageWriter writer = DnsMessageWriter.CreateResponse(response, header, (DnsResponseCode)((int)responseCode & 0xF), flags);
        int extended = (int)responseCode >> 4;
        bool hasEdns = DnsMessageInfo.TryGetEdns(request, out DnsEdnsView edns);
        // The OPT record holds the upper bits of the response code, so keep room for it: without it a code such as
        // BADVERS (16) would read as NOERROR when the questions fill the buffer.
        bool opt = hasEdns || extended != 0;
        if (opt) writer.Reserve(11);
        // A request with a malformed question still gets a response: the header alone.
        if (responseCode != DnsResponseCode.FormatError) writer.TryCopyQuestions(request);
        if (opt)
        {
            writer.Release(11);
            writer.TryAddOpt(DnsEdns.DefaultUdpPayloadSize, (byte)extended, hasEdns && edns.DnssecOk);
        }
        return writer.Complete();
    }

    /// <summary>
    /// Writes a NOERROR response with one A or AAAA record per address for the first question of the request.
    /// </summary>
    /// <param name="addresses">The addresses joined without separators: each is 4 octets (A) or 16 octets (AAAA) as <paramref name="addressLength"/> states.</param>
    /// <returns>The response length, or 0 if the request is malformed.</returns>
    [SkipLocalsInit]
    public static int WriteAddresses(ReadOnlySpan<byte> request, Span<byte> response, ReadOnlySpan<byte> addresses, int addressLength, uint ttl,
        DnsHeaderFlags flags = DnsHeaderFlags.RecursionAvailable)
    {
        if (addressLength is not (4 or 16)) throw new ArgumentOutOfRangeException(nameof(addressLength));

        // Fast path: standard single-question uncompressed non-root query fitting in response without truncation.
        if (request.Length >= DnsHeader.Size && TryParseSimpleQuery(request, out int qEnd, out int nameLen, out bool hasEdns, out bool dnssecOk) && nameLen > 1)
        {
            int count = addresses.Length / addressLength;
            int rrSize = 12 + addressLength;
            int totalLen = qEnd + count * rrSize + (hasEdns ? 11 : 0);
            if (totalLen <= response.Length)
            {
                request[..qEnd].CopyTo(response);
                ushort reqFlags = BinaryPrimitives.ReadUInt16BigEndian(request.Slice(2, 2));
                ushort respFlags = (ushort)((reqFlags & 0x7910u) | 0x8000u | ((ushort)flags & 0x87F0u));
                BinaryPrimitives.WriteUInt16BigEndian(response.Slice(2, 2), respFlags);
                BinaryPrimitives.WriteUInt16BigEndian(response.Slice(4, 2), 1);
                BinaryPrimitives.WriteUInt16BigEndian(response.Slice(6, 2), (ushort)count);
                BinaryPrimitives.WriteUInt16BigEndian(response.Slice(8, 2), 0);
                BinaryPrimitives.WriteUInt16BigEndian(response.Slice(10, 2), hasEdns ? (ushort)1 : (ushort)0);

                // Compression pointer 0xC00C points to the question name at offset 12, followed by TYPE (A=1 or AAAA=28).
                uint ptrAndType = addressLength == 4 ? 0xC00C0001u : 0xC00C001Cu;
                int outPos = qEnd;
                ref byte dstBase = ref MemoryMarshal.GetReference(response);
                ref byte addrBase = ref MemoryMarshal.GetReference(addresses);
                for (int i = 0; i < count; i++)
                {
                    Span<byte> rr = response.Slice(outPos, rrSize);
                    BinaryPrimitives.WriteUInt32BigEndian(rr, ptrAndType);
                    BinaryPrimitives.WriteUInt16BigEndian(rr.Slice(4, 2), (ushort)DnsClass.IN);
                    BinaryPrimitives.WriteUInt32BigEndian(rr.Slice(6, 4), ttl);
                    BinaryPrimitives.WriteUInt16BigEndian(rr.Slice(10, 2), (ushort)addressLength);
                    if (addressLength == 4)
                    {
                        uint v4 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref addrBase, i * 4));
                        Unsafe.WriteUnaligned(ref Unsafe.Add(ref dstBase, outPos + 12), v4);
                    }
                    else
                    {
                        addresses.Slice(i * 16, 16).CopyTo(rr.Slice(12, 16));
                    }
                    outPos += rrSize;
                }
                if (hasEdns) WriteOptRecord(response.Slice(outPos, 11), 0, dnssecOk);
                return totalLen;
            }
        }

        return WriteAddressesSlow(request, response, addresses, addressLength, ttl, flags);
    }

    /// <summary>
    /// Fast path for writing a single A or AAAA answer when the caller has already verified a simple uncompressed
    /// single-question request with no additional records (<paramref name="questionEnd"/> &gt; 16). Returns -1 if
    /// <paramref name="response"/> is too small (caller should fall back to <see cref="WriteAddresses"/>).
    /// </summary>
    [SkipLocalsInit]
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int WriteSingleAddressFast(ReadOnlySpan<byte> request, Span<byte> response, int questionEnd, ushort reqRawFlags,
        in NetAddress address, uint ttl, DnsHeaderFlags flags = DnsHeaderFlags.RecursionAvailable) =>
        WriteSingleAddressFastCore(ref MemoryMarshal.GetReference(request), request.Length, ref MemoryMarshal.GetReference(response), response.Length, questionEnd, reqRawFlags, in address, ttl, flags);

    [SkipLocalsInit]
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int WriteSingleAddressFast(Span<byte> request, Span<byte> response, int questionEnd, ushort reqRawFlags,
        in NetAddress address, uint ttl, DnsHeaderFlags flags = DnsHeaderFlags.RecursionAvailable) =>
        WriteSingleAddressFastCore(ref MemoryMarshal.GetReference(request), request.Length, ref MemoryMarshal.GetReference(response), response.Length, questionEnd, reqRawFlags, in address, ttl, flags);

    [SkipLocalsInit]
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int WriteSingleAddressFastCore(ref byte src, int requestLength, ref byte dst, int responseLength, int questionEnd, ushort reqRawFlags,
        in NetAddress address, uint ttl, DnsHeaderFlags flags)
    {
        int addrLen = address.Length;
        int totalLen = questionEnd + 12 + addrLen;
        if ((uint)totalLen > (uint)responseLength || (uint)questionEnd > (uint)requestLength) return -1;

        CopyQuestionPrefix(ref src, ref dst, questionEnd);

        ushort respFlags = (ushort)((reqRawFlags & 0x7910u) | 0x8000u | ((ushort)flags & 0x87F0u));
        // Header words [2..12]: respFlags, QD=1, AN=1, NS=0, AR=0.
        Unsafe.WriteUnaligned(ref Unsafe.Add(ref dst, 2), BinaryPrimitives.ReverseEndianness(respFlags));
        // Packed big-endian QD=1 (0x0001), AN=1 (0x0001), NS=0 (0x0000), AR=0 (0x0000).
        Unsafe.WriteUnaligned(ref Unsafe.Add(ref dst, 4), BitConverter.IsLittleEndian ? 0x0000_0000_0100_0100UL : 0x0001_0001_0000_0000UL);

        ref byte rr = ref Unsafe.Add(ref dst, questionEnd);
        if (addrLen == 4)
        {
            // Big-endian: 0xC00C (ptr to offset 12), 0x0001 (A), 0x0001 (IN), ttl (4B), 0x0004 (rdlen)
            Unsafe.WriteUnaligned(ref rr, BitConverter.IsLittleEndian ? 0x0000_0100_0100_0CC0UL : 0xC00C_0001_0001_0000UL);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref rr, 6), BinaryPrimitives.ReverseEndianness(ttl));
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref rr, 10), BitConverter.IsLittleEndian ? (ushort)0x0400 : (ushort)0x0004);
            address.WriteBytesUnchecked(ref Unsafe.Add(ref rr, 12));
        }
        else
        {
            Unsafe.WriteUnaligned(ref rr, BitConverter.IsLittleEndian ? 0x0000_0100_1C00_0CC0UL : 0xC00C_001C_0001_0000UL);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref rr, 6), BinaryPrimitives.ReverseEndianness(ttl));
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref rr, 10), BitConverter.IsLittleEndian ? (ushort)0x1000 : (ushort)0x0010);
            address.WriteBytesUnchecked(ref Unsafe.Add(ref rr, 12));
        }
        return totalLen;
    }

    /// <summary>Inline overlapped SIMD copy for DNS header+question prefixes (&gt;= 17 bytes), avoiding SpanHelpers.Memmove call overhead.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void CopyQuestionPrefix(ref byte src, ref byte dst, int length)
    {
        if (Vector256.IsHardwareAccelerated && length >= 32)
        {
            if (length <= 64)
            {
                Vector256.LoadUnsafe(ref src).StoreUnsafe(ref dst);
                Vector256.LoadUnsafe(ref src, (nuint)(length - 32)).StoreUnsafe(ref dst, (nuint)(length - 32));
                return;
            }
            CopyQuestionPrefixSlow(ref src, ref dst, length);
            return;
        }
        if (Vector128.IsHardwareAccelerated && length >= 16)
        {
            if (length <= 32)
            {
                Vector128.LoadUnsafe(ref src).StoreUnsafe(ref dst);
                Vector128.LoadUnsafe(ref src, (nuint)(length - 16)).StoreUnsafe(ref dst, (nuint)(length - 16));
                return;
            }
            if (length <= 64)
            {
                Vector128.LoadUnsafe(ref src).StoreUnsafe(ref dst);
                Vector128.LoadUnsafe(ref src, 16).StoreUnsafe(ref dst, 16);
                Vector128.LoadUnsafe(ref src, (nuint)(length - 32)).StoreUnsafe(ref dst, (nuint)(length - 32));
                Vector128.LoadUnsafe(ref src, (nuint)(length - 16)).StoreUnsafe(ref dst, (nuint)(length - 16));
                return;
            }
        }
        CopyQuestionPrefixSlow(ref src, ref dst, length);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void CopyQuestionPrefixSlow(ref byte src, ref byte dst, int length) =>
        Unsafe.CopyBlockUnaligned(ref dst, ref src, (uint)length);

    [SkipLocalsInit]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static int WriteAddressesSlow(ReadOnlySpan<byte> request, Span<byte> response, ReadOnlySpan<byte> addresses, int addressLength, uint ttl,
        DnsHeaderFlags flags)
    {
        if (!DnsMessageReader.TryCreate(request, out DnsMessageReader reader) || !reader.TryReadQuestion(out DnsQuestionView question)) return 0;
        Span<byte> name = stackalloc byte[DnsName.MaxWireLength];
        if (!question.TryGetName(name, out int nameLength)) return 0;
        name = name[..nameLength];
        DnsMessageWriter writer = DnsMessageWriter.CreateResponse(response, reader.Header, DnsResponseCode.NoError, flags);
        bool hasEdns = DnsMessageInfo.TryGetEdns(request, out DnsEdnsView edns);
        if (hasEdns) writer.Reserve(11);
        writer.TryAddQuestion(name, question.Type, question.Class);
        for (int i = 0; i + addressLength <= addresses.Length; i += addressLength)
            if (!writer.TryAddAddress(DnsSection.Answer, name, ttl, addresses.Slice(i, addressLength))) break;
        if (hasEdns)
        {
            writer.Release(11);
            writer.TryAddOpt(DnsEdns.DefaultUdpPayloadSize, 0, edns.DnssecOk);
        }
        return writer.Complete();
    }

    /// <summary>
    /// Validates the common single-question uncompressed query shape (QD=1, AN=0, NS=0, AR=0 or single OPT record).
    /// Returns false for compressed names, multi-question queries, or extra records so callers fall back to the full parser.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool TryParseSimpleQuery(ReadOnlySpan<byte> request, out int qEnd, out int nameLen, out bool hasEdns, out bool dnssecOk)
    {
        qEnd = 0;
        nameLen = 0;
        hasEdns = false;
        dnssecOk = false;

        // Check QD=1, AN=0, NS=0 in two 32-bit/16-bit reads.
        if (BinaryPrimitives.ReadUInt16BigEndian(request.Slice(4, 2)) != 1
            || BinaryPrimitives.ReadUInt32BigEndian(request.Slice(6, 4)) != 0)
            return false;

        ushort arCount = BinaryPrimitives.ReadUInt16BigEndian(request.Slice(10, 2));
        if (arCount > 1) return false;

        int reqLen = request.Length;
        int pos = DnsHeader.Size;
        while (true)
        {
            if (pos >= reqLen) return false;
            byte labelLen = request[pos];
            if (labelLen == 0) { pos++; break; }
            if (labelLen > 63) return false;
            pos += 1 + labelLen;
        }
        nameLen = pos - DnsHeader.Size;
        if (nameLen > DnsName.MaxWireLength || pos + 4 > reqLen) return false;
        qEnd = pos + 4;

        if (arCount == 0) return true;

        // Single additional record: accept standard root OPT record directly.
        if (qEnd + 11 > reqLen || request[qEnd] != 0
            || BinaryPrimitives.ReadUInt16BigEndian(request.Slice(qEnd + 1, 2)) != (ushort)DnsRecordType.OPT)
            return false;
        int rdLen = BinaryPrimitives.ReadUInt16BigEndian(request.Slice(qEnd + 9, 2));
        if (qEnd + 11 + rdLen > reqLen) return false;
        hasEdns = true;
        dnssecOk = (request[qEnd + 7] & 0x80) != 0;
        return true;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void WriteOptRecord(Span<byte> dest, byte extendedRCode, bool dnssecOk)
    {
        dest[0] = 0; // root name
        BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(1, 2), (ushort)DnsRecordType.OPT);
        BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(3, 2), DnsEdns.DefaultUdpPayloadSize);
        dest[5] = extendedRCode;
        dest[6] = 0; // EDNS version 0
        dest[7] = dnssecOk ? (byte)0x80 : (byte)0;
        dest[8] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(9, 2), 0); // RDLENGTH = 0
    }

    /// <summary>
    /// Makes a response fit <paramref name="maxLength"/> octets for UDP: if it is longer, it is cut down to the header and
    /// question with the TC bit set, so that the requester repeats the query over TCP.
    /// </summary>
    /// <returns>The new response length.</returns>
    public static int TruncateForUdp(Span<byte> response, int length, int maxLength)
    {
        if (length <= maxLength || length < DnsHeader.Size) return length;
        int end = DnsHeader.Size;
        if (DnsMessageReader.TryCreate(response[..length], out DnsMessageReader reader))
        {
            while (reader.TryReadQuestion(out _)) { }
            if (!reader.IsMalformed && reader.Position <= maxLength) end = reader.Position;
        }
        DnsHeader.TryRead(response, out DnsHeader header);
        if (end == DnsHeader.Size) header.QuestionCount = 0;
        header.AnswerCount = header.AuthorityCount = header.AdditionalCount = 0;
        header.RawFlags |= (ushort)DnsHeaderFlags.Truncated;
        header.Write(response);
        if (end > DnsHeader.Size)
        {
            // A question name from the network can point into the header, which has just changed, or run on into the
            // records, which are now cut off. If the questions can no longer be read, keep the header alone.
            DnsMessageReader.TryCreate(response[..end], out DnsMessageReader check);
            while (check.TryReadQuestion(out _)) { }
            if (check.IsMalformed || check.Position != end)
            {
                header.QuestionCount = 0;
                header.Write(response);
                end = DnsHeader.Size;
            }
        }
        return end;
    }
}
