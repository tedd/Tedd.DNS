namespace Tedd.DNS;

/// <summary>Allocation-free writers for common complete responses.</summary>
public static class DnsResponses
{
    /// <summary>
    /// Writes a response without records: the identifier, opcode, RD and CD bits, and question of the request, and the given
    /// response code. An OPT record is added if the request has one.
    /// </summary>
    /// <returns>The response length, or 0 if the request has no valid header or the buffer is too small.</returns>
    public static int WriteEmpty(ReadOnlySpan<byte> request, Span<byte> response, DnsResponseCode responseCode,
        DnsHeaderFlags flags = DnsHeaderFlags.RecursionAvailable)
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
    public static int WriteAddresses(ReadOnlySpan<byte> request, Span<byte> response, ReadOnlySpan<byte> addresses, int addressLength, uint ttl,
        DnsHeaderFlags flags = DnsHeaderFlags.RecursionAvailable)
    {
        if (addressLength is not (4 or 16)) throw new ArgumentOutOfRangeException(nameof(addressLength));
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
