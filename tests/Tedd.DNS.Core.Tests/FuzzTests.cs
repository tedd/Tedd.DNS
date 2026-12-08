using System.Buffers.Binary;
using System.Text;

namespace Tedd.DNS.Core.Tests;

// The time limits here are not cooperative on purpose: a loop without end in the library does not look at a
// cancellation token, so only a limit that the test framework enforces from outside can report it.
#pragma warning disable MSTEST0045

/// <summary>
/// Robustness tests: the library reads data from the network, so no input may make it throw (other than the documented
/// <see cref="DnsFormatException"/> of the Parse methods), loop without end, or write a message that it cannot read.
/// Every random sequence has a fixed seed, and a failure reports the seed, the iteration, and the input.
/// </summary>
[TestClass]
public sealed partial class FuzzTests
{
    private const int TimeLimit = 300_000;

    private static readonly Lazy<byte[][]> s_corpus = new(BuildCorpus);
    private static readonly Lazy<(DnsRecordType Type, string Text, byte[] Wire)[]> s_examples = new(()
        => RecordDataTests.Examples.Select(e =>
        {
            var type = (DnsRecordType)e[0]!;
            string text = (string)e[1]!;
            return (type, text, DnsRecordData.Parse(type, text).ToArray());
        }).ToArray());

    private static readonly byte[] s_exampleName = H.Wire("www.example.com");
    private static readonly byte[] s_query = M.Query("www.example.com");
    private static readonly ushort[] s_optionCodes = [0, 3, 8, 10, 11, 12, 15, 65535];
    private static readonly DnsResponseCode[] s_responseCodes =
        [DnsResponseCode.NoError, DnsResponseCode.FormatError, DnsResponseCode.NameError, DnsResponseCode.BadVersion, (DnsResponseCode)4095];

    [ThreadStatic] private static byte[]? t_buffer;
    private static byte[] Buffer => t_buffer ??= new byte[DnsMessage.MaxLength];

    // ---- The valid messages that the mutations start from ----

    private static byte[][] BuildCorpus()
    {
        var list = new List<byte[]>();

        DnsMessage query = DnsMessage.CreateQuery("www.example.com", DnsRecordType.A);
        query.Id = 0x1111;
        list.Add(query.ToArray());

        DnsMessage dnssecQuery = DnsMessage.CreateQuery("_443._tcp.Mail.Example.ORG", DnsRecordType.TLSA, dnssecOk: true);
        dnssecQuery.Id = 0x2222;
        dnssecQuery.Edns!.Options.Add(EdnsOption.Cookie([1, 2, 3, 4, 5, 6, 7, 8]));
        dnssecQuery.Edns.Options.Add(EdnsOption.Padding(12));
        list.Add(dnssecQuery.ToArray());

        list.Add(DnsMessageTests.FullResponse().ToArray());
        list.Add(DnsMessageTests.FullResponse().ToArray(compress: false));

        var negative = new DnsMessage { Id = 0x3333, IsResponse = true, IsAuthoritative = true, ResponseCode = DnsResponseCode.NameError };
        negative.Questions.Add(new DnsQuestion("missing.example.com", DnsRecordType.AAAA));
        negative.Authorities.Add(DnsRecord.Parse("example.com. 3600 IN SOA ns1.example.com. hostmaster.example.com. 2024010101 7200 3600 1209600 300"));
        negative.Authorities.Add(DnsRecord.Parse("example.com. 300 IN NSEC a.example.com. A NS SOA MX RRSIG NSEC DNSKEY"));
        negative.Authorities.Add(DnsRecord.Parse("example.com. 300 IN RRSIG NSEC 13 2 300 20300101000000 20200101000000 12345 example.com. AAECAwQFBgcICQoLDA0ODw=="));
        negative.Edns = new DnsEdns { DnssecOk = true };
        negative.Edns.Options.Add(EdnsOption.ExtendedError(6, "no such name"));
        list.Add(negative.ToArray());

        // An extended response code: the OPT record is created on write.
        var badVersion = new DnsMessage { Id = 0x4444, IsResponse = true, ResponseCode = DnsResponseCode.BadVersion };
        badVersion.Questions.Add(new DnsQuestion("example.com", DnsRecordType.SOA));
        list.Add(badVersion.ToArray());

        // Every record type that the library knows, some twenty to a message, with compressed owner names.
        string[] owners = ["example.com", "www.example.com", "a.b.c.example.com", "*.example.com", "other.test", "."];
        (DnsRecordType Type, string Text, byte[] Wire)[] examples = s_examples.Value;
        for (int start = 0, n = 0; start < examples.Length; start += 24, n++)
        {
            var message = new DnsMessage { Id = (ushort)(0x5000 + n), IsResponse = true, RecursionDesired = true, RecursionAvailable = true };
            message.Questions.Add(new DnsQuestion("www.example.com", (DnsRecordType)255));
            for (int i = start; i < Math.Min(start + 24, examples.Length); i++)
            {
                var record = new DnsRecord(owners[i % owners.Length], (uint)(i * 37), DnsRecordData.Parse(examples[i].Type, examples[i].Text));
                (i % 3 == 0 ? message.Answers : i % 3 == 1 ? message.Authorities : message.Additionals).Add(record);
            }
            if (n % 2 == 0) message.Edns = new DnsEdns { UdpPayloadSize = 4096 };
            list.Add(message.ToArray());
        }

        // Written with the allocation-free writer: names in mixed case, an unknown type and class, and an OPT record
        // that is not the last record.
        list.Add(M.Build((ref DnsMessageWriter w) =>
        {
            w.TryAddQuestion(DnsName.Parse("Mixed.Case.Example.COM"), DnsRecordType.MX);
            w.TryAddRecord(DnsSection.Answer, DnsRecord.Parse("mixed.case.example.com. 300 IN MX 10 Mail.Example.com."));
            w.TryAddNameRecord(DnsSection.Authority, H.Wire("example.com"), DnsRecordType.NS, 300, H.Wire("ns.example.com"));
            w.TryAddRecord(DnsSection.Additional, DnsName.Parse("mail.example.com"), (DnsRecordType)65280, (DnsClass)3, 5, [1, 2, 3, 4, 5]);
            w.TryAddOpt(1232, 0, true, H.Hex("000A0008 0102030405060708"));
            w.TryAddRecord(DnsSection.Additional, DnsName.Parse("ns.example.com"), DnsRecordType.A, DnsClass.IN, 300, [192, 0, 2, 1]);
        }));

        // The signed record set of RFC 6605 section 6 with both signatures, the keys, their DS records, and an NSEC3
        // record: input for the DNSSEC functions. Kept as the last message (see SignedMessage).
        var signed = new DnsMessage { Id = 0x6666, IsResponse = true, IsAuthoritative = true, AuthenticData = true };
        signed.Questions.Add(new DnsQuestion("www.example.net", DnsRecordType.A));
        signed.Answers.Add(DnsRecord.Parse("www.example.net. 3600 IN A 192.0.2.1"));
        signed.Answers.Add(DnsRecord.Parse("www.example.net. 3600 IN RRSIG A 13 3 3600 20100909100439 20100812100439 55648 example.net. " + DnssecTests.Rfc6605P256Signature));
        signed.Answers.Add(DnsRecord.Parse("www.example.net. 3600 IN RRSIG A 14 3 3600 20100909102025 20100812102025 10771 example.net. " + DnssecTests.Rfc6605P384Signature));
        var p256 = new DnsKeyRecordData(257, DnssecAlgorithm.EcdsaP256Sha256, Convert.FromBase64String(DnssecTests.Rfc6605P256Key));
        var p384 = new DnsKeyRecordData(257, DnssecAlgorithm.EcdsaP384Sha384, Convert.FromBase64String(DnssecTests.Rfc6605P384Key));
        signed.Authorities.Add(new DnsRecord("example.net", 3600, Dnssec.CreateDs("example.net", p256)));
        signed.Authorities.Add(new DnsRecord("example.net", 3600, Dnssec.CreateDs("example.net", p384, DnssecDigestType.Sha384)));
        signed.Authorities.Add(DnsRecord.Parse("0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example.net. 3600 IN NSEC3 1 1 12 aabbccdd 2t7b4g4vsa5smi47k61mv5bv1a22bojr MX DNSKEY NS SOA NSEC3PARAM RRSIG"));
        signed.Additionals.Add(new DnsRecord("example.net", 3600, p256));
        signed.Additionals.Add(new DnsRecord("example.net", 3600, p384));
        signed.Edns = new DnsEdns { DnssecOk = true };
        list.Add(signed.ToArray());

        return list.ToArray();
    }

    /// <summary>The corpus message with the signatures of RFC 6605.</summary>
    private static byte[] SignedMessage => s_corpus.Value[^1];

    /// <summary>A time at which the signatures of RFC 6605 are valid.</summary>
    private static readonly DateTimeOffset s_signatureTime = new(2010, 8, 20, 0, 0, 0, TimeSpan.Zero);

    // ---- The checks that every input goes through ----

    /// <summary>
    /// Collects the failures of one test, so that a run reports every kind of failure and not only the first one.
    /// Failures with the same exception and message (numbers and hex text aside) are one kind; the first input of each kind is kept.
    /// </summary>
    private sealed partial class Failures
    {
        private readonly Dictionary<string, string> _kinds = [];
        private int _count;

        public void Add(Exception e, string detail)
        {
            _count++;
            string message = e.Message.Length > 160 ? e.Message[..160] : e.Message;
            string key = e.GetType().Name + ": " + Digits().Replace(message, "#");
            if (_kinds.Count < 25) _kinds.TryAdd(key, detail);
        }

        public void AssertNone()
        {
            if (_count == 0) return;
            string separator = Environment.NewLine + "--------" + Environment.NewLine;
            Assert.Fail($"{_count} failures of {_kinds.Count} kinds. The first of each kind:{separator}{string.Join(separator, _kinds.Values)}");
        }

        [System.Text.RegularExpressions.GeneratedRegex("[0-9A-Fa-f]{2,}|[0-9]")]
        private static partial System.Text.RegularExpressions.Regex Digits();
    }

    /// <summary>Runs every reading API on <paramref name="data"/> and fails the test, with the input, if one of them misbehaves.</summary>
    private static void Check(byte[] data, string context, Failures? failures = null)
    {
        try
        {
            bool wellFormed = ExerciseReader(data);
            ExerciseInfo(data, wellFormed);
            ExerciseObjectModel(data, wellFormed);
            if (wellFormed) ExerciseCopy(data);
            ExerciseResponses(data, wellFormed);
        }
        catch (Exception e)
        {
            string hex = data.Length <= 4000 ? H.Hex(data) : H.Hex(data.AsSpan(0, 4000)) + "...";
            string detail = $"{context}{Environment.NewLine}Input ({data.Length} octets): {hex}{Environment.NewLine}{Shorten(e)}";
            if (failures is null) Assert.Fail(detail);
            failures.Add(e, detail);
        }
    }

    /// <summary>The exception without the stack frames of the test framework.</summary>
    private static string Shorten(Exception e)
        => string.Join(Environment.NewLine, e.ToString().Split('\n').Select(l => l.TrimEnd()).Where(l => !l.Contains("at Microsoft.VisualStudio.TestTools")).Take(14));

    /// <summary>Reads all questions and records with the allocation-free reader. Returns true if the message is well formed.</summary>
    private static bool ExerciseReader(byte[] data)
    {
        Span<byte> name = stackalloc byte[DnsName.MaxWireLength];
        Span<byte> inner = stackalloc byte[DnsName.MaxWireLength];

        bool headerOk = DnsHeader.TryRead(data, out DnsHeader header);
        Assert.AreEqual(data.Length >= DnsHeader.Size, headerOk);
        bool created = DnsMessageReader.TryCreate(data, out DnsMessageReader reader);
        Assert.AreEqual(headerOk, created);
        if (!created) return false;

        int total = header.AnswerCount + header.AuthorityCount + header.AdditionalCount;
        int questions = 0, records = 0;
        while (reader.TryReadQuestion(out DnsQuestionView q))
        {
            questions++;
            Assert.IsLessThanOrEqualTo((int)header.QuestionCount, questions, "More questions than the header states.");
            Assert.IsTrue(q.NameOffset >= DnsHeader.Size && q.NameOffset < data.Length, "Question name offset.");
            Assert.IsTrue(q.TryGetName(name, out int written), "The reader gave a question with a name that cannot be read.");
            Assert.IsTrue(DnsNameWire.IsValid(name[..written]), "The question name is not a valid name.");
            Assert.IsTrue(q.NameEquals(name[..written]), "The question name does not equal itself.");
            Assert.IsTrue(q.GetName().Wire.SequenceEqual(name[..written]), "GetName and TryGetName disagree.");
            _ = q.NameEquals(s_exampleName);
            DnsQuestion question = q.ToQuestion();
            Assert.AreEqual(q.Type, question.Type);
            Assert.AreEqual(q.Class, question.Class);
            _ = question.ToString();
        }

        while (reader.TryReadRecord(out DnsRecordView r))
        {
            records++;
            Assert.IsLessThanOrEqualTo(total, records, "More records than the header states.");
            Assert.IsTrue(r.NameOffset >= DnsHeader.Size && r.NameOffset < r.DataOffset, "Record name offset.");
            Assert.IsLessThanOrEqualTo(data.Length, r.DataOffset + r.DataLength, "The record data exceeds the message.");
            Assert.AreEqual(r.DataLength, r.Data.Length);
            DnsSection section = records <= header.AnswerCount ? DnsSection.Answer
                : records <= header.AnswerCount + header.AuthorityCount ? DnsSection.Authority : DnsSection.Additional;
            Assert.AreEqual(section, r.Section);

            Assert.IsTrue(r.TryGetName(name, out int written), "The reader gave a record with a name that cannot be read.");
            Assert.IsTrue(DnsNameWire.IsValid(name[..written]), "The record name is not a valid name.");
            Assert.IsTrue(r.NameEquals(name[..written]), "The record name does not equal itself.");
            Assert.IsTrue(r.GetName().Wire.SequenceEqual(name[..written]), "GetName and TryGetName disagree.");
            _ = r.NameEquals(s_exampleName);

            Assert.AreEqual(r.Type == DnsRecordType.A && r.DataLength == 4, r.TryGetIPv4(out ReadOnlySpan<byte> v4));
            Assert.AreEqual(r.Type == DnsRecordType.AAAA && r.DataLength == 16, r.TryGetIPv6(out ReadOnlySpan<byte> v6));
            Assert.IsTrue(v4.Length is 0 or 4 && v6.Length is 0 or 16);

            foreach (int offset in (ReadOnlySpan<int>)[0, 1, 2, 6, 18, r.DataLength - 1, r.DataLength, -1, int.MaxValue])
            {
                if (r.TryGetNameInData(offset, inner, out int innerWritten, out int consumed))
                {
                    Assert.IsTrue(offset >= 0 && consumed > 0 && offset + consumed <= r.DataLength, "A name in the data exceeds the data.");
                    Assert.IsTrue(DnsNameWire.IsValid(inner[..innerWritten]), "A name in the data is not a valid name.");
                }
            }

            DnsWireReader dataReader = r.GetDataReader();
            Assert.AreEqual(r.DataLength, dataReader.Remaining);

            DnsRecord record = r.ToRecord();
            Assert.AreEqual(r.Type, record.Type);
            Assert.AreEqual(r.Ttl, record.Ttl);
            Assert.AreEqual(r.RawClass, (ushort)record.Class);
            Assert.IsTrue(record.Name.Wire.SequenceEqual(name[..written]));
            ExerciseRecordData(record.Data);
            _ = record.ToString();
        }

        bool wellFormed = !reader.IsMalformed;
        Assert.IsFalse(reader.TryReadQuestion(out _), "A question after the end.");
        Assert.IsFalse(reader.TryReadRecord(out _), "A record after the end.");
        Assert.AreEqual(wellFormed, !reader.IsMalformed);
        Assert.IsLessThanOrEqualTo(data.Length, reader.Position);
        if (wellFormed)
        {
            Assert.AreEqual((int)header.QuestionCount, questions);
            Assert.AreEqual(total, records);
        }
        else
        {
            Assert.IsTrue(questions < header.QuestionCount || records < total, "Malformed, but nothing is missing.");
        }

        // A reader that goes straight to the records skips the questions and sees the same records.
        Assert.IsTrue(DnsMessageReader.TryCreate(data, out DnsMessageReader second));
        int again = 0;
        while (second.TryReadRecord(out _)) again++;
        Assert.AreEqual(records, again);
        Assert.AreEqual(wellFormed, !second.IsMalformed);
        return wellFormed;
    }

    /// <summary>Whatever the reader accepts as record data can be written, compared, and printed.</summary>
    private static void ExerciseRecordData(DnsRecordData data)
    {
        byte[] wire = data.ToArray();
        _ = data.ToString();
        _ = data.GetHashCode();
        Assert.IsTrue(data.Equals(data));
        if (data is UnknownRecordData) return;

        // Typed data stands alone: its wire form has no compression pointers and reads back as the same data.
        DnsRecordData again = DnsRecordData.Read(data.Type, wire);
        Assert.IsFalse(again is UnknownRecordData, $"{data.Type}: the library cannot read the record data that it wrote: {H.Hex(wire)}");
        H.AssertBytes(wire, again.ToArray(), $"{data.Type}: the record data changes when it is read and written again.");
        Assert.AreEqual(data, again);
        Assert.AreEqual(data.GetHashCode(), again.GetHashCode());
    }

    private static void ExerciseInfo(byte[] data, bool wellFormed)
    {
        Span<byte> name = stackalloc byte[DnsName.MaxWireLength];
        bool headerOk = DnsHeader.TryRead(data, out DnsHeader header);

        if (DnsMessageInfo.TryGetQuestion(data, out DnsQuestionView first))
        {
            Assert.IsTrue(headerOk && header.QuestionCount > 0);
            Assert.AreEqual(DnsHeader.Size, first.NameOffset);
            Assert.IsTrue(first.TryGetName(name, out _));
            _ = first.ToQuestion();
        }
        else if (wellFormed)
        {
            Assert.AreEqual(0, (int)header.QuestionCount);
        }

        bool hasEdns = DnsMessageInfo.TryGetEdns(data, out DnsEdnsView edns);
        bool hasSize = DnsMessageInfo.TryGetEdnsPayloadSize(data, out ushort payloadSize, out int offset);
        Assert.AreEqual(hasEdns, hasSize, "TryGetEdns and TryGetEdnsPayloadSize disagree.");
        if (hasEdns)
        {
            Assert.IsTrue(headerOk && header.AdditionalCount > 0);
            Assert.AreEqual(edns.UdpPayloadSize, payloadSize);
            Assert.IsTrue(offset > DnsHeader.Size && offset + 2 <= data.Length, "The payload size offset is outside the message.");
            Assert.AreEqual(payloadSize, BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(offset)));
            foreach (ushort code in s_optionCodes)
            {
                if (edns.TryGetOption((EdnsOptionCode)code, out ReadOnlySpan<byte> value))
                    Assert.IsLessThanOrEqualTo(edns.Options.Length, value.Length + 4, "An option exceeds the option list.");
            }
            Assert.AreEqual((edns.Flags & 0x8000) != 0, edns.DnssecOk);
        }
        else
        {
            Assert.AreEqual(0, offset);
            Assert.AreEqual(0, (int)payloadSize);
        }

        int max = DnsMessageInfo.GetMaxUdpResponseSize(data);
        Assert.AreEqual(hasEdns ? Math.Max(512, (int)payloadSize) : 512, max);

        int code2 = (int)DnsMessageInfo.GetResponseCode(data);
        if (!headerOk) Assert.AreEqual((int)DnsResponseCode.FormatError, code2);
        else Assert.AreEqual((int)header.ResponseCode | (hasEdns ? edns.ExtendedRCode << 4 : 0), code2);

        uint ttl = DnsMessageInfo.GetMinimumTtl(data);
        Assert.IsLessThanOrEqualTo(86400u, ttl);
        Assert.AreEqual(0u, DnsMessageInfo.GetMinimumTtl(data, 0));
        Assert.AreEqual(ttl, Math.Min(DnsMessageInfo.GetMinimumTtl(data, uint.MaxValue), 86400u));

        bool self = DnsMessageInfo.IsResponseTo(data, data);
        if (self) Assert.IsTrue(headerOk && header.IsResponse);
        if (wellFormed && header.IsResponse) Assert.IsTrue(self, "A well-formed response does not answer its own question.");
        _ = DnsMessageInfo.IsResponseTo(s_query, data);
        _ = DnsMessageInfo.IsResponseTo(data, s_corpus.Value[2]);
        Assert.IsFalse(DnsMessageInfo.IsResponseTo(data, []));
        Assert.IsFalse(DnsMessageInfo.IsResponseTo([], data));
    }

    private static void ExerciseObjectModel(byte[] data, bool wellFormed)
    {
        bool parsed = DnsMessage.TryParse(data, out DnsMessage? message);
        // The object model reads all that the reader accepts, with one exception: it also decodes the option list of the
        // OPT record, and rejects the message if that list is cut off (RFC 6891: a malformed OPT record is a format error).
        bool optionsOk = !DnsMessageInfo.TryGetEdns(data, out DnsEdnsView view) || OptionsAreWellFormed(view.Options);
        Assert.AreEqual(wellFormed && optionsOk, parsed, "TryParse and the reader disagree.");
        try
        {
            DnsMessage.Parse(data);
            Assert.IsTrue(parsed, "Parse accepted a message that TryParse rejected.");
        }
        catch (DnsFormatException)
        {
            Assert.IsFalse(parsed, "Parse rejected a message that TryParse accepted.");
        }
        if (!parsed)
        {
            Assert.IsNull(message);
            return;
        }
        Assert.IsNotNull(message);

        Assert.IsTrue(DnsHeader.TryRead(data, out DnsHeader header));
        Assert.AreEqual(header.Id, message.Id);
        Assert.AreEqual(header.Flags, message.Flags);
        Assert.AreEqual(header.OpCode, message.OpCode);
        Assert.HasCount((int)header.QuestionCount, message.Questions);
        // An OPT record is not in the record lists.
        Assert.IsTrue(message.Answers.Count <= header.AnswerCount && message.Authorities.Count <= header.AuthorityCount
                      && message.Additionals.Count <= header.AdditionalCount);
        Assert.AreEqual(DnsMessageInfo.GetResponseCode(data), message.ResponseCode);
        Assert.AreEqual(DnsMessageInfo.TryGetEdns(data, out _), message.Edns is not null);
        _ = message.ToString();
        ExerciseDnssec(message);

        foreach (bool compress in (ReadOnlySpan<bool>)[true, false])
        {
            byte[] output;
            try
            {
                output = message.ToArray(compress);
            }
            catch (InvalidOperationException)
            {
                // The only accepted failure: names that were compressed in the input make the message longer than 65535 octets.
                Assert.IsGreaterThan(DnsMessage.MaxLength, UncompressedSize(message), "ToArray failed for a message that fits.");
                continue;
            }

            Assert.IsTrue(DnsMessage.TryParse(output, out DnsMessage? again), $"The library cannot read the message that it wrote: {H.Hex(output)}");
            Assert.AreEqual(message.Id, again.Id);
            Assert.AreEqual(message.Flags, again.Flags);
            Assert.AreEqual(message.ResponseCode, again.ResponseCode);
            Assert.AreEqual(message.Edns is not null, again.Edns is not null);
            Assert.HasCount(message.Questions.Count, again.Questions);
            if (!message.IsTruncated)
            {
                // Without the TC bit nothing in the question, answer, or authority section is left out.
                Assert.HasCount(message.Answers.Count, again.Answers);
                Assert.HasCount(message.Authorities.Count, again.Authorities);
            }

            // Record data that does not match its type is kept octet for octet. If it holds something that looks like a
            // compression pointer, its meaning depends on where the record is in the message, so that a second pass
            // can read it differently. All other messages are stable: reading and writing them again changes nothing.
            if (message.AllRecords.Any(r => r.Data is UnknownRecordData { IsMalformed: true })) continue;
            AssertSameContent(message, again);
            byte[] second;
            try
            {
                second = again.ToArray(compress);
            }
            catch (InvalidOperationException)
            {
                continue;
            }
            H.AssertBytes(output, second, "Writing, reading, and writing again changes the message.");
        }
    }

    /// <summary>
    /// The DNSSEC functions take their keys, digests, signatures, and record sets from the network. Whatever an accepted
    /// message holds, they give a result. Returns the number of signatures that are valid.
    /// </summary>
    private static int ExerciseDnssec(DnsMessage message)
    {
        List<DnsRecord>? all = null;
        int valid = 0, signatures = 0;
        foreach (DnsRecord record in message.AllRecords)
        {
            if (record.Data is not (DnsKeyRecordData or DsRecordData or RrsigRecordData or Nsec3RecordData or Nsec3ParamRecordData)) continue;
            all ??= message.AllRecords.ToList();
            switch (record.Data)
            {
                case DnsKeyRecordData key:
                    Assert.AreEqual(Dnssec.ComputeKeyTag(key.ToArray()), key.KeyTag);
                    foreach (DnssecDigestType digestType in (ReadOnlySpan<DnssecDigestType>)[DnssecDigestType.Sha1, DnssecDigestType.Sha256, DnssecDigestType.Sha384])
                    {
                        DsRecordData made = Dnssec.CreateDs(record.Name, key, digestType);
                        Assert.IsTrue(Dnssec.VerifyDs(made, record.Name, key), "A DS record that the library made does not match its key.");
                    }
                    break;

                case DsRecordData ds:
                    foreach (DnsRecord other in all)
                    {
                        if (other.Data is not DnsKeyRecordData key) continue;
                        bool matches = Dnssec.VerifyDs(ds, other.Name, key);
                        Assert.IsTrue(!matches || (ds.KeyTag == key.KeyTag && ds.Algorithm == key.Algorithm && Dnssec.IsSupported(ds.DigestType)));
                    }
                    break;

                case Nsec3RecordData nsec3:
                    Assert.HasCount(20, Dnssec.ComputeNsec3Hash(record.Name, nsec3.Salt, Math.Min((int)nsec3.Iterations, 20)));
                    break;

                case Nsec3ParamRecordData parameters:
                    Assert.HasCount(20, Dnssec.ComputeNsec3Hash(record.Name, parameters.Salt, Math.Min((int)parameters.Iterations, 20)));
                    break;

                // SIG has the format of RRSIG. A few signatures to a message are enough.
                case RrsigRecordData rrsig when signatures++ < 6:
                    List<DnsRecord> set = all.Where(r => r.Type == rrsig.TypeCovered && r.Class == record.Class && r.Name == record.Name).ToList();
                    if (set.Count > 0)
                    {
                        try
                        {
                            byte[] signed = Dnssec.BuildSignedData(set, rrsig);
                            Assert.IsGreaterThan(18 + rrsig.SignerName.WireLength, signed.Length);
                        }
                        catch (ArgumentException)
                        {
                            // The only accepted failure: the signature states more labels than the owner name has.
                            DnsName owner = set[0].Name;
                            Assert.IsGreaterThan(owner.LabelCount - (owner.IsWildcard ? 1 : 0), (int)rrsig.Labels, "BuildSignedData failed for a record set that can be signed.");
                        }
                    }
                    foreach (DnsRecord other in all)
                    {
                        if (other.Data is not DnsKeyRecordData key) continue;
                        DnssecVerifyResult result = Dnssec.VerifyRecordSet(set, rrsig, key, s_signatureTime);
                        Assert.IsTrue(Enum.IsDefined(result));
                        if (result == DnssecVerifyResult.Valid) valid++;
                        // An empty record set has no signature.
                        Assert.IsFalse(set.Count == 0 && result == DnssecVerifyResult.Valid);
                        _ = Dnssec.VerifyRecordSet(set, rrsig, key);
                    }
                    break;
            }
        }
        return valid;
    }

    /// <summary>
    /// The same questions, records, and EDNS data. Names are compared without regard to case: with compression a name
    /// can take the letter case of an earlier name that it shares a suffix with (compression is not case-sensitive).
    /// </summary>
    private static void AssertSameContent(DnsMessage expected, DnsMessage actual)
    {
        Assert.HasCount(expected.Questions.Count, actual.Questions);
        for (int i = 0; i < expected.Questions.Count; i++) Assert.AreEqual(expected.Questions[i], actual.Questions[i]);

        (List<DnsRecord> Expected, List<DnsRecord> Actual)[] sections =
            [(expected.Answers, actual.Answers), (expected.Authorities, actual.Authorities), (expected.Additionals, actual.Additionals)];
        foreach ((List<DnsRecord> e, List<DnsRecord> a) in sections)
        {
            Assert.HasCount(e.Count, a);
            for (int i = 0; i < e.Count; i++)
            {
                Assert.AreEqual(e[i].Name, a[i].Name);
                Assert.AreEqual(e[i].Type, a[i].Type);
                Assert.AreEqual(e[i].Class, a[i].Class);
                Assert.AreEqual(e[i].Ttl, a[i].Ttl);
                Assert.AreEqual(e[i].Data, a[i].Data, $"{e[i].Type}: <{e[i].Data}> became <{a[i].Data}>.");
                Assert.AreEqual(e[i].Data.GetType(), a[i].Data.GetType());
            }
        }

        Assert.AreEqual(expected.Edns is null, actual.Edns is null);
        if (expected.Edns is null || actual.Edns is null) return;
        Assert.AreEqual(expected.Edns.UdpPayloadSize, actual.Edns.UdpPayloadSize);
        Assert.AreEqual(expected.Edns.Version, actual.Edns.Version);
        Assert.AreEqual(expected.Edns.DnssecOk, actual.Edns.DnssecOk);
        Assert.HasCount(expected.Edns.Options.Count, actual.Edns.Options);
        for (int i = 0; i < expected.Edns.Options.Count; i++)
        {
            Assert.AreEqual(expected.Edns.Options[i].Code, actual.Edns.Options[i].Code);
            H.AssertBytes(expected.Edns.Options[i].Data, actual.Edns.Options[i].Data);
        }
    }

    private static bool OptionsAreWellFormed(ReadOnlySpan<byte> options)
    {
        while (options.Length >= 4)
        {
            int length = BinaryPrimitives.ReadUInt16BigEndian(options[2..]);
            if (4 + length > options.Length) return false;
            options = options[(4 + length)..];
        }
        return options.IsEmpty;
    }

    private static int UncompressedSize(DnsMessage message)
    {
        int size = DnsHeader.Size;
        foreach (DnsQuestion q in message.Questions) size += q.Name.Wire.Length + 4;
        foreach (DnsRecord r in message.AllRecords) size += r.Name.Wire.Length + 10 + r.Data.ToArray().Length;
        if (message.Edns is { } edns) size += 11 + edns.Options.Sum(o => 4 + o.Data.Length);
        return size;
    }

    /// <summary>A forwarder copies questions and records into a new message. The copy is well formed.</summary>
    private static void ExerciseCopy(byte[] data)
    {
        Assert.IsTrue(DnsMessageReader.TryCreate(data, out DnsMessageReader reader));
        byte[] buffer = Buffer;
        var writer = new DnsMessageWriter(buffer, reader.Header.Id, reader.Header.RawFlags);
        writer.TryCopyQuestions(data);
        while (reader.TryReadRecord(out DnsRecordView record)) writer.TryCopyRecord(record);
        int length = writer.Complete();
        Assert.IsTrue(length >= DnsHeader.Size && length <= buffer.Length);

        byte[] copy = buffer.AsSpan(0, length).ToArray();
        Assert.IsTrue(DnsMessageReader.TryCreate(copy, out DnsMessageReader check));
        while (check.TryReadQuestion(out DnsQuestionView q)) _ = q.ToQuestion();
        while (check.TryReadRecord(out DnsRecordView r)) _ = r.ToRecord().ToString();
        Assert.IsFalse(check.IsMalformed, $"The copy made with TryCopyRecord is malformed: {H.Hex(copy)}");
        // The OPT record is copied as it is, so the object model accepts the copy if it accepts the original.
        Assert.AreEqual(DnsMessage.TryParse(data, out _), DnsMessage.TryParse(copy, out _), "The copy and the original differ for the object model.");
    }

    /// <summary>A server answers any request, also a malformed one, with a response that is well formed.</summary>
    private static void ExerciseResponses(byte[] data, bool wellFormed)
    {
        byte[] buffer = Buffer;
        bool headerOk = DnsHeader.TryRead(data, out DnsHeader header);

        foreach (DnsResponseCode code in s_responseCodes)
        {
            foreach (int size in (ReadOnlySpan<int>)[4096, 40, 12, 11, 0])
            {
                int length = DnsResponses.WriteEmpty(data, buffer.AsSpan(0, size), code);
                Assert.AreEqual(headerOk && size >= DnsHeader.Size, length > 0, $"WriteEmpty({code}, buffer of {size}) gave {length}.");
                if (length == 0) continue;
                Assert.IsLessThanOrEqualTo(size, length);
                byte[] response = buffer.AsSpan(0, length).ToArray();
                Assert.IsTrue(DnsMessage.TryParse(response, out DnsMessage? message), $"WriteEmpty({code}) wrote a malformed response: {H.Hex(response)}");
                Assert.AreEqual(header.Id, message.Id);
                Assert.IsTrue(message.IsResponse);
                Assert.AreEqual(header.OpCode, message.OpCode);
                Assert.IsEmpty(message.Answers);
                if (size == 4096)
                {
                    Assert.AreEqual(code, message.ResponseCode);
                    Assert.AreEqual(code, DnsMessageInfo.GetResponseCode(response));
                    // All questions are copied, unless they do not fit: then the TC bit is set.
                    if (wellFormed && code != DnsResponseCode.FormatError && !message.IsTruncated) Assert.HasCount(header.QuestionCount, message.Questions);
                    Assert.IsLessThanOrEqualTo((int)header.QuestionCount, message.Questions.Count);
                }
            }
        }

        foreach (int addressLength in (ReadOnlySpan<int>)[4, 16])
        {
            foreach (int size in (ReadOnlySpan<int>)[4096, 60, 12])
            {
                int length = DnsResponses.WriteAddresses(data, buffer.AsSpan(0, size), s_addresses, addressLength, 300);
                if (length == 0) continue;
                Assert.IsTrue(headerOk && header.QuestionCount > 0 && length <= size);
                byte[] response = buffer.AsSpan(0, length).ToArray();
                Assert.IsTrue(DnsMessage.TryParse(response, out DnsMessage? message), $"WriteAddresses wrote a malformed response: {H.Hex(response)}");
                Assert.AreEqual(header.Id, message.Id);
                Assert.IsTrue(message.IsResponse);
                Assert.IsLessThanOrEqualTo(s_addresses.Length / addressLength, message.Answers.Count);
                foreach (DnsRecord answer in message.Answers)
                    Assert.AreEqual(addressLength == 4 ? DnsRecordType.A : DnsRecordType.AAAA, answer.Type);
                if (size == 4096)
                {
                    Assert.HasCount(1, message.Questions);
                    Assert.HasCount(s_addresses.Length / addressLength, message.Answers);
                    Assert.IsFalse(message.IsTruncated);
                }
            }
        }

        foreach (int max in (ReadOnlySpan<int>)[0, 11, 12, 17, 40, 512, data.Length - 1, data.Length, int.MaxValue, -1])
        {
            data.CopyTo(buffer, 0);
            int length = DnsResponses.TruncateForUdp(buffer.AsSpan(0, data.Length), data.Length, max);
            if (data.Length <= max || data.Length < DnsHeader.Size)
            {
                Assert.AreEqual(data.Length, length);
                H.AssertBytes(data, buffer.AsSpan(0, length), "A response that fits is changed.");
                continue;
            }
            Assert.IsTrue(length >= DnsHeader.Size && length <= Math.Max(max, DnsHeader.Size), $"TruncateForUdp({max}) gave {length}.");
            byte[] truncated = buffer.AsSpan(0, length).ToArray();
            Assert.IsTrue(DnsMessage.TryParse(truncated, out DnsMessage? message), $"TruncateForUdp({max}) gave a malformed message: {H.Hex(truncated)}");
            Assert.IsTrue(message.IsTruncated);
            Assert.AreEqual(header.Id, message.Id);
            Assert.IsEmpty(message.Answers);
            Assert.IsEmpty(message.Authorities);
            Assert.IsEmpty(message.Additionals);
            Assert.IsNull(message.Edns);
        }
    }

    private static readonly byte[] s_addresses = H.Hex("20010DB8000000000000000000000001 20010DB8000000000000000000000002");

    // ---- Mutations ----

    private static readonly byte[] s_interesting = [0x00, 0x01, 0x3F, 0x40, 0x7F, 0x80, 0xBF, 0xC0, 0xC1, 0xFE, 0xFF, 0x0C, 0x29];

    private static byte[] Mutate(Random random, byte[][] corpus, byte[] source)
    {
        var data = new List<byte>(source);
        int rounds = 1 + random.Next(4);
        for (int round = 0; round < rounds; round++)
        {
            int position = data.Count == 0 ? 0 : random.Next(data.Count);
            switch (random.Next(13))
            {
                case 0: // Flip one bit.
                    if (data.Count > 0) data[position] ^= (byte)(1 << random.Next(8));
                    break;
                case 1: // A random octet.
                    if (data.Count > 0) data[position] = (byte)random.Next(256);
                    break;
                case 2: // An octet with a meaning: a length limit, a pointer, a label type.
                    if (data.Count > 0) data[position] = s_interesting[random.Next(s_interesting.Length)];
                    break;
                case 3: // Cut the end off.
                    data.RemoveRange(position, data.Count - position);
                    break;
                case 4: // Insert random octets.
                {
                    byte[] insert = new byte[1 + random.Next(16)];
                    random.NextBytes(insert);
                    data.InsertRange(position, insert);
                    break;
                }
                case 5: // Remove a range.
                    data.RemoveRange(position, Math.Min(1 + random.Next(16), data.Count - position));
                    break;
                case 6: // Repeat a range.
                    if (data.Count > 0)
                    {
                        List<byte> range = data.GetRange(position, Math.Min(1 + random.Next(32), data.Count - position));
                        data.InsertRange(random.Next(data.Count + 1), range);
                    }
                    break;
                case 7: // A compression pointer to any offset, also to itself and beyond the end.
                    if (data.Count > 1)
                    {
                        int target = random.Next(4) == 0 ? position : random.Next(data.Count + 20);
                        position = Math.Min(position, data.Count - 2);
                        data[position] = (byte)(0xC0 | (target >> 8));
                        data[position + 1] = (byte)target;
                    }
                    break;
                case 8: // A count in the header.
                    if (data.Count >= DnsHeader.Size)
                    {
                        int field = 4 + 2 * random.Next(4);
                        int value = random.Next(4) switch { 0 => 0, 1 => 0xFFFF, 2 => random.Next(65536), _ => random.Next(8) };
                        data[field] = (byte)(value >> 8);
                        data[field + 1] = (byte)value;
                    }
                    break;
                case 9: // The start of this message and the end of another.
                {
                    byte[] other = corpus[random.Next(corpus.Length)];
                    int from = random.Next(other.Length + 1);
                    data.RemoveRange(position, data.Count - position);
                    data.AddRange(other.AsSpan(from).ToArray());
                    break;
                }
                case 10: // A 16-bit value: a length, a type, a class.
                    if (data.Count > 1)
                    {
                        position = Math.Min(position, data.Count - 2);
                        int value = random.Next(6) switch
                        {
                            0 => 0, 1 => 0xFFFF, 2 => data.Count - position, 3 => data.Count - position - 2,
                            4 => data.Count - position - 1, _ => random.Next(300),
                        };
                        data[position] = (byte)(value >> 8);
                        data[position + 1] = (byte)value;
                    }
                    break;
                case 11: // Random octets at the end.
                {
                    byte[] append = new byte[1 + random.Next(24)];
                    random.NextBytes(append);
                    data.AddRange(append);
                    break;
                }
                default: // Change the data of one record into the data of another record type.
                {
                    (DnsRecordType Type, string Text, byte[] Wire) example = s_examples.Value[random.Next(s_examples.Value.Length)];
                    data.InsertRange(position, example.Wire);
                    break;
                }
            }
        }
        return data.ToArray();
    }

    // ---- Tests ----

    [TestMethod]
    [Timeout(TimeLimit)]
    public void Corpus_IsWellFormed_AndCoversCompressionEdnsAndEveryType()
    {
        byte[][] corpus = s_corpus.Value;
        Assert.IsGreaterThan(8, corpus.Length);

        var types = new HashSet<DnsRecordType>();
        bool compression = false, edns = false;
        for (int i = 0; i < corpus.Length; i++)
        {
            Assert.IsTrue(DnsMessage.TryParse(corpus[i], out DnsMessage? message), $"Corpus message {i}");
            foreach (DnsRecord record in message.AllRecords)
            {
                types.Add(record.Type);
                Assert.IsFalse(record.Data is UnknownRecordData { IsMalformed: true }, $"Corpus message {i}: {record}");
            }
            edns |= message.Edns is not null;
            compression |= message.ToArray(compress: false).Length > corpus[i].Length;
            Check(corpus[i], $"Corpus message {i}");
        }
        // The checks reach the signature verification: both signatures of the signed message are valid, each with its key.
        Assert.AreEqual(2, ExerciseDnssec(DnsMessage.Parse(SignedMessage)));
        Assert.IsTrue(compression, "No corpus message uses compression.");
        Assert.IsTrue(edns, "No corpus message has an OPT record.");
        foreach ((DnsRecordType type, _, _) in s_examples.Value) Assert.Contains(type, types);
        Assert.IsGreaterThan(80, types.Count);
    }

    [TestMethod]
    [Timeout(TimeLimit)]
    public void EveryTruncation_IsRejectedWithoutAnException()
    {
        var failures = new Failures();
        byte[][] corpus = s_corpus.Value;
        for (int i = 0; i < corpus.Length; i++)
        {
            for (int length = 0; length < corpus[i].Length; length++)
            {
                byte[] data = corpus[i].AsSpan(0, length).ToArray();
                Check(data, $"Corpus message {i} cut to {length} octets", failures);
                // The corpus messages have no octets after the last record, so every shorter message misses something.
                Assert.IsFalse(DnsMessage.TryParse(data, out _), $"Corpus message {i} cut to {length} octets is accepted.");
                Assert.ThrowsExactly<DnsFormatException>(() => DnsMessage.Parse(data));
            }
        }
        failures.AssertNone();
    }

    [TestMethod]
    [Timeout(TimeLimit)]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    [DataRow(4)]
    [DataRow(-1, DisplayName = "The signed message")]
    public void EverySingleBitFlip_NeverThrows(int corpusIndex)
    {
        var failures = new Failures();
        byte[] source = corpusIndex < 0 ? SignedMessage : s_corpus.Value[corpusIndex];
        for (int i = 0; i < source.Length * 8; i++)
        {
            byte[] data = (byte[])source.Clone();
            data[i / 8] ^= (byte)(0x80 >> (i % 8));
            Check(data, $"Corpus message {corpusIndex}, bit {i} flipped", failures);
        }
        failures.AssertNone();
    }

    [TestMethod]
    [Timeout(TimeLimit)]
    [DataRow(0)]
    [DataRow(4)]
    [DataRow(5)]
    public void EveryOctetValueAtEveryPosition_NeverThrows(int corpusIndex)
    {
        var failures = new Failures();
        byte[] source = s_corpus.Value[corpusIndex];
        for (int position = 0; position < source.Length; position++)
        {
            for (int value = 0; value < 256; value++)
            {
                if (source[position] == value) continue;
                byte[] data = (byte[])source.Clone();
                data[position] = (byte)value;
                Check(data, $"Corpus message {corpusIndex}, octet {position} set to {value:X2}", failures);
            }
        }
        failures.AssertNone();
    }

    [TestMethod]
    [Timeout(TimeLimit)]
    [DataRow(1)]
    [DataRow(2)]
    [DataRow(3)]
    [DataRow(4)]
    [DataRow(5)]
    [DataRow(6)]
    public void RandomMutations_NeverThrow(int seed)
    {
        var failures = new Failures();
        byte[][] corpus = s_corpus.Value;
        var random = new Random(seed);
        int accepted = 0, malformedData = 0;
        const int Iterations = 5000;
        for (int i = 0; i < Iterations; i++)
        {
            int index = random.Next(corpus.Length);
            byte[] data = Mutate(random, corpus, corpus[index]);
            Check(data, $"Seed {seed}, iteration {i}, mutation of corpus message {index}", failures);
            if (DnsMessage.TryParse(data, out DnsMessage? message))
            {
                accepted++;
                if (message.AllRecords.Any(r => r.Data is UnknownRecordData { IsMalformed: true })) malformedData++;
            }
        }
        failures.AssertNone();
        // The mutations are useful only if they reach the code that accepts, the code that rejects a message, and the
        // code that sets aside the data of one record.
        Assert.IsGreaterThan(Iterations / 10, accepted);
        Assert.IsLessThan(Iterations * 9 / 10, accepted);
        Assert.IsGreaterThan(Iterations / 100, malformedData);
    }

    [TestMethod]
    [Timeout(TimeLimit)]
    [DataRow(41)]
    [DataRow(42)]
    public void MutationsOfTheSignedMessage_NeverThrow(int seed)
    {
        // The keys, digests, and signatures of this message go through the DNSSEC functions (ExerciseDnssec).
        var failures = new Failures();
        byte[][] corpus = s_corpus.Value;
        var random = new Random(seed);
        int stillValid = 0, noLongerValid = 0;
        const int Iterations = 4000;
        for (int i = 0; i < Iterations; i++)
        {
            byte[] data = Mutate(random, corpus, SignedMessage);
            Check(data, $"Seed {seed}, iteration {i}, mutation of the signed message", failures);
            if (!DnsMessage.TryParse(data, out DnsMessage? message)) continue;
            if (!message.AllRecords.Any(r => r.Data is RrsigRecordData) || !message.AllRecords.Any(r => r.Data is DnsKeyRecordData)) continue;
            if (ExerciseDnssec(message) == 2) stillValid++;
            else noLongerValid++;
        }
        failures.AssertNone();
        // The mutations are useful only if they reach the verification with data that is intact and with data that is not.
        Assert.IsGreaterThan(Iterations / 100, stillValid);
        Assert.IsGreaterThan(Iterations / 100, noLongerValid);
    }

    [TestMethod]
    [Timeout(TimeLimit)]
    [DataRow(11)]
    [DataRow(12)]
    public void MutationsOfMutations_NeverThrow(int seed)
    {
        var failures = new Failures();
        byte[][] corpus = s_corpus.Value;
        var random = new Random(seed);
        for (int i = 0; i < 400; i++)
        {
            int index = random.Next(corpus.Length);
            byte[] data = corpus[index];
            for (int step = 0; step < 12; step++)
            {
                byte[] next = Mutate(random, corpus, data);
                Check(next, $"Seed {seed}, iteration {i}, step {step}, from corpus message {index}", failures);
                // Continue from an input that is still accepted, so that the changes reach deep into the message.
                if (DnsMessage.TryParse(next, out _) || random.Next(4) == 0) data = next;
                if (data.Length > 6000) break;
            }
        }
        failures.AssertNone();
    }

    [TestMethod]
    [Timeout(TimeLimit)]
    [DataRow(21)]
    [DataRow(22)]
    public void RandomBuffers_Length0To600_NeverThrow(int seed)
    {
        var failures = new Failures();
        var random = new Random(seed);
        for (int i = 0; i < 12000; i++)
        {
            byte[] data = new byte[random.Next(601)];
            switch (i % 4)
            {
                case 0: // Uniformly random.
                    random.NextBytes(data);
                    break;
                case 1: // Random, with small section counts so that the reader goes into the records.
                    random.NextBytes(data);
                    for (int field = 4; field < Math.Min(12, data.Length); field += 2)
                    {
                        data[field] = 0;
                        if (field + 1 < data.Length) data[field + 1] = (byte)random.Next(4);
                    }
                    break;
                case 2: // Mostly small octets: short labels and many terminators.
                    for (int k = 0; k < data.Length; k++) data[k] = (byte)(random.Next(5) == 0 ? random.Next(256) : random.Next(8));
                    break;
                default: // Mostly compression pointers.
                    for (int k = 0; k < data.Length; k++)
                        data[k] = (byte)(random.Next(3) == 0 ? 0xC0 : random.Next(3) == 0 ? random.Next(256) : random.Next(Math.Max(1, data.Length)));
                    if (data.Length >= 12) data.AsSpan(4, 8).Fill(0);
                    if (data.Length >= 12) data[5 + 2 * random.Next(4)] = (byte)random.Next(1, 6);
                    break;
            }
            Check(data, $"Seed {seed}, iteration {i}, random buffer", failures);
        }
        failures.AssertNone();
    }

    [TestMethod]
    [Timeout(TimeLimit)]
    [DataRow(31)]
    [DataRow(32)]
    [DataRow(33)]
    public void RandomMessagesWithValidStructure_NeverThrow(int seed)
    {
        var failures = new Failures();
        var random = new Random(seed);
        int accepted = 0;
        const int Iterations = 6000;
        for (int i = 0; i < Iterations; i++)
        {
            byte[] data = RandomMessage(random);
            if (DnsMessage.TryParse(data, out _)) accepted++;
            Check(data, $"Seed {seed}, iteration {i}, generated message", failures);
        }
        // The generator is useful only if it reaches both the code that accepts and the code that rejects.
        Assert.IsGreaterThan(Iterations / 10, accepted);
        Assert.IsLessThan(Iterations * 9 / 10, accepted);
        failures.AssertNone();
    }

    /// <summary>
    /// A message with a correct outline (header, names, record fields) whose parts are random: label contents, pointers
    /// to earlier names and to other places, record types, and record data that is valid, random, or of another type.
    /// </summary>
    private static byte[] RandomMessage(Random random)
    {
        var data = new List<byte>(256);
        var names = new List<int>();
        int questions = random.Next(3), answers = random.Next(4), authorities = random.Next(3), additionals = random.Next(3);
        bool lie = random.Next(12) == 0;

        void UInt16(int value)
        {
            data.Add((byte)(value >> 8));
            data.Add((byte)value);
        }

        void Name()
        {
            if (random.Next(10) != 0) names.Add(data.Count);
            int labels = random.Next(5);
            for (int i = 0; i < labels; i++)
            {
                int length = random.Next(20) switch { 0 => 63, 1 => random.Next(64, 256), 2 => 0, _ => random.Next(1, 12) };
                if (length == 0 && random.Next(3) != 0) length = 1;
                data.Add((byte)length);
                int count = length > 63 && random.Next(2) == 0 ? random.Next(4) : length;
                for (int k = 0; k < count; k++)
                    data.Add((byte)(random.Next(8) == 0 ? random.Next(256) : "abcXYZ019-_.\\ "[random.Next(14)]));
            }
            switch (random.Next(12))
            {
                case < 5:
                    data.Add(0);
                    break;
                case < 10 when names.Count > 0:
                    UInt16(0xC000 | names[random.Next(names.Count)]);
                    break;
                case 10:
                    UInt16(0xC000 | random.Next(data.Count + 4));
                    break;
                default:
                    if (random.Next(3) == 0) data.Add(0xC0);
                    else data.Add(0);
                    break;
            }
        }

        UInt16(random.Next(65536));
        UInt16(random.Next(3) == 0 ? random.Next(65536) : 0x8180);
        UInt16(lie ? questions + random.Next(3) : questions);
        UInt16(answers);
        UInt16(authorities);
        UInt16(lie ? additionals + random.Next(2) : additionals);

        for (int i = 0; i < questions; i++)
        {
            Name();
            UInt16(random.Next(4) == 0 ? random.Next(65536) : 1);
            UInt16(random.Next(8) == 0 ? random.Next(65536) : 1);
        }

        (DnsRecordType Type, string Text, byte[] Wire)[] examples = s_examples.Value;
        for (int i = 0; i < answers + authorities + additionals; i++)
        {
            (DnsRecordType Type, string Text, byte[] Wire) example = examples[random.Next(examples.Length)];
            bool opt = i >= answers + authorities && random.Next(3) == 0;
            if (opt && random.Next(4) != 0) data.Add(0);
            else Name();

            int type = opt ? 41 : random.Next(10) == 0 ? random.Next(300) : (int)example.Type;
            UInt16(type);
            UInt16(opt ? random.Next(65536) : random.Next(10) == 0 ? random.Next(65536) : 1);
            UInt16(random.Next(4) == 0 ? random.Next(65536) : 0);
            UInt16(random.Next(65536));

            var rdata = new List<byte>();
            int lengthPosition = data.Count;
            UInt16(0);
            int dataStart = data.Count;
            switch (random.Next(opt ? 3 : 8))
            {
                case 0: // Random octets.
                {
                    byte[] bytes = new byte[random.Next(40)];
                    random.NextBytes(bytes);
                    data.AddRange(bytes);
                    break;
                }
                case 1: // The valid data of another type.
                    data.AddRange(examples[random.Next(examples.Length)].Wire);
                    break;
                case 2: // Names, as in NS, SOA, or the rendezvous servers of HIP.
                    if (opt)
                    {
                        // Options: code, length, value.
                        for (int k = random.Next(4); k > 0; k--)
                        {
                            UInt16(s_optionCodes[random.Next(s_optionCodes.Length)]);
                            int length = random.Next(12);
                            UInt16(random.Next(10) == 0 ? length + 1 : length);
                            for (int j = 0; j < length; j++) data.Add((byte)random.Next(256));
                        }
                    }
                    else
                    {
                        for (int k = random.Next(1, 4); k > 0; k--) Name();
                    }
                    break;
                case 3: // Valid data, cut or extended.
                {
                    byte[] wire = example.Wire;
                    data.AddRange(wire.AsSpan(0, random.Next(wire.Length + 1)).ToArray());
                    if (random.Next(2) == 0) data.Add((byte)random.Next(256));
                    break;
                }
                case 4: // Valid data with one octet changed.
                {
                    byte[] wire = (byte[])example.Wire.Clone();
                    if (wire.Length > 0) wire[random.Next(wire.Length)] = (byte)random.Next(256);
                    data.AddRange(wire);
                    break;
                }
                case 5: // A fixed part, then a name (MX, SRV, RRSIG, ...).
                {
                    byte[] bytes = new byte[random.Next(4) switch { 0 => 2, 1 => 6, 2 => 18, _ => random.Next(24) }];
                    random.NextBytes(bytes);
                    data.AddRange(bytes);
                    Name();
                    if (random.Next(3) == 0) data.AddRange(bytes);
                    break;
                }
                default: // Valid data of the type.
                    data.AddRange(example.Wire);
                    break;
            }
            _ = rdata;

            int rdLength = data.Count - dataStart;
            if (random.Next(15) == 0) rdLength += random.Next(-2, 3);
            if (rdLength < 0) rdLength = 0;
            data[lengthPosition] = (byte)(rdLength >> 8);
            data[lengthPosition + 1] = (byte)rdLength;
        }

        if (random.Next(20) == 0) data.Add((byte)random.Next(256));
        return data.ToArray();
    }

    // ---- Record data without a message ----

    private static IEnumerable<DnsRecordType> AllInterestingTypes()
    {
        for (int type = 0; type <= 300; type++) yield return (DnsRecordType)type;
        yield return (DnsRecordType)32768;
        yield return (DnsRecordType)32769;
        yield return (DnsRecordType)65280;
        yield return (DnsRecordType)65535;
    }

    [TestMethod]
    [Timeout(TimeLimit)]
    public void RandomRecordData_OfEveryType_NeverThrows()
    {
        var failures = new Failures();
        var random = new Random(41);
        foreach (DnsRecordType type in AllInterestingTypes())
        {
            for (int i = 0; i < 400; i++)
            {
                byte[] data = new byte[i < 80 ? i : random.Next(80)];
                if (i % 3 == 0) random.NextBytes(data);
                else for (int k = 0; k < data.Length; k++) data[k] = (byte)(random.Next(4) == 0 ? random.Next(256) : random.Next(6));
                CheckRecordData(type, data, $"Type {(int)type}, iteration {i}", failures);
            }
        }
        failures.AssertNone();
    }

    [TestMethod]
    [Timeout(TimeLimit)]
    public void MutatedRecordData_OfEveryExample_NeverThrows()
    {
        var failures = new Failures();
        var random = new Random(42);
        (DnsRecordType Type, string Text, byte[] Wire)[] examples = s_examples.Value;
        for (int e = 0; e < examples.Length; e++)
        {
            byte[] wire = examples[e].Wire;
            DnsRecordType type = examples[e].Type;
            CheckRecordData(type, wire, $"Example {e}", failures);

            // Every truncation and every extension by one octet.
            for (int length = 0; length < wire.Length; length++)
                CheckRecordData(type, wire.AsSpan(0, length).ToArray(), $"Example {e} ({type}) cut to {length}", failures);
            for (int value = 0; value < 256; value += 15)
                CheckRecordData(type, [.. wire, (byte)value], $"Example {e} ({type}) with {value:X2} added", failures);

            // Every single bit flip (of at most 200 octets).
            for (int bit = 0; bit < Math.Min(wire.Length, 200) * 8; bit++)
            {
                byte[] data = (byte[])wire.Clone();
                data[bit / 8] ^= (byte)(0x80 >> (bit % 8));
                CheckRecordData(type, data, $"Example {e} ({type}), bit {bit} flipped", failures);
            }

            // Random changes, and the data read as every other example's type.
            for (int i = 0; i < 300; i++)
            {
                byte[] data = Mutate(random, [wire], wire);
                CheckRecordData(type, data, $"Example {e} ({type}), random change {i}", failures);
            }
            foreach (DnsRecordType other in examples.Select(x => x.Type).Distinct())
                CheckRecordData(other, wire, $"Example {e} ({type}) read as {other}", failures);
        }
        failures.AssertNone();
    }

    private static void CheckRecordData(DnsRecordType type, byte[] bytes, string context, Failures? failures = null)
    {
        try
        {
            DnsRecordData data = DnsRecordData.Read(type, bytes);
            Assert.AreEqual(type, data.Type);
            ExerciseRecordData(data);
            if (data is UnknownRecordData unknown)
            {
                H.AssertBytes(bytes, unknown.ToArray(), "Unknown data is not kept as it is.");
                return;
            }

            // The text form reads back as the same data.
            string text = data.ToString();
            DnsRecordData parsed;
            try
            {
                parsed = DnsRecordData.Parse(type, text);
            }
            catch (DnsFormatException e)
            {
                throw new InvalidOperationException($"The library cannot parse the text that it wrote for {type}: <{text}>", e);
            }
            H.AssertBytes(data.ToArray(), parsed.ToArray(), $"{type}: the text <{text}> gives other data.");

            // A reader that is positioned inside a larger buffer stops after the data. It gives the same result if the data
            // has no compression pointers (a pointer is an offset in the buffer, so its meaning moves with the data).
            byte[] padded = [0xEE, 0xEE, 0xEE, .. bytes, 0xEE, 0xEE];
            var reader = new DnsWireReader(padded, 3, padded.Length);
            DnsRecordData inPlace = DnsRecordData.Read(type, ref reader, bytes.Length);
            Assert.AreEqual(3 + bytes.Length, reader.Position);
            if (data.ToArray().AsSpan().SequenceEqual(bytes))
            {
                Assert.AreEqual(data.GetType(), inPlace.GetType());
                H.AssertBytes(bytes, inPlace.ToArray());
            }
        }
        catch (Exception e)
        {
            string detail = $"{context}{Environment.NewLine}Type {type}, data ({bytes.Length} octets): {H.Hex(bytes)}{Environment.NewLine}{Shorten(e)}";
            if (failures is null) Assert.Fail(detail);
            string kind = $"{type.ToMnemonic()} {e.GetType().Name} {e.Message}";
            failures.Add(new InvalidOperationException(kind.Length > 70 ? kind[..70] : kind), detail);
        }
    }

    // ---- Names ----

    [TestMethod]
    [Timeout(TimeLimit)]
    public void RandomWireNames_NeverThrow()
    {
        var random = new Random(51);
        Span<byte> name = stackalloc byte[DnsName.MaxWireLength];
        Span<byte> small = stackalloc byte[16];
        Span<char> text = stackalloc char[1100];
        for (int i = 0; i < 60000; i++)
        {
            byte[] data = new byte[random.Next(i % 5 == 0 ? 600 : 40)];
            for (int k = 0; k < data.Length; k++)
            {
                data[k] = (byte)(random.Next(6) switch
                {
                    0 => 0, 1 => 0xC0, 2 => random.Next(256), 3 => random.Next(Math.Max(1, data.Length)), _ => random.Next(1, 6),
                });
            }
            int offset = random.Next(-2, data.Length + 3);
            try
            {
                // An offset outside the data, also a negative one, is not a reason to throw.
                bool read = DnsNameWire.TryRead(data, offset, name, out int written, out int consumed);
                bool skipped = DnsNameWire.TrySkip(data, offset, out _);
                if (offset < 0 || offset >= data.Length) Assert.IsFalse(read || skipped, "A name outside the data.");
                if (read)
                {
                    Assert.IsTrue(written >= 1 && written <= DnsName.MaxWireLength);
                    Assert.IsTrue(consumed >= 1 && offset + consumed <= data.Length);
                    Assert.IsTrue(DnsNameWire.IsValid(name[..written]), "TryRead gave a name that is not valid.");
                    Assert.IsTrue(skipped, "TrySkip rejects a name that TryRead accepts.");
                    Assert.IsTrue(DnsNameWire.CompressedEquals(data, offset, name[..written]), "A name does not equal itself.");
                    DnsName owned = DnsName.FromWire(name[..written].ToArray());
                    Assert.AreEqual(owned, DnsName.Parse(owned.ToString()));
                    Assert.IsTrue(DnsNameWire.TryFormat(name[..written], text, out _));
                    _ = DnsNameWire.CountLabels(name[..written]);
                    _ = DnsNameWire.GetHashCode(name[..written]);

                    // A destination that is too small is not a reason to throw.
                    if (written > small.Length) Assert.IsFalse(DnsNameWire.TryRead(data, offset, small, out _, out _));
                }
                bool equal = DnsNameWire.CompressedEquals(data, offset, s_exampleName);
                if (offset < 0 || offset >= data.Length) Assert.IsFalse(equal);

                // The data as an uncompressed name.
                bool valid = DnsNameWire.IsValid(data);
                if (valid)
                {
                    Assert.IsTrue(DnsNameWire.TryRead(data, 0, name, out int w, out int c));
                    Assert.AreEqual(data.Length, w);
                    Assert.AreEqual(data.Length, c);
                    _ = DnsName.FromWire(data).ToString();
                }
                else
                {
                    Assert.ThrowsExactly<DnsFormatException>(() => DnsName.FromWire(data));
                }
            }
            catch (Exception e)
            {
                Assert.Fail($"Iteration {i}, offset {offset}, data {H.Hex(data)}{Environment.NewLine}{e}");
            }
        }
    }

    [TestMethod]
    [Timeout(TimeLimit)]
    public void RandomNameText_ParsesOrIsRejected_WithoutOtherExceptions()
    {
        var random = new Random(52);
        const string Alphabet = "abcXYZ019-_.\\\"*@ \t()/;:\u00E6\u20AC";
        for (int i = 0; i < 40000; i++)
        {
            var sb = new StringBuilder();
            int length = random.Next(i % 10 == 0 ? 400 : 30);
            for (int k = 0; k < length; k++)
            {
                switch (random.Next(12))
                {
                    case 0: sb.Append('.'); break;
                    case 1: sb.Append('\\').Append(random.Next(1000).ToString(random.Next(2) == 0 ? "000" : "0")); break;
                    case 2: sb.Append((char)random.Next(0x250)); break;
                    default: sb.Append(Alphabet[random.Next(Alphabet.Length)]); break;
                }
            }
            string text = sb.ToString();
            try
            {
                if (DnsName.TryParse(text, out DnsName name))
                {
                    Assert.IsTrue(DnsNameWire.IsValid(name.Wire));
                    Assert.AreEqual(name, DnsName.Parse(text));
                    string printed = name.ToString();
                    DnsName again = DnsName.Parse(printed);
                    Assert.IsTrue(name.Wire.SequenceEqual(again.Wire), $"<{printed}> gives another name.");
                    Assert.AreEqual(printed, again.ToString());
                }
                else
                {
                    Assert.ThrowsExactly<DnsFormatException>(() => DnsName.Parse(text));
                }
            }
            catch (Exception e)
            {
                Assert.Fail($"Iteration {i}, text <{text}> ({string.Join(' ', text.Select(c => ((int)c).ToString("X")))}){Environment.NewLine}{e}");
            }
        }
    }

    // ---- Presentation format ----

    [TestMethod]
    [Timeout(TimeLimit)]
    public void MutatedRecordText_ParsesOrThrowsDnsFormatException()
    {
        var random = new Random(61);
        const string Insert = " \t\"\\();.-+=,/:#0159azAZ\u00E6";
        (DnsRecordType Type, string Text, byte[] Wire)[] examples = s_examples.Value;
        for (int e = 0; e < examples.Length; e++)
        {
            for (int i = 0; i < 250; i++)
            {
                var sb = new StringBuilder(examples[e].Text);
                for (int round = random.Next(1, 4); round > 0; round--)
                {
                    int position = sb.Length == 0 ? 0 : random.Next(sb.Length);
                    switch (random.Next(7))
                    {
                        case 0:
                            if (sb.Length > 0) sb.Remove(position, Math.Min(random.Next(1, 5), sb.Length - position));
                            break;
                        case 1:
                            sb.Insert(position, Insert[random.Next(Insert.Length)]);
                            break;
                        case 2:
                            if (sb.Length > 0) sb[position] = Insert[random.Next(Insert.Length)];
                            break;
                        case 3:
                            sb.Length = position;
                            break;
                        case 4:
                            sb.Insert(position, random.Next(3) == 0 ? "99999999999999999999" : random.Next(2) == 0 ? "-1" : "65536");
                            break;
                        case 5:
                            sb.Insert(position, examples[random.Next(examples.Length)].Text);
                            break;
                        default:
                            sb.Insert(position, ' ');
                            break;
                    }
                }
                string text = sb.ToString();
                DnsRecordType type = random.Next(10) == 0 ? examples[random.Next(examples.Length)].Type : examples[e].Type;
                try
                {
                    DnsRecordData data;
                    try
                    {
                        data = DnsRecordData.Parse(type, text);
                    }
                    catch (DnsFormatException)
                    {
                        continue;
                    }
                    // What the parser accepts can be written and read.
                    byte[] wire = data.ToArray();
                    DnsRecordData again = DnsRecordData.Read(type, wire);
                    if (wire.Length > 0) Assert.IsFalse(again is UnknownRecordData { IsMalformed: true }, $"The data {H.Hex(wire)} is malformed.");
                    H.AssertBytes(wire, again.ToArray());
                    _ = data.ToString();

                    // The same text as a complete record line.
                    DnsRecord record = DnsRecord.Parse($"host.example.com. 300 IN {type.ToMnemonic()} {text}");
                    H.AssertBytes(wire, record.Data.ToArray());
                }
                catch (Exception ex)
                {
                    Assert.Fail($"Example {e}, iteration {i}, type {type}, text <{text}>{Environment.NewLine}{ex}");
                }
            }
        }
    }

    [TestMethod]
    [Timeout(TimeLimit)]
    public void RandomRecordLines_ParseOrThrowDnsFormatException()
    {
        var random = new Random(62);
        string[] words =
        [
            "example.com.", "www", "@", ".", "IN", "CH", "ANY", "A", "AAAA", "MX", "TXT", "SOA", "TYPE1", "TYPE65535", "TYPE65536", "CLASS1",
            "CLASS65536", "300", "0", "4294967295", "4294967296", "-1", "192.0.2.1", "2001:db8::1", "\\#", "4", "C0000201", "\"text\"",
            "\"", "(", ")", ";", "\\", "\\000", "\\999", "10", "mail.example.com.", "AAEC", "=", "*", "\t", "", "1h", "NSEC", "RRSIG", "HTTPS",
            "alpn=h2", "1", ". ", "\u00E6",
        ];
        for (int i = 0; i < 60000; i++)
        {
            var sb = new StringBuilder();
            for (int k = random.Next(8); k > 0; k--)
            {
                sb.Append(words[random.Next(words.Length)]);
                if (random.Next(6) != 0) sb.Append(' ');
            }
            string text = sb.ToString();
            try
            {
                DnsRecord record;
                try
                {
                    record = DnsRecord.Parse(text);
                }
                catch (DnsFormatException)
                {
                    continue;
                }
                // The printed record parses to the same record.
                string line = record.ToString();
                DnsRecord again = DnsRecord.Parse(line);
                Assert.AreEqual(record.Name, again.Name);
                Assert.AreEqual(record.Type, again.Type);
                Assert.AreEqual(record.Class, again.Class);
                Assert.AreEqual(record.Ttl, again.Ttl);
                H.AssertBytes(record.Data.ToArray(), again.Data.ToArray(), $"<{line}> gives other data.");
            }
            catch (Exception e)
            {
                Assert.Fail($"Iteration {i}, text <{text}>{Environment.NewLine}{e}");
            }
        }
    }

    // ---- Hand-built hostile messages ----

    private static byte[] Message(int questions, int answers, int authorities, int additionals, params byte[][] body)
        => H.Cat([H.Hex($"1234 8180 {questions:X4} {answers:X4} {authorities:X4} {additionals:X4}"), .. body]);

    /// <summary>The header of a record whose owner is given, for data of <paramref name="dataLength"/> octets.</summary>
    private static byte[] RecordStart(byte[] owner, DnsRecordType type, int dataLength)
        => H.Cat(owner, H.Hex($"{(int)type:X4} 0001 0000012C {dataLength:X4}"));

    private static void AssertRejected(byte[] message, string what)
    {
        Check(message, what);
        Assert.IsFalse(DnsMessage.TryParse(message, out DnsMessage? parsed), $"{what}: accepted.");
        Assert.IsNull(parsed);
        Assert.ThrowsExactly<DnsFormatException>(() => DnsMessage.Parse(message), what);
        Assert.IsTrue(DnsMessageReader.TryCreate(message, out DnsMessageReader reader));
        while (reader.TryReadRecord(out _)) { }
        Assert.IsTrue(reader.IsMalformed, $"{what}: the reader does not report it.");
    }

    [TestMethod]
    [Timeout(TimeLimit)]
    [DataRow("C00C", DisplayName = "Question: a pointer to itself")]
    [DataRow("C00D", DisplayName = "Question: a pointer into itself")]
    [DataRow("C00E", DisplayName = "Question: a pointer forward to the type field")]
    [DataRow("C012", DisplayName = "Question: a pointer to the end of the message")]
    [DataRow("C0FF", DisplayName = "Question: a pointer beyond the message")]
    [DataRow("FFFF", DisplayName = "Question: the largest pointer")]
    [DataRow("03777777 C00C", DisplayName = "Question: a label, then a pointer back to the label")]
    [DataRow("0161 0162 C00E", DisplayName = "Question: two labels, then a pointer back to the second label")]
    [DataRow("0161 C00E", DisplayName = "Question: a label, then a pointer to itself")]
    [DataRow("0161 C00F", DisplayName = "Question: a label, then a pointer into itself")]
    [DataRow("0161 C010", DisplayName = "Question: a label, then a pointer forward")]
    [DataRow("3F" + "6161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161" + "C00C",
        DisplayName = "Question: a label of 63 octets, then a pointer back to it")]
    [DataRow("4161", DisplayName = "Question: a label of the reserved type 01")]
    [DataRow("8161", DisplayName = "Question: a label of the reserved type 10")]
    [DataRow("C0", DisplayName = "Question: half a pointer")]
    [DataRow("05616263", DisplayName = "Question: a label that is longer than the message")]
    [DataRow("0361626300 0001", DisplayName = "Question: no class")]
    [DataRow("", DisplayName = "Question: missing")]
    public void Question_WithAHostileName_IsRejected(string hex)
    {
        byte[] body = H.Hex(hex);
        // The type and class follow the name, except in the rows that test a short message.
        byte[] message = hex is "C0" or "05616263" or "0361626300 0001" or "" ? Message(1, 0, 0, 0, body) : Message(1, 0, 0, 0, body, H.Hex("0001 0001"));
        AssertRejected(message, hex);

        Assert.IsFalse(DnsMessageInfo.TryGetQuestion(message, out _));
        if (hex != "0361626300 0001")
        {
            // (In that row the name is valid, and only the class is missing.)
            Span<byte> name = stackalloc byte[DnsName.MaxWireLength];
            Assert.IsFalse(DnsNameWire.TryRead(message, DnsHeader.Size, name, out _, out _));
            Assert.IsFalse(DnsNameWire.CompressedEquals(message, DnsHeader.Size, s_exampleName));
        }
        Assert.AreEqual(0, DnsResponses.WriteAddresses(message, new byte[512], [192, 0, 2, 1], 4, 60));

        // A server can still answer: the response has the identifier, but not the question.
        byte[] response = new byte[512];
        int length = DnsResponses.WriteEmpty(message, response, DnsResponseCode.FormatError);
        Assert.AreEqual(DnsHeader.Size, length);
        Assert.IsTrue(DnsMessage.TryParse(response.AsSpan(0, length), out DnsMessage? formatError));
        Assert.AreEqual((ushort)0x1234, formatError.Id);
        Assert.AreEqual(DnsResponseCode.FormatError, formatError.ResponseCode);
        Assert.IsEmpty(formatError.Questions);
    }

    [TestMethod]
    [Timeout(TimeLimit)]
    [DataRow("C00C", DisplayName = "Owner: a pointer to itself")]
    [DataRow("C00E", DisplayName = "Owner: a pointer forward")]
    [DataRow("C0FF", DisplayName = "Owner: a pointer beyond the message")]
    [DataRow("03777777 C00C", DisplayName = "Owner: a label, then a pointer back to the label")]
    [DataRow("0161 C00E", DisplayName = "Owner: a label, then a pointer to itself")]
    [DataRow("4161", DisplayName = "Owner: a reserved label type")]
    public void Record_WithAHostileOwnerName_IsRejected(string hex)
    {
        byte[] record = H.Cat(RecordStart(H.Hex(hex), DnsRecordType.A, 4), H.Hex("C0000201"));
        AssertRejected(Message(0, 1, 0, 0, record), hex);
        AssertRejected(Message(0, 0, 1, 0, record), hex);
        AssertRejected(Message(0, 0, 0, 1, record), hex);

        // After a valid question and a valid record the loop is found as well.
        byte[] question = H.Cat(H.Wire("example.com"), H.Hex("0001 0001"));
        byte[] valid = H.Cat(RecordStart(H.Hex("C00C"), DnsRecordType.A, 4), H.Hex("C0000201"));
        // The offsets in the row are for a record at offset 12; move the pointers to the new position of the owner.
        int shift = question.Length + valid.Length;
        byte[] owner = H.Hex(hex);
        for (int i = 0; i + 1 < owner.Length; i++)
        {
            if (owner[i] == 0xC0 && owner[i + 1] != 0xFF)
            {
                owner[i + 1] += (byte)shift;
                i++;
            }
        }
        byte[] moved = H.Cat(RecordStart(owner, DnsRecordType.A, 4), H.Hex("C0000201"));
        byte[] message = Message(1, 2, 0, 0, question, valid, moved);
        AssertRejected(message, hex + " after a valid record");

        // The record before it is still read.
        Assert.IsTrue(DnsMessageReader.TryCreate(message, out DnsMessageReader reader));
        Assert.IsTrue(reader.TryReadRecord(out DnsRecordView first));
        Assert.AreEqual("example.com", first.GetName().ToString());
        Assert.IsFalse(reader.TryReadRecord(out _));
        Assert.IsTrue(reader.IsMalformed);
    }

    [TestMethod]
    [Timeout(TimeLimit)]
    [DataRow(DnsRecordType.CNAME, "C017", DisplayName = "CNAME: a pointer to itself")]
    [DataRow(DnsRecordType.CNAME, "C018", DisplayName = "CNAME: a pointer into itself")]
    [DataRow(DnsRecordType.CNAME, "C0FF", DisplayName = "CNAME: a pointer beyond the message")]
    [DataRow(DnsRecordType.CNAME, "0161 C017", DisplayName = "CNAME: a label, then a pointer back to the label")]
    [DataRow(DnsRecordType.CNAME, "0161 C019", DisplayName = "CNAME: a label, then a pointer to itself")]
    [DataRow(DnsRecordType.CNAME, "0161", DisplayName = "CNAME: a name without an end")]
    [DataRow(DnsRecordType.CNAME, "0561", DisplayName = "CNAME: a label that leaves the data")]
    [DataRow(DnsRecordType.NS, "03777777 C017", DisplayName = "NS: a label, then a pointer back to the label")]
    [DataRow(DnsRecordType.MX, "000A C019", DisplayName = "MX: a pointer to itself")]
    [DataRow(DnsRecordType.MX, "000A 0161 C019", DisplayName = "MX: a label, then a pointer back to the label")]
    [DataRow(DnsRecordType.SOA, "C017 C019 00000001 00000002 00000003 00000004 00000005", DisplayName = "SOA: pointers to themselves")]
    [DataRow(DnsRecordType.SOA, "00 0161 C018 00000001 00000002 00000003 00000004 00000005", DisplayName = "SOA: a loop in the second name")]
    [DataRow(DnsRecordType.SRV, "0001 0002 0003 0161 C01D", DisplayName = "SRV: a label, then a pointer back to the label")]
    [DataRow(DnsRecordType.DNAME, "0161 C017", DisplayName = "DNAME: a label, then a pointer back to the label")]
    [DataRow(DnsRecordType.PTR, "C017", DisplayName = "PTR: a pointer to itself")]
    [DataRow(DnsRecordType.NSEC, "0161 C017 00 01 40", DisplayName = "NSEC: a loop in the next name")]
    [DataRow(DnsRecordType.RRSIG, "0001 0D 02 00000E10 65000000 64000000 3039 0161 C029 AABB", DisplayName = "RRSIG: a loop in the signer name")]
    [DataRow(DnsRecordType.HTTPS, "0001 0161 C019", DisplayName = "HTTPS: a loop in the target name")]
    [DataRow(DnsRecordType.HIP, "00 02 0000 0161 C01B", DisplayName = "HIP: a loop in a rendezvous server")]
    public void Record_WithAHostileNameInItsData_IsReadAsMalformedData(DnsRecordType type, string hex)
    {
        // The data starts at offset 23: header (12), root owner (1), type, class, TTL, and length (10).
        byte[] data = H.Hex(hex);
        byte[] message = Message(0, 1, 0, 0, RecordStart([0], type, data.Length), data);
        Check(message, hex);

        // The message is well formed: only this record's data is not. A cache can drop the record and keep the rest.
        Assert.IsTrue(DnsMessageReader.TryCreate(message, out DnsMessageReader reader));
        Assert.IsTrue(reader.TryReadRecord(out DnsRecordView view));
        Assert.AreEqual(23, view.DataOffset);
        DnsRecord record = view.ToRecord();
        UnknownRecordData unknown = Assert.IsInstanceOfType<UnknownRecordData>(record.Data);
        Assert.IsTrue(unknown.IsMalformed);
        Assert.AreEqual(type, unknown.Type);
        H.AssertBytes(data, unknown.Data);
        Assert.IsFalse(reader.IsMalformed);

        Assert.IsTrue(DnsMessage.TryParse(message, out DnsMessage? parsed));
        Assert.IsTrue(Assert.IsInstanceOfType<UnknownRecordData>(parsed.Answers[0].Data).IsMalformed);

        // A forwarder does not copy a record whose names it cannot read.
        byte[] buffer = new byte[512];
        var writer = new DnsMessageWriter(buffer, 1, 0x8180);
        if (type is not (DnsRecordType.HTTPS or DnsRecordType.HIP))
        {
            Assert.IsFalse(writer.TryCopyRecord(view), "The record is copied.");
            Assert.AreEqual(DnsHeader.Size, writer.Complete());
        }
    }

    [TestMethod]
    [Timeout(TimeLimit)]
    public void PointerIntoTheHeader_NeverThrows()
    {
        var failures = new Failures();
        for (int target = 0; target < DnsHeader.Size; target++)
        {
            for (int id = 0; id < 0x10000; id += 0x0101)
            {
                byte[] message = Message(1, 0, 0, 0, [0xC0, (byte)target], H.Hex("0001 0001"));
                message[0] = (byte)(id >> 8);
                message[1] = (byte)id;
                Check(message, $"Pointer to offset {target}, identifier {id:X4}", failures);
            }
        }
        failures.AssertNone();
    }

    [TestMethod]
    [Timeout(TimeLimit)]
    public void Counts_ThatPromiseMoreThanTheMessageHolds_AreRejectedAtOnce()
    {
        foreach (string counts in (string[])["FFFF 0000 0000 0000", "0000 FFFF 0000 0000", "0000 0000 FFFF 0000", "0000 0000 0000 FFFF", "FFFF FFFF FFFF FFFF"])
        {
            AssertRejected(H.Hex("1234 8180 " + counts), counts);
            AssertRejected(H.Cat(H.Hex("1234 8180 " + counts), H.Hex("00 0001 0001")), counts + " with one question");
        }

        // The largest counts that a message can hold: 65535 questions of 5 octets is too much for 65535 octets,
        // so use as many root questions as fit. The reader must not take longer than a moment.
        int n = (DnsMessage.MaxLength - DnsHeader.Size) / 5;
        byte[] many = new byte[DnsHeader.Size + n * 5];
        new DnsHeader { Id = 1, QuestionCount = (ushort)n }.Write(many);
        for (int i = 0; i < n; i++) many[DnsHeader.Size + i * 5 + 2] = 1;
        Assert.IsTrue(DnsMessage.TryParse(many, out DnsMessage? message));
        Assert.HasCount(n, message.Questions);
        Check(many, "The most questions that fit");

        // And records: a root owner, type A, and no data is 11 octets.
        n = (DnsMessage.MaxLength - DnsHeader.Size) / 11;
        many = new byte[DnsHeader.Size + n * 11];
        new DnsHeader { Id = 1, AnswerCount = (ushort)n }.Write(many);
        for (int i = 0; i < n; i++) many[DnsHeader.Size + i * 11 + 2] = 1;
        Assert.IsTrue(DnsMessage.TryParse(many, out message));
        Assert.HasCount(n, message.Answers);
        Check(many, "The most records that fit");
    }

    [TestMethod]
    [Timeout(TimeLimit)]
    [DataRow(0, true)]
    [DataRow(1, true)]
    [DataRow(2, false)]
    [DataRow(200, false)]
    public void RecordDataLength_BeyondTheMessage_IsRejected(int excess, bool accepted)
    {
        // Excess 0 is the valid message; excess 1 is accepted only because one more octet follows.
        byte[] message = Message(0, 1, 0, 0, RecordStart([0], DnsRecordType.TXT, 4 + excess), H.Hex("03616263"), excess == 1 ? [0x00] : []);
        Check(message, $"RDLENGTH {4 + excess}");
        Assert.AreEqual(accepted, DnsMessage.TryParse(message, out _));
        if (!accepted) AssertRejected(message, $"RDLENGTH {4 + excess}");
    }

    [TestMethod]
    [Timeout(TimeLimit)]
    public void NameOf255Octets_IsTheLimit_AlsoThroughPointers()
    {
        // 63 + 63 + 63 + 61 octets in four labels: 255 octets with the length octets and the root.
        byte[] longest = H.Cat(H.Label(63), H.Label(63), H.Label(63), H.Label(61), [0]);
        Assert.HasCount(255, longest);
        byte[] question = H.Cat(longest, H.Hex("0001 0001"));

        // A record owner that points to the long name is as long as that name.
        byte[] same = H.Cat(RecordStart(H.Hex("C00C"), DnsRecordType.A, 4), H.Hex("C0000201"));
        byte[] message = Message(1, 1, 0, 0, question, same);
        Check(message, "A pointer to a name of 255 octets");
        Assert.IsTrue(DnsMessage.TryParse(message, out DnsMessage? parsed));
        Assert.HasCount(255, parsed.Answers[0].Name.Wire.ToArray());

        // One more label in front of the pointer: 257 octets.
        byte[] longer = H.Cat(RecordStart(H.Hex("0161 C00C"), DnsRecordType.A, 4), H.Hex("C0000201"));
        AssertRejected(Message(1, 1, 0, 0, question, longer), "A label and a pointer to a name of 255 octets");

        // A label in front of a pointer to the second label: 2 + 191 = 193 octets.
        byte[] shorter = H.Cat(RecordStart(H.Hex("0161 C04C"), DnsRecordType.A, 4), H.Hex("C0000201"));
        message = Message(1, 1, 0, 0, question, shorter);
        Check(message, "A label and a pointer to the second label");
        Assert.IsTrue(DnsMessage.TryParse(message, out parsed));
        Assert.HasCount(2 + 255 - 64, parsed.Answers[0].Name.Wire.ToArray());

        // In record data the long name is fine, and one label more is malformed data in a message that is well formed.
        byte[] target = H.Cat(RecordStart(H.Hex("C00C"), DnsRecordType.CNAME, 4), H.Hex("0161 C00C"));
        message = Message(1, 1, 0, 0, question, target);
        Check(message, "CNAME to a name of 257 octets");
        Assert.IsTrue(DnsMessage.TryParse(message, out parsed));
        Assert.IsTrue(Assert.IsInstanceOfType<UnknownRecordData>(parsed.Answers[0].Data).IsMalformed);

        // A name of 256 octets without pointers.
        byte[] tooLong = H.Cat(H.Label(63), H.Label(63), H.Label(63), H.Label(62), [0]);
        AssertRejected(Message(1, 0, 0, 0, tooLong, H.Hex("0001 0001")), "A name of 256 octets");
    }

    /// <summary>
    /// A message with two records. The data of the first holds a chain of pointers, each to the pointer before it and the
    /// first to the root owner; the owner of the second record is a pointer to the last of the chain.
    /// </summary>
    private static byte[] PointerChain(int hops, out int ownerOffset)
    {
        int chain = hops - 1;
        byte[] pointers = new byte[chain * 2];
        for (int i = 0; i < chain; i++)
        {
            int target = i == 0 ? 12 : 23 + 2 * (i - 1);
            pointers[2 * i] = (byte)(0xC0 | (target >> 8));
            pointers[2 * i + 1] = (byte)target;
        }
        int last = chain == 0 ? 12 : 23 + 2 * (chain - 1);
        byte[] first = H.Cat(RecordStart([0], (DnsRecordType)65280, pointers.Length), pointers);
        byte[] second = H.Cat(RecordStart([(byte)(0xC0 | (last >> 8)), (byte)last], DnsRecordType.A, 4), H.Hex("C0000201"));
        ownerOffset = 12 + first.Length;
        return Message(0, 2, 0, 0, first, second);
    }

    [TestMethod]
    [Timeout(TimeLimit)]
    [DataRow(1, true)]
    [DataRow(2, true)]
    [DataRow(16, true)]
    [DataRow(127, true)]
    [DataRow(128, true, DisplayName = "128 pointers in a row: the limit")]
    [DataRow(129, false, DisplayName = "129 pointers in a row: rejected")]
    [DataRow(130, false)]
    [DataRow(1000, false)]
    [DataRow(8000, false)]
    public void PointerChain_IsFollowedUpToTheLimit(int hops, bool accepted)
    {
        byte[] message = PointerChain(hops, out int ownerOffset);
        Check(message, $"{hops} pointers in a row");

        Span<byte> name = stackalloc byte[DnsName.MaxWireLength];
        Assert.AreEqual(accepted, DnsNameWire.TryRead(message, ownerOffset, name, out int written, out int consumed));
        Assert.AreEqual(accepted, DnsNameWire.CompressedEquals(message, ownerOffset, [0]));
        if (accepted)
        {
            Assert.AreEqual(1, written);
            Assert.AreEqual(2, consumed);
            Assert.AreEqual(0, name[0]);
        }

        Assert.AreEqual(accepted, DnsMessage.TryParse(message, out DnsMessage? parsed));
        if (accepted)
        {
            Assert.HasCount(2, parsed!.Answers);
            Assert.AreEqual(DnsName.Root, parsed.Answers[1].Name);
            Assert.AreEqual("192.0.2.1", parsed.Answers[1].Data.ToString());
        }
        else
        {
            AssertRejected(message, $"{hops} pointers in a row");
        }
    }

    [TestMethod]
    [Timeout(TimeLimit)]
    public void LargestMessage_WhereEveryNameIsTheLongestNameThroughTheMostPointers_IsReadQuickly()
    {
        // The work per name is limited (128 pointers, 255 octets), so the largest message is read in a moment
        // although every one of its records asks for the most work that a name can ask for.
        var data = new List<byte>(DnsMessage.MaxLength);
        byte[] longest = H.Cat(H.Label(63), H.Label(63), H.Label(63), H.Label(61), [0]);
        data.AddRange(new byte[DnsHeader.Size]);
        data.AddRange(longest);
        data.AddRange(H.Hex("0001 0001"));

        // One record whose data is a chain of 127 pointers that ends at the long name.
        var chain = new List<byte>();
        int chainStart = data.Count + 2 + 10;
        for (int i = 0; i < 127; i++)
        {
            int target = i == 0 ? 12 : chainStart + 2 * (i - 1);
            chain.Add((byte)(0xC0 | (target >> 8)));
            chain.Add((byte)target);
        }
        data.AddRange(RecordStart(H.Hex("C00C"), (DnsRecordType)65280, chain.Count));
        data.AddRange(chain);
        int last = chainStart + 2 * 126;
        byte[] pointer = [(byte)(0xC0 | (last >> 8)), (byte)last];

        // CNAME records: owner and target both go through the whole chain.
        int records = 1;
        while (data.Count + 14 <= DnsMessage.MaxLength)
        {
            data.AddRange(RecordStart(pointer, DnsRecordType.CNAME, 2));
            data.AddRange(pointer);
            records++;
        }
        byte[] message = data.ToArray();
        new DnsHeader { Id = 7, RawFlags = 0x8180, QuestionCount = 1, AnswerCount = (ushort)records }.Write(message);

        var watch = System.Diagnostics.Stopwatch.StartNew();
        Assert.IsTrue(DnsMessage.TryParse(message, out DnsMessage? parsed));
        watch.Stop();
        Assert.HasCount(records, parsed.Answers);
        Assert.IsGreaterThan(4000, records);
        Assert.HasCount(255, parsed.Answers[^1].Name.Wire.ToArray());
        Assert.AreEqual(parsed.Questions[0].Name, Assert.IsInstanceOfType<NameRecordData>(parsed.Answers[^1].Data).Target);
        Assert.IsLessThan(5000, watch.ElapsedMilliseconds, "Reading the largest message takes too long.");

        // With compression the message can be written again. Without it, it is far larger than a message can be.
        byte[] compressed = parsed.ToArray();
        Assert.IsTrue(DnsMessage.TryParse(compressed, out DnsMessage? again));
        Assert.HasCount(records, again.Answers);
        Assert.ThrowsExactly<InvalidOperationException>(() => parsed.ToArray(compress: false));

        Check(message, "The largest message");
    }

    [TestMethod]
    [Timeout(TimeLimit)]
    public void HipRecord_WhoseNamesExpandBeyond65535Octets_IsMalformedData()
    {
        // HIP has a list of names. With compression (which RFC 8005 forbids there) a few kilobytes of pointers stand for
        // more octets than record data can hold. Data that can never be written again is not accepted as HIP data.
        byte[] longest = H.Cat(H.Label(63), H.Label(63), H.Label(63), H.Label(61), [0]);
        byte[] question = H.Cat(longest, H.Hex("0001 0001"));

        foreach ((int servers, bool typed) in ((int, bool)[])[(1, true), (100, true), (256, true), (257, false), (2000, false)])
        {
            // HIT length 1, algorithm 2, key length 1, the HIT, the key, then the servers: each a pointer to the name of 255 octets.
            byte[] rdata = new byte[6 + 2 * servers];
            H.Hex("01 02 0001 AA BB").CopyTo(rdata, 0);
            for (int i = 0; i < servers; i++)
            {
                rdata[6 + 2 * i] = 0xC0;
                rdata[7 + 2 * i] = 0x0C;
            }
            byte[] message = Message(1, 1, 0, 0, question, RecordStart(H.Hex("C00C"), DnsRecordType.HIP, rdata.Length), rdata);
            Check(message, $"HIP with {servers} compressed servers");

            Assert.IsTrue(DnsMessage.TryParse(message, out DnsMessage? parsed));
            DnsRecordData data = parsed.Answers[0].Data;
            // 6 + 256 * 255 = 65286 octets fit; 6 + 257 * 255 = 65541 octets do not.
            if (typed)
            {
                HipRecordData hip = Assert.IsInstanceOfType<HipRecordData>(data);
                Assert.HasCount(servers, hip.RendezvousServers);
                Assert.HasCount(6 + 255 * servers, hip.ToArray());
            }
            else
            {
                Assert.IsTrue(Assert.IsInstanceOfType<UnknownRecordData>(data).IsMalformed);
            }
            // Whatever the reader gives can be compared, hashed, and written.
            _ = data.GetHashCode();
            Assert.IsTrue(data.Equals(DnsRecordData.Read(DnsRecordType.HIP, data.ToArray())) || !typed);
        }

        // The same limit holds for data that a program builds.
        DnsName name = DnsName.FromWire(longest);
        Assert.HasCount(6 + 255 * 256, new HipRecordData(2, [0xAA], [0xBB], Enumerable.Repeat(name, 256).ToArray()).ToArray());
        Assert.ThrowsExactly<ArgumentException>(() => new HipRecordData(2, [0xAA], [0xBB], Enumerable.Repeat(name, 257).ToArray()));
    }

    [TestMethod]
    [Timeout(TimeLimit)]
    [DataRow(253, false, DisplayName = "RRSIG: the signer name grows by 253 octets")]
    [DataRow(24, false, DisplayName = "RRSIG: the signer name grows by 24 octets, one too many")]
    [DataRow(23, true, DisplayName = "RRSIG: the signer name grows by 23 octets, to exactly 65535")]
    [DataRow(1, true, DisplayName = "RRSIG: the signer name grows by 1 octet")]
    [DataRow(-1, true, DisplayName = "RRSIG: the signer name is the root")]
    public void LargestRecordData_WhoseCompressedNameMakesItLongerThan65535Octets_IsMalformedData(int growth, bool typed)
    {
        // A message of 65535 octets with one RRSIG record at the root: 65512 octets of record data. The signer name is a
        // pointer to the start of the record data, and the octets there (the fixed fields and the signature itself) read
        // as a name. Written out, the name is longer than the pointer, and the data is longer than RDLENGTH can express.
        // Such data cannot be written, compared, or hashed, so the reader does not give it as RRSIG data.
        const int DataOffset = DnsHeader.Size + 1 + 10, DataLength = DnsMessage.MaxLength - DataOffset;
        byte[] rdata = new byte[DataLength];
        rdata.AsSpan().Fill((byte)'a');
        rdata[18] = 0xC0;
        rdata[19] = DataOffset;
        // The name at the start of the data: labels of up to 63 octets, growth + 2 octets in all.
        int at = 0;
        for (int left = growth + 1; left > 0;)
        {
            int label = Math.Min(63, left - 1);
            Assert.IsGreaterThan(0, label);
            rdata[at] = (byte)label;
            at += 1 + label;
            left -= 1 + label;
        }
        rdata[at] = 0;

        byte[] message = Message(0, 1, 0, 0, RecordStart([0], DnsRecordType.RRSIG, DataLength), rdata);
        Assert.HasCount(DnsMessage.MaxLength, message);
        Check(message, $"RRSIG that grows by {growth}");

        Assert.IsTrue(DnsMessage.TryParse(message, out DnsMessage? parsed));
        DnsRecordData data = parsed.Answers[0].Data;
        if (typed)
        {
            RrsigRecordData rrsig = Assert.IsInstanceOfType<RrsigRecordData>(data);
            Assert.AreEqual(growth + 2, rrsig.SignerName.WireLength);
            Assert.HasCount(DataLength + growth, rrsig.ToArray());
            Assert.AreEqual(data, DnsRecordData.Read(DnsRecordType.RRSIG, rrsig.ToArray()));
        }
        else
        {
            UnknownRecordData unknown = Assert.IsInstanceOfType<UnknownRecordData>(data);
            Assert.IsTrue(unknown.IsMalformed);
            H.AssertBytes(rdata, unknown.Data);
        }
        // Whatever the reader gives can be compared, hashed, and written.
        _ = data.GetHashCode();
        Assert.IsTrue(data.Equals(data));
        Assert.HasCount(typed ? DataLength + growth : DataLength, data.ToArray());
    }

    [TestMethod]
    [DataRow("00 02 0001 BB", DisplayName = "HIP: no HIT")]
    [DataRow("01 02 0000 AA", DisplayName = "HIP: no public key")]
    [DataRow("00 02 0000", DisplayName = "HIP: neither")]
    [DataRow("00 02 0000 03777777076578616D706C6503636F6D00", DisplayName = "HIP: only a rendezvous server")]
    public void HipRecord_WithoutHitOrKey_IsMalformedData(string hex)
    {
        // The text form "algorithm hit key [servers]" cannot express an absent HIT or key, so the data is not HIP data.
        UnknownRecordData unknown = Assert.IsInstanceOfType<UnknownRecordData>(DnsRecordData.Read(DnsRecordType.HIP, H.Hex(hex)));
        Assert.IsTrue(unknown.IsMalformed);
        H.AssertBytes(H.Hex(hex), unknown.Data);
        Assert.ThrowsExactly<ArgumentException>(() => new HipRecordData(2, [], [0xBB], []));
        Assert.ThrowsExactly<ArgumentException>(() => new HipRecordData(2, [0xAA], [], []));
        Assert.ThrowsExactly<ArgumentException>(() => new HipRecordData(2, [0xAA], new byte[65536], []));
    }
}
