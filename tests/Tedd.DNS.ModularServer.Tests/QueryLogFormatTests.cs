using System.Net;

namespace Tedd.DNS.ModularServer.Tests;

/// <summary>The binary record of the query log.</summary>
[TestClass]
public sealed class QueryLogFormatTests
{
    private static readonly byte[] Header = [0x12, 0x34, 0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0];

    [TestMethod]
    [DataRow("192.0.2.7", 20)]
    [DataRow("2001:db8::7", 32)]
    public void RecordKeepsEachField(string address, int fixedLength)
    {
        DnsName name = DnsName.Parse("www.example.org");
        byte[] buffer = new byte[512];
        const long time = 1_765_000_000_123;
        int written = DnsQueryLogFormat.Write(buffer, time, TimeSpan.FromMilliseconds(12.3).Ticks, new NetAddress(IPAddress.Parse(address)), DnsTransportProtocol.Tls,
            DnsQueryStatus.BlockedRegex, 0xA5, DnsRecordType.HTTPS, name.Wire, Header);
        Assert.AreEqual(fixedLength + name.WireLength + Header.Length, written);

        Assert.IsTrue(DnsQueryLogFormat.TryRead(buffer.AsSpan(0, written), out DnsQueryLogRecord record, out int consumed));
        Assert.AreEqual(written, consumed);
        Assert.AreEqual(1_765_000_000u, record.UnixSeconds);
        Assert.AreEqual(123, record.Milliseconds);
        Assert.AreEqual(time, record.UnixMilliseconds);
        Assert.AreEqual(DateTimeOffset.FromUnixTimeMilliseconds(time), record.Time);
        Assert.AreEqual(123, record.ElapsedUnits);
        Assert.AreEqual(address, record.Source.ToString());
        Assert.AreEqual(DnsTransportProtocol.Tls, record.Protocol);
        Assert.AreEqual(DnsQueryStatus.BlockedRegex, record.Status);
        Assert.AreEqual(0xA5, record.Tag);
        Assert.AreEqual(DnsRecordType.HTTPS, record.QuestionType);
        Assert.AreEqual("www.example.org", record.GetQuestionName());
        Assert.AreEqual(DnsResponseCode.NameError, record.ResponseCode);
        CollectionAssert.AreEqual(Header, record.Response.ToArray());
    }

    [TestMethod]
    public void RecordsJoinAndAMalformedTailStopsTheRead()
    {
        byte[] buffer = new byte[512];
        int first = DnsQueryLogFormat.Write(buffer, 1000, 0, default, DnsTransportProtocol.Udp, DnsQueryStatus.Forwarded, 0, DnsRecordType.A, DnsName.Parse("a.example").Wire, default);
        int second = DnsQueryLogFormat.Write(buffer.AsSpan(first), 2999, long.MaxValue, default, DnsTransportProtocol.Https, DnsQueryStatus.Cached, 0, DnsRecordType.AAAA, default, default);
        Assert.AreNotEqual(0, first);
        Assert.AreNotEqual(0, second);
        Assert.AreEqual(2, DnsQueryLogFormat.Count(buffer.AsSpan(0, first + second)));
        Assert.AreEqual(1, DnsQueryLogFormat.Count(buffer.AsSpan(0, first + second - 1)), "A cut record is not read.");

        Assert.IsTrue(DnsQueryLogFormat.TryRead(buffer.AsSpan(first, second), out DnsQueryLogRecord record, out _));
        Assert.AreEqual(2u, record.UnixSeconds);
        Assert.AreEqual(999, record.Milliseconds);
        Assert.AreEqual(ushort.MaxValue, record.ElapsedUnits, "The time to answer saturates.");
        Assert.AreEqual(".", record.GetQuestionName(), "An empty name is the root.");
        Assert.IsNull(record.ResponseCode);

        // A millisecond value above 999 is not a record of this format.
        buffer[first + 6] = 0xFF;
        Assert.IsFalse(DnsQueryLogFormat.TryRead(buffer.AsSpan(first, second), out _, out _));

        Assert.AreEqual(0, DnsQueryLogFormat.Write(new byte[10], 1000, 0, default, DnsTransportProtocol.Udp, DnsQueryStatus.Forwarded, 0, DnsRecordType.A, default, default),
            "A destination that is too small gets nothing.");
    }
}
