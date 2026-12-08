using System.Net;

namespace Tedd.DNS.Core.Tests;

[TestClass]
public sealed class SmokeTests
{
    [TestMethod]
    public void QueryAndResponseRoundTrip()
    {
        DnsMessage query = DnsMessage.CreateQuery("www.Example.com", DnsRecordType.A, dnssecOk: true);
        DnsMessage parsedQuery = DnsMessage.Parse(query.ToArray());
        Assert.AreEqual(query.Id, parsedQuery.Id);
        Assert.AreEqual(new DnsName(), DnsName.Root);
        Assert.AreEqual(DnsName.Parse("WWW.example.COM."), parsedQuery.Questions[0].Name);
        Assert.IsTrue(parsedQuery.Edns!.DnssecOk);

        DnsMessage response = DnsMessage.CreateResponse(parsedQuery);
        response.AddAnswer(IPAddress.Parse("192.0.2.1")).AddAnswer(IPAddress.Parse("2001:db8::1"));
        response.Answers.Add(DnsRecord.Parse("www.example.com. 60 IN MX 10 mail.example.com."));
        response.Answers.Add(DnsRecord.Parse("www.example.com. 60 IN TXT \"hello world\" \"second\""));
        response.Answers.Add(DnsRecord.Parse("www.example.com. 60 IN HTTPS 1 . alpn=\"h2,h3\" ipv4hint=192.0.2.1 port=8443"));
        response.Answers.Add(DnsRecord.Parse("www.example.com. 60 IN CAA 0 issue \"letsencrypt.org\""));
        byte[] wire = response.ToArray();
        DnsMessage parsed = DnsMessage.Parse(wire);
        Assert.AreEqual(6, parsed.Answers.Count);
        for (int i = 0; i < 6; i++) Assert.AreEqual(response.Answers[i].ToString(), parsed.Answers[i].ToString(), ignoreCase: true);
        Assert.IsTrue(wire.Length < response.ToArray(compress: false).Length);
        Console.WriteLine(parsed);
    }

    [TestMethod]
    public void SignAndVerify()
    {
        using DnssecSigningKey key = DnssecSigningKey.Generate();
        DnsRecord[] set = [DnsRecord.Parse("a.example. 300 IN A 192.0.2.2"), DnsRecord.Parse("A.example. 300 IN A 192.0.2.1")];
        DnsRecord sig = key.Sign(set, "example", DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(1));
        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(set, (RrsigRecordData)sig.Data, key.PublicKey));
        DnsRecord[] tampered = [set[0], DnsRecord.Parse("a.example. 300 IN A 192.0.2.3")];
        Assert.AreEqual(DnssecVerifyResult.InvalidSignature, Dnssec.VerifyRecordSet(tampered, (RrsigRecordData)sig.Data, key.PublicKey));
    }
}
