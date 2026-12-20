namespace Tedd.DNS.ModularServer.Tests;

[TestClass]
public sealed class UpstreamModeConfigTests
{
    [TestMethod]
    [DataRow(null, DnsUpstreamMode.Parallel)]
    [DataRow("", DnsUpstreamMode.Parallel)]
    [DataRow("failover", DnsUpstreamMode.Failover)]
    [DataRow("round-robin", DnsUpstreamMode.RoundRobin)]
    [DataRow("roundrobin", DnsUpstreamMode.RoundRobin)]
    [DataRow("ROUND-ROBIN", DnsUpstreamMode.RoundRobin)]
    [DataRow("parallel", DnsUpstreamMode.Parallel)]
    [DataRow("all", DnsUpstreamMode.Parallel)]
    [DataRow("unknown", DnsUpstreamMode.Parallel)]
    public void ParseUpstreamMode_MapsExpectedValues(string? raw, DnsUpstreamMode expected)
    {
        Assert.AreEqual(expected, ModularDnsServer.ParseUpstreamMode(raw));
    }

    [TestMethod]
    public void FormatUpstreamMode_RoundTrips()
    {
        foreach (DnsUpstreamMode mode in Enum.GetValues<DnsUpstreamMode>())
        {
            string formatted = ModularDnsServer.FormatUpstreamMode(mode);
            Assert.AreEqual(mode, ModularDnsServer.ParseUpstreamMode(formatted));
        }
    }
}
