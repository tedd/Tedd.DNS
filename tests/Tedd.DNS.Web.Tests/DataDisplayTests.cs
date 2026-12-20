namespace Tedd.DNS.Web.Tests;

/// <summary>The display of shares as percentages.</summary>
[TestClass]
public sealed class DataDisplayTests
{
    /// <summary>The rounding does not show "100%" while a remainder exists, and does not show "0%" for a share that is not zero.</summary>
    [TestMethod]
    [DataRow(0L, 0L, "0%")]
    [DataRow(0L, 500L, "0%")]
    [DataRow(500L, 500L, "100%")]
    [DataRow(1L, 2L, "50%")]
    [DataRow(874L, 1000L, "87.4%")]
    [DataRow(3_583L, 3_600L, "99.5%")]
    [DataRow(9_996L, 10_000L, "99.9%")]
    [DataRow(999_999L, 1_000_000L, "99.9%")]
    [DataRow(1L, 1_000_000L, "0.1%")]
    public void PercentDoesNotHideARemainder(long part, long total, string expected) =>
        Assert.AreEqual(expected, DataDisplay.Percent(part, total));
}
