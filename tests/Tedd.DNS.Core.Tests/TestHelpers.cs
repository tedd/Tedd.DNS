using System.Text;

namespace Tedd.DNS.Core.Tests;

/// <summary>Shared helpers for the test suite.</summary>
internal static class H
{
    /// <summary>Decodes hex text. White space is ignored.</summary>
    public static byte[] Hex(string hex)
    {
        var sb = new StringBuilder(hex.Length);
        foreach (char c in hex)
            if (!char.IsWhiteSpace(c)) sb.Append(c);
        return Convert.FromHexString(sb.ToString());
    }

    public static string Hex(ReadOnlySpan<byte> data) => Convert.ToHexString(data);

    /// <summary>The uncompressed wire format of a name in presentation format.</summary>
    public static byte[] Wire(string name) => DnsName.Parse(name).Wire.ToArray();

    /// <summary>Joins byte sequences.</summary>
    public static byte[] Cat(params byte[][] parts)
    {
        var list = new List<byte>();
        foreach (byte[] p in parts) list.AddRange(p);
        return list.ToArray();
    }

    /// <summary>One wire-format label of <paramref name="length"/> octets.</summary>
    public static byte[] Label(int length, byte fill = (byte)'a')
    {
        byte[] label = new byte[1 + length];
        label[0] = (byte)length;
        label.AsSpan(1).Fill(fill);
        return label;
    }

    public static void AssertBytes(ReadOnlySpan<byte> expected, ReadOnlySpan<byte> actual, string? message = null)
    {
        if (!expected.SequenceEqual(actual))
            Assert.Fail($"{message} Expected <{Hex(expected)}> but was <{Hex(actual)}>.");
    }

    /// <summary>Reads RDATA through a complete message so that compression pointers can be followed.</summary>
    public static DnsMessage RoundTrip(DnsMessage message, bool compress = true) => DnsMessage.Parse(message.ToArray(compress));

    /// <summary>The presentation form of a name read from a message at an offset.</summary>
    public static string NameAt(ReadOnlySpan<byte> message, int offset)
    {
        Span<byte> buffer = stackalloc byte[DnsName.MaxWireLength];
        Assert.IsTrue(DnsNameWire.TryRead(message, offset, buffer, out int written, out _), $"No valid name at offset {offset}.");
        return DnsName.FromWire(buffer[..written].ToArray()).ToString();
    }
}
