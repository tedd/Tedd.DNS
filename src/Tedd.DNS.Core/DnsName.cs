using System.Globalization;
using System.Runtime.CompilerServices;

namespace Tedd.DNS;

/// <summary>
/// A domain name in uncompressed wire format. The value wraps caller-owned or library-owned memory and does not copy it.
/// Comparison is ASCII case-insensitive as RFC 4343 specifies. The default value is the root name.
/// </summary>
public readonly struct DnsName : IEquatable<DnsName>, IComparable<DnsName>
{
    /// <summary>Maximum length of a name in wire format, including the root label.</summary>
    public const int MaxWireLength = 255;
    /// <summary>Maximum length of one label.</summary>
    public const int MaxLabelLength = 63;

    private static readonly byte[] s_root = [0];
    private readonly ReadOnlyMemory<byte> _wire;

    private DnsName(ReadOnlyMemory<byte> wire) => _wire = wire;

    /// <summary>The root name ".".</summary>
    public static DnsName Root => default;

    /// <summary>The uncompressed wire format, including the terminal zero octet.</summary>
    public ReadOnlySpan<byte> Wire => _wire.IsEmpty ? s_root : _wire.Span;

    /// <summary>The uncompressed wire format as memory.</summary>
    public ReadOnlyMemory<byte> WireMemory => _wire.IsEmpty ? s_root : _wire;

    public int WireLength => _wire.IsEmpty ? 1 : _wire.Length;

    public bool IsRoot => _wire.Length <= 1;

    /// <summary>The number of labels, not counting the root label.</summary>
    public int LabelCount => DnsNameWire.CountLabels(Wire);

    /// <summary>True if the first label is the wildcard label "*".</summary>
    public bool IsWildcard
    {
        get
        {
            ReadOnlySpan<byte> w = Wire;
            return w.Length > 2 && w[0] == 1 && w[1] == (byte)'*';
        }
    }

    /// <summary>Wraps validated wire-format memory without a copy.</summary>
    /// <exception cref="DnsFormatException">The memory is not a valid uncompressed name.</exception>
    public static DnsName FromWire(ReadOnlyMemory<byte> wire)
    {
        if (!DnsNameWire.IsValid(wire.Span)) DnsFormatException.Throw("Invalid wire-format domain name.");
        return new DnsName(wire);
    }

    /// <summary>Wraps wire-format memory that the caller has already validated.</summary>
    public static DnsName FromWireUnchecked(ReadOnlyMemory<byte> wire) => new(wire);

    /// <summary>Parses presentation format. Accepts an optional trailing dot, backslash escapes, and internationalized names.</summary>
    public static DnsName Parse(ReadOnlySpan<char> text)
    {
        if (!TryParse(text, out DnsName name)) DnsFormatException.Throw($"Invalid domain name '{text}'.");
        return name;
    }

    public static DnsName Parse(string text) => Parse(text.AsSpan());

    /// <summary>Parses presentation format. Allocates one array for the result.</summary>
    public static bool TryParse(ReadOnlySpan<char> text, out DnsName name)
    {
        Span<byte> buffer = stackalloc byte[MaxWireLength];
        if (!DnsNameWire.TryParse(text, buffer, out int written))
        {
            if (ContainsNonAscii(text))
            {
                try
                {
                    string ascii = new IdnMapping().GetAscii(text.ToString());
                    if (DnsNameWire.TryParse(ascii, buffer, out written))
                    {
                        name = new DnsName(buffer[..written].ToArray());
                        return true;
                    }
                }
                catch (ArgumentException) { }
            }
            name = default;
            return false;
        }
        name = written == 1 ? default : new DnsName(buffer[..written].ToArray());
        return true;
    }

    /// <summary>
    /// Parses a name of a zone file: "@" is <paramref name="origin"/>, and a name without a period at its end is
    /// relative to <paramref name="origin"/>. A name with a period at its end is complete.
    /// </summary>
    public static bool TryParse(ReadOnlySpan<char> text, DnsName origin, out DnsName name)
    {
        if (text is "@")
        {
            name = origin;
            return true;
        }
        if (text.IsEmpty || !TryParse(text, out name))
        {
            name = default;
            return false;
        }
        if (origin.IsRoot || EndsWithPeriod(text)) return true;
        ReadOnlySpan<byte> relative = name.Wire[..^1], suffix = origin.Wire;
        if (relative.Length + suffix.Length > MaxWireLength)
        {
            name = default;
            return false;
        }
        byte[] wire = new byte[relative.Length + suffix.Length];
        relative.CopyTo(wire);
        suffix.CopyTo(wire.AsSpan(relative.Length));
        name = new DnsName(wire);
        return true;
    }

    /// <inheritdoc cref="TryParse(ReadOnlySpan{char}, DnsName, out DnsName)"/>
    /// <exception cref="DnsFormatException">The text is not a name, or the name with the origin is too long.</exception>
    public static DnsName Parse(ReadOnlySpan<char> text, DnsName origin)
    {
        if (!TryParse(text, origin, out DnsName name)) DnsFormatException.Throw($"Invalid domain name '{text}'.");
        return name;
    }

    /// <summary>True if the text ends with a period that is not escaped with a backslash.</summary>
    private static bool EndsWithPeriod(ReadOnlySpan<char> text)
    {
        if (text.IsEmpty || text[^1] != '.') return false;
        int escapes = 0;
        for (int i = text.Length - 2; i >= 0 && text[i] == '\\'; i--) escapes++;
        return (escapes & 1) == 0;
    }

    private static bool ContainsNonAscii(ReadOnlySpan<char> text)
    {
        foreach (char c in text) if (c > 0x7F) return true;
        return false;
    }

    public static implicit operator DnsName(string text) => Parse(text);

    /// <summary>Returns the name without its first label. The root name returns itself.</summary>
    public DnsName GetParent()
    {
        if (IsRoot) return this;
        ReadOnlyMemory<byte> rest = _wire[(1 + _wire.Span[0])..];
        return rest.Length <= 1 ? default : new DnsName(rest);
    }

    /// <summary>Returns the rightmost <paramref name="labelCount"/> labels.</summary>
    public DnsName GetSuffix(int labelCount)
    {
        int total = LabelCount;
        if (labelCount >= total) return this;
        ReadOnlyMemory<byte> m = _wire;
        for (int i = total - labelCount; i > 0; i--) m = m[(1 + m.Span[0])..];
        return m.Length <= 1 ? default : new DnsName(m);
    }

    /// <summary>True if this name equals <paramref name="parent"/> or is below it.</summary>
    public bool IsSubdomainOf(DnsName parent) => DnsNameWire.IsSubdomain(Wire, parent.Wire);

    /// <summary>Returns a new name with <paramref name="label"/> prepended.</summary>
    public DnsName Prepend(ReadOnlySpan<byte> label)
    {
        if (label.Length is 0 or > MaxLabelLength || label.Length + 1 + WireLength > MaxWireLength)
            DnsFormatException.Throw("Label length out of range.");
        byte[] wire = new byte[1 + label.Length + WireLength];
        wire[0] = (byte)label.Length;
        label.CopyTo(wire.AsSpan(1));
        Wire.CopyTo(wire.AsSpan(1 + label.Length));
        return new DnsName(wire);
    }

    /// <summary>Returns a copy with ASCII letters in lower case.</summary>
    public DnsName ToLowerInvariant()
    {
        ReadOnlySpan<byte> w = Wire;
        if (!DnsNameWire.HasUpperCase(w)) return this;
        byte[] copy = new byte[w.Length];
        DnsNameWire.ToLower(w, copy);
        return new DnsName(copy);
    }

    /// <summary>Returns a copy that owns its memory. Use it when the source buffer will be reused.</summary>
    public DnsName Clone() => IsRoot ? default : new DnsName(_wire.ToArray());

    public bool Equals(DnsName other) => DnsNameWire.EqualsIgnoreCase(Wire, other.Wire);
    public bool Equals(ReadOnlySpan<byte> wire) => DnsNameWire.EqualsIgnoreCase(Wire, wire);
    public override bool Equals(object? obj) => obj is DnsName n && Equals(n);
    public override int GetHashCode() => DnsNameWire.GetHashCode(Wire);
    public static bool operator ==(DnsName a, DnsName b) => a.Equals(b);
    public static bool operator !=(DnsName a, DnsName b) => !a.Equals(b);

    /// <summary>Canonical DNS name order (RFC 4034 section 6.1).</summary>
    public int CompareTo(DnsName other) => DnsNameWire.CompareCanonical(Wire, other.Wire);

    /// <summary>Presentation format without a trailing dot. The root name gives ".".</summary>
    public override string ToString() => ToString(trailingDot: false);

    public string ToString(bool trailingDot)
    {
        Span<char> buffer = stackalloc char[DnsNameWire.MaxPresentationLength];
        DnsNameWire.TryFormat(Wire, buffer, out int written, trailingDot);
        return new string(buffer[..written]);
    }

    public bool TryFormat(Span<char> destination, out int charsWritten, bool trailingDot = false)
        => DnsNameWire.TryFormat(Wire, destination, out charsWritten, trailingDot);
}

/// <summary>Allocation-free operations on domain names in wire format.</summary>
public static class DnsNameWire
{
    /// <summary>Upper bound on the presentation length of a name: every octet as a "\DDD" escape.</summary>
    public const int MaxPresentationLength = 1024;

    private static readonly int s_hashSeed = Random.Shared.Next();

    /// <summary>Validates an uncompressed wire-format name: label lengths, total length, and exact termination.</summary>
    public static bool IsValid(ReadOnlySpan<byte> wire)
    {
        if (wire.Length is 0 or > DnsName.MaxWireLength) return false;
        int pos = 0;
        while (true)
        {
            if (pos >= wire.Length) return false;
            byte len = wire[pos];
            if (len == 0) return pos == wire.Length - 1;
            if (len > DnsName.MaxLabelLength) return false;
            pos += 1 + len;
        }
    }

    public static int CountLabels(ReadOnlySpan<byte> wire)
    {
        int count = 0, pos = 0;
        while (pos < wire.Length && wire[pos] != 0)
        {
            count++;
            pos += 1 + wire[pos];
        }
        return count;
    }

    /// <summary>
    /// Reads a possibly compressed name at <paramref name="offset"/> in <paramref name="message"/> and writes it uncompressed.
    /// Rejects forward pointers, pointer loops, reserved label types, and names longer than 255 octets.
    /// </summary>
    /// <param name="written">The uncompressed length.</param>
    /// <param name="consumed">The number of octets the name occupies at <paramref name="offset"/>.</param>
    public static bool TryRead(ReadOnlySpan<byte> message, int offset, Span<byte> destination, out int written, out int consumed)
    {
        written = 0;
        consumed = 0;
        int pos = offset, w = 0, hops = 0;
        bool jumped = false;
        while (true)
        {
            if ((uint)pos >= (uint)message.Length) return false;
            byte len = message[pos];
            if (len == 0)
            {
                if (w >= destination.Length) return false;
                destination[w++] = 0;
                if (!jumped) consumed = pos + 1 - offset;
                written = w;
                return true;
            }
            if ((len & 0xC0) == 0xC0)
            {
                if (pos + 1 >= message.Length) return false;
                int pointer = ((len & 0x3F) << 8) | message[pos + 1];
                if (!jumped)
                {
                    consumed = pos + 2 - offset;
                    jumped = true;
                }
                // A pointer must go strictly backwards. Together with the 255-octet limit this bounds the walk.
                // The hop limit stops a hostile message from costing one step per two octets for every name it holds.
                if (pointer >= pos || ++hops > MaxPointerHops) return false;
                pos = pointer;
                continue;
            }
            if ((len & 0xC0) != 0) return false;
            int total = 1 + len;
            if (pos + total > message.Length) return false;
            if (w + total > destination.Length || w + total > DnsName.MaxWireLength - 1) return false;
            message.Slice(pos, total).CopyTo(destination[w..]);
            w += total;
            pos += total;
        }
    }

    /// <summary>
    /// The most compression pointers one name can use. A name has at most 127 labels, so an encoder never needs more;
    /// a longer chain only exists to make a decoder work.
    /// </summary>
    internal const int MaxPointerHops = 128;

    /// <summary>
    /// Validates a possibly compressed name at <paramref name="offset"/> by the rules of <see cref="TryRead"/>, without a copy:
    /// pointers are followed and must go backwards, label types must be valid, and the uncompressed name must fit 255 octets.
    /// </summary>
    /// <param name="consumed">The number of octets the name occupies at <paramref name="offset"/>.</param>
    internal static bool TryMeasure(ReadOnlySpan<byte> message, int offset, out int consumed)
    {
        consumed = 0;
        int pos = offset, length = 0, hops = 0;
        bool jumped = false;
        while (true)
        {
            if ((uint)pos >= (uint)message.Length) return false;
            byte len = message[pos];
            if (len == 0)
            {
                if (!jumped) consumed = pos + 1 - offset;
                return true;
            }
            if ((len & 0xC0) == 0xC0)
            {
                if (pos + 1 >= message.Length) return false;
                int pointer = ((len & 0x3F) << 8) | message[pos + 1];
                if (!jumped)
                {
                    consumed = pos + 2 - offset;
                    jumped = true;
                }
                if (pointer >= pos || ++hops > MaxPointerHops) return false;
                pos = pointer;
                continue;
            }
            if ((len & 0xC0) != 0) return false;
            int total = 1 + len;
            if (pos + total > message.Length || length + total > DnsName.MaxWireLength - 1) return false;
            length += total;
            pos += total;
        }
    }

    /// <summary>Finds the length of a possibly compressed name at <paramref name="offset"/> without a copy.</summary>
    public static bool TrySkip(ReadOnlySpan<byte> message, int offset, out int consumed)
    {
        int pos = offset;
        consumed = 0;
        while (true)
        {
            if ((uint)pos >= (uint)message.Length) return false;
            byte len = message[pos];
            if (len == 0)
            {
                consumed = pos + 1 - offset;
                return consumed <= DnsName.MaxWireLength;
            }
            if ((len & 0xC0) == 0xC0)
            {
                if (pos + 1 >= message.Length) return false;
                consumed = pos + 2 - offset;
                return true;
            }
            if ((len & 0xC0) != 0) return false;
            pos += 1 + len;
            if (pos - offset > DnsName.MaxWireLength) return false;
        }
    }

    /// <summary>Compares a possibly compressed name in a message with an uncompressed name. No buffer is used.</summary>
    public static bool CompressedEquals(ReadOnlySpan<byte> message, int offset, ReadOnlySpan<byte> wireName)
    {
        int pos = offset, n = 0, guard = 0;
        while (true)
        {
            if ((uint)pos >= (uint)message.Length || (uint)n >= (uint)wireName.Length) return false;
            byte len = message[pos];
            if ((len & 0xC0) == 0xC0)
            {
                if (pos + 1 >= message.Length) return false;
                int pointer = ((len & 0x3F) << 8) | message[pos + 1];
                if (pointer >= pos || ++guard > 128) return false;
                pos = pointer;
                continue;
            }
            if (len != wireName[n]) return false;
            if (len == 0) return n == wireName.Length - 1;
            if (len > DnsName.MaxLabelLength) return false;
            int total = 1 + len;
            if (pos + total > message.Length || n + total > wireName.Length) return false;
            if (!EqualsIgnoreCase(message.Slice(pos + 1, len), wireName.Slice(n + 1, len))) return false;
            pos += total;
            n += total;
        }
    }

    /// <summary>ASCII case-insensitive comparison of two uncompressed names, or of two label bodies.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool EqualsIgnoreCase(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
    {
        if (a.Length != b.Length) return false;
        if (a.SequenceEqual(b)) return true;
        for (int i = 0; i < a.Length; i++)
        {
            byte x = a[i], y = b[i];
            if (x == y) continue;
            // Label length octets are at most 63, so a fold of the range 'A'..'Z' cannot change them.
            if ((uint)(x - 'A') <= 'Z' - 'A') x |= 0x20;
            if ((uint)(y - 'A') <= 'Z' - 'A') y |= 0x20;
            if (x != y) return false;
        }
        return true;
    }

    /// <summary>Case-insensitive hash of an uncompressed name.</summary>
    public static int GetHashCode(ReadOnlySpan<byte> wire)
    {
        uint hash = 2166136261u ^ (uint)s_hashSeed;
        foreach (byte raw in wire)
        {
            byte b = raw;
            if ((uint)(b - 'A') <= 'Z' - 'A') b |= 0x20;
            hash = (hash ^ b) * 16777619u;
        }
        return (int)hash;
    }

    public static bool HasUpperCase(ReadOnlySpan<byte> wire)
    {
        foreach (byte b in wire) if ((uint)(b - 'A') <= 'Z' - 'A') return true;
        return false;
    }

    /// <summary>Copies a name and folds ASCII letters to lower case.</summary>
    public static void ToLower(ReadOnlySpan<byte> wire, Span<byte> destination)
    {
        for (int i = 0; i < wire.Length; i++)
        {
            byte b = wire[i];
            if ((uint)(b - 'A') <= 'Z' - 'A') b |= 0x20;
            destination[i] = b;
        }
    }

    /// <summary>True if <paramref name="name"/> equals <paramref name="parent"/> or is below it.</summary>
    public static bool IsSubdomain(ReadOnlySpan<byte> name, ReadOnlySpan<byte> parent)
    {
        if (parent.Length > name.Length) return false;
        int skip = name.Length - parent.Length;
        // The suffix must start at a label boundary.
        int pos = 0;
        while (pos < skip)
        {
            if (name[pos] == 0) return false;
            pos += 1 + name[pos];
        }
        return pos == skip && EqualsIgnoreCase(name[skip..], parent);
    }

    /// <summary>Canonical order: compare labels from the rightmost, as lower-case octet strings.</summary>
    public static int CompareCanonical(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
    {
        Span<byte> offsetsA = stackalloc byte[128];
        Span<byte> offsetsB = stackalloc byte[128];
        int countA = LabelOffsets(a, offsetsA), countB = LabelOffsets(b, offsetsB);
        int i = countA - 1, j = countB - 1;
        for (; i >= 0 && j >= 0; i--, j--)
        {
            ReadOnlySpan<byte> la = a.Slice(offsetsA[i] + 1, a[offsetsA[i]]);
            ReadOnlySpan<byte> lb = b.Slice(offsetsB[j] + 1, b[offsetsB[j]]);
            int min = Math.Min(la.Length, lb.Length);
            for (int k = 0; k < min; k++)
            {
                byte x = la[k], y = lb[k];
                if ((uint)(x - 'A') <= 'Z' - 'A') x |= 0x20;
                if ((uint)(y - 'A') <= 'Z' - 'A') y |= 0x20;
                if (x != y) return x < y ? -1 : 1;
            }
            if (la.Length != lb.Length) return la.Length < lb.Length ? -1 : 1;
        }
        return countA.CompareTo(countB);
    }

    private static int LabelOffsets(ReadOnlySpan<byte> wire, Span<byte> offsets)
    {
        int count = 0, pos = 0;
        while (pos < wire.Length && wire[pos] != 0 && count < offsets.Length)
        {
            offsets[count++] = (byte)pos;
            pos += 1 + wire[pos];
        }
        return count;
    }

    /// <summary>Converts presentation format to wire format. Non-ASCII input is rejected: convert it to an A-label first.</summary>
    public static bool TryParse(ReadOnlySpan<char> text, Span<byte> destination, out int written)
    {
        written = 0;
        if (destination.IsEmpty) return false;
        if (text.Length == 0 || (text.Length == 1 && text[0] == '.'))
        {
            destination[0] = 0;
            written = 1;
            return true;
        }
        int labelStart = 0, pos = 1, labelLength = 0;
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (c == '.')
            {
                if (labelLength == 0) return false;
                destination[labelStart] = (byte)labelLength;
                labelStart = pos;
                if (pos >= destination.Length || pos >= DnsName.MaxWireLength) return false;
                pos++;
                labelLength = 0;
                continue;
            }
            byte b;
            if (c == '\\')
            {
                if (i + 1 >= text.Length) return false;
                char next = text[i + 1];
                if (char.IsAsciiDigit(next))
                {
                    if (i + 3 >= text.Length || !char.IsAsciiDigit(text[i + 2]) || !char.IsAsciiDigit(text[i + 3])) return false;
                    int value = (next - '0') * 100 + (text[i + 2] - '0') * 10 + (text[i + 3] - '0');
                    if (value > 255) return false;
                    b = (byte)value;
                    i += 3;
                }
                else
                {
                    if (next > 0x7F) return false;
                    b = (byte)next;
                    i++;
                }
            }
            else if (c > 0x7F) return false;
            else b = (byte)c;

            if (labelLength == DnsName.MaxLabelLength || pos >= destination.Length || pos >= DnsName.MaxWireLength - 1) return false;
            destination[pos++] = b;
            labelLength++;
        }
        if (labelLength == 0)
        {
            // The text ended with a dot: the reserved length octet is the root label.
            destination[labelStart] = 0;
            written = pos;
            return true;
        }
        destination[labelStart] = (byte)labelLength;
        if (pos >= destination.Length) return false;
        destination[pos++] = 0;
        written = pos;
        return true;
    }

    /// <summary>Converts wire format to presentation format with RFC 1035 escapes.</summary>
    public static bool TryFormat(ReadOnlySpan<byte> wire, Span<char> destination, out int charsWritten, bool trailingDot = false)
    {
        charsWritten = 0;
        if (wire.Length <= 1 || wire[0] == 0)
        {
            if (destination.IsEmpty) return false;
            destination[0] = '.';
            charsWritten = 1;
            return true;
        }
        int pos = 0, w = 0;
        while (pos < wire.Length && wire[pos] != 0)
        {
            int len = wire[pos++];
            if (pos + len > wire.Length) return false;
            if (w != 0)
            {
                if (w >= destination.Length) return false;
                destination[w++] = '.';
            }
            for (int i = 0; i < len; i++)
            {
                byte b = wire[pos + i];
                if (b is (byte)'.' or (byte)'\\' or (byte)'"' or (byte)';' or (byte)'(' or (byte)')' or (byte)'@' or (byte)'$')
                {
                    if (w + 2 > destination.Length) return false;
                    destination[w++] = '\\';
                    destination[w++] = (char)b;
                }
                else if (b is < 0x21 or > 0x7E)
                {
                    if (w + 4 > destination.Length) return false;
                    destination[w++] = '\\';
                    destination[w++] = (char)('0' + b / 100);
                    destination[w++] = (char)('0' + b / 10 % 10);
                    destination[w++] = (char)('0' + b % 10);
                }
                else
                {
                    if (w >= destination.Length) return false;
                    destination[w++] = (char)b;
                }
            }
            pos += len;
        }
        if (trailingDot)
        {
            if (w >= destination.Length) return false;
            destination[w++] = '.';
        }
        charsWritten = w;
        return true;
    }
}
