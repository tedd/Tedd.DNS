using System.Runtime.CompilerServices;
using System.Text;

namespace Tedd.DNS.NetBios;

/// <summary>
/// A NetBIOS name (up to 15 ASCII characters plus a 1-byte resource suffix and an optional scope ID),
/// with span-based RFC 1001 / RFC 1002 first-level and second-level wire encoding.
/// </summary>
public readonly struct NetBiosName : IEquatable<NetBiosName>
{
    private const int MaxCompressionHops = 16;

    /// <summary>The special wildcard name ("*" padded with 15 NUL bytes), used for NBSTAT node status queries.</summary>
    public static readonly NetBiosName Wildcard = new("*", 0x00, "", isWildcard: true);

    /// <summary>The trimmed uppercase NetBIOS name (up to 15 characters), or "*" for <see cref="Wildcard"/>.</summary>
    public string Name { get; }

    /// <summary>The 16th-byte NetBIOS resource suffix (e.g. <see cref="NetBiosSuffix.Workstation"/> = 0x00, <see cref="NetBiosSuffix.FileServer"/> = 0x20).</summary>
    public byte Suffix { get; }

    /// <summary>Optional RFC 1001 NetBIOS scope ID (empty string if unscoped).</summary>
    public string Scope { get; }

    /// <summary>True if this name is the special NBSTAT wildcard ("*" followed by 15 NUL bytes).</summary>
    public bool IsWildcard { get; }

    private NetBiosName(string name, byte suffix, string scope, bool isWildcard)
    {
        Name = name;
        Suffix = suffix;
        Scope = scope;
        IsWildcard = isWildcard;
    }

    /// <summary>Creates a NetBIOS name from a host/group name (max 15 ASCII characters), suffix byte, and optional scope ID.</summary>
    public NetBiosName(string name, byte suffix = NetBiosSuffix.Workstation, string? scope = null)
    {
        ArgumentNullException.ThrowIfNull(name);
        string trimmed = name.TrimEnd(' ');
        if (trimmed.Length == 0 || trimmed.Length > NetBiosConstants.MaxNameLength)
            throw new ArgumentException($"NetBIOS name must be 1 to {NetBiosConstants.MaxNameLength} characters.", nameof(name));

        string normalizedScope = NormalizeScope(scope);
        if (trimmed == "*" && suffix == 0)
        {
            Name = "*";
            Suffix = 0;
            Scope = normalizedScope;
            IsWildcard = true;
            return;
        }

        for (int i = 0; i < trimmed.Length; i++)
        {
            char c = trimmed[i];
            if (c < 0x20 || c > 0x7E)
                throw new ArgumentException($"NetBIOS name contains non-ASCII character at index {i}.", nameof(name));
        }

        Name = trimmed.ToUpperInvariant();
        Suffix = suffix;
        Scope = normalizedScope;
        IsWildcard = false;
    }

    /// <summary>Tries to parse a NetBIOS name string (optionally formatted as "NAME&lt;XX&gt;" with hex suffix).</summary>
    public static bool TryParse(string? text, out NetBiosName result, string? scope = null)
    {
        result = default;
        if (string.IsNullOrWhiteSpace(text)) return false;

        string s = text.Trim();
        byte suffix = NetBiosSuffix.Workstation;
        if (s.Length >= 5 && s[^1] == '>' && s[^4] == '<')
        {
            if (!byte.TryParse(s.AsSpan(s.Length - 3, 2), System.Globalization.NumberStyles.HexNumber, null, out suffix))
                return false;
            s = s[..^4].TrimEnd(' ');
        }

        if (s.Length == 0 || s.Length > NetBiosConstants.MaxNameLength) return false;
        if (s == "*" && suffix == 0)
        {
            result = string.IsNullOrEmpty(scope) ? Wildcard : new NetBiosName("*", 0, NormalizeScope(scope), isWildcard: true);
            return true;
        }

        for (int i = 0; i < s.Length; i++)
        {
            if (s[i] < 0x20 || s[i] > 0x7E) return false;
        }

        string normalizedScope;
        try { normalizedScope = NormalizeScope(scope); }
        catch (ArgumentException) { return false; }

        result = new NetBiosName(s.ToUpperInvariant(), suffix, normalizedScope, isWildcard: false);
        return true;
    }

    /// <summary>Parses a NetBIOS name string (optionally "NAME&lt;XX&gt;").</summary>
    public static NetBiosName Parse(string text, string? scope = null)
    {
        if (!TryParse(text, out NetBiosName result, scope))
            throw new FormatException($"Invalid NetBIOS name: '{text}'.");
        return result;
    }

    /// <summary>Writes the 16-byte raw NetBIOS name (15-byte space-padded name + 1-byte suffix, or wildcard + 15 NULs).</summary>
    public void WriteRaw16(Span<byte> destination)
    {
        if (destination.Length < NetBiosConstants.RawNameLength)
            throw new ArgumentException("Destination must be at least 16 bytes.", nameof(destination));

        if (IsWildcard)
        {
            destination[0] = (byte)'*';
            destination.Slice(1, 15).Clear();
            return;
        }

        string n = Name ?? "";
        int len = Math.Min(n.Length, NetBiosConstants.MaxNameLength);
        for (int i = 0; i < len; i++)
            destination[i] = (byte)n[i];
        destination.Slice(len, NetBiosConstants.MaxNameLength - len).Fill((byte)' ');
        destination[15] = Suffix;
    }

    /// <summary>Encodes 16 raw bytes into 32 RFC 1001 first-level encoded ASCII bytes ('A'..'P').</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void EncodeFirstLevel(ReadOnlySpan<byte> raw16, Span<byte> encoded32)
    {
        if (raw16.Length < NetBiosConstants.RawNameLength)
            throw new ArgumentException("Source must be at least 16 bytes.", nameof(raw16));
        if (encoded32.Length < NetBiosConstants.EncodedNameLength)
            throw new ArgumentException("Destination must be at least 32 bytes.", nameof(encoded32));

        for (int i = 0; i < NetBiosConstants.RawNameLength; i++)
        {
            byte b = raw16[i];
            encoded32[i * 2] = (byte)('A' + (b >> 4));
            encoded32[i * 2 + 1] = (byte)('A' + (b & 0x0F));
        }
    }

    /// <summary>Decodes 32 RFC 1001 first-level encoded ASCII bytes ('A'..'P') into 16 raw bytes.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryDecodeFirstLevel(ReadOnlySpan<byte> encoded32, Span<byte> raw16)
    {
        if (encoded32.Length < NetBiosConstants.EncodedNameLength || raw16.Length < NetBiosConstants.RawNameLength)
            return false;

        for (int i = 0; i < NetBiosConstants.RawNameLength; i++)
        {
            int hi = encoded32[i * 2] - 'A';
            int lo = encoded32[i * 2 + 1] - 'A';
            if ((uint)hi > 15 || (uint)lo > 15) return false;
            raw16[i] = (byte)((hi << 4) | lo);
        }
        return true;
    }

    /// <summary>Creates a <see cref="NetBiosName"/> from 16 raw bytes and an optional scope ID.</summary>
    public static NetBiosName FromRaw16(ReadOnlySpan<byte> raw16, string scope = "")
    {
        if (raw16.Length < NetBiosConstants.RawNameLength)
            throw new ArgumentException("Source must be at least 16 bytes.", nameof(raw16));

        // Wildcard check: '*' followed by 15 NUL bytes.
        if (raw16[0] == (byte)'*' && raw16.Slice(1, 15).IndexOfAnyExcept((byte)0) < 0)
            return scope.Length == 0 ? Wildcard : new NetBiosName("*", 0, scope, isWildcard: true);

        byte suffix = raw16[15];
        int end = NetBiosConstants.MaxNameLength;
        while (end > 0 && (raw16[end - 1] == (byte)' ' || raw16[end - 1] == 0))
            end--;

        string name = end == 0 ? "" : Encoding.ASCII.GetString(raw16[..end]).ToUpperInvariant();
        return new NetBiosName(name, suffix, scope, isWildcard: false);
    }

    /// <summary>Computes the wire-format byte length of this name (including length prefix, 32 encoded bytes, scope labels, and terminating NUL).</summary>
    public int WireLength
    {
        get
        {
            // 1 (len=32) + 32 + 1 (NUL) = 34 when unscoped.
            if (string.IsNullOrEmpty(Scope)) return 34;
            return 34 + Scope.Length + 1;
        }
    }

    /// <summary>Writes the second-level wire-encoded NetBIOS name into <paramref name="destination"/>.</summary>
    public bool TryWriteWire(Span<byte> destination, out int bytesWritten)
    {
        int needed = WireLength;
        if (destination.Length < needed)
        {
            bytesWritten = 0;
            return false;
        }

        Span<byte> raw16 = stackalloc byte[NetBiosConstants.RawNameLength];
        WriteRaw16(raw16);

        destination[0] = NetBiosConstants.EncodedNameLength;
        EncodeFirstLevel(raw16, destination.Slice(1, NetBiosConstants.EncodedNameLength));
        int pos = 1 + NetBiosConstants.EncodedNameLength;

        if (!string.IsNullOrEmpty(Scope))
        {
            ReadOnlySpan<char> scope = Scope.AsSpan();
            while (!scope.IsEmpty)
            {
                int dot = scope.IndexOf('.');
                ReadOnlySpan<char> label = dot < 0 ? scope : scope[..dot];
                destination[pos++] = (byte)label.Length;
                for (int i = 0; i < label.Length; i++)
                    destination[pos++] = (byte)label[i];
                if (dot < 0) break;
                scope = scope[(dot + 1)..];
            }
        }

        destination[pos++] = 0;
        bytesWritten = pos;
        return true;
    }

    /// <summary>Reads a second-level wire-encoded NetBIOS name from <paramref name="packet"/>, supporting RFC 1002 label pointers.</summary>
    public static bool TryReadWire(ReadOnlySpan<byte> packet, ref int offset, out NetBiosName name)
    {
        name = default;
        if ((uint)offset >= (uint)packet.Length) return false;

        int pos = offset;
        int endOffset = -1;
        int hops = 0;
        bool hasFirstLabel = false;
        Span<byte> raw16 = stackalloc byte[NetBiosConstants.RawNameLength];
        StringBuilder? scopeBuilder = null;

        while (true)
        {
            if ((uint)pos >= (uint)packet.Length) return false;
            byte len = packet[pos];

            if (len == 0)
            {
                pos++;
                if (endOffset < 0) endOffset = pos;
                break;
            }

            if ((len & 0xC0) == 0xC0)
            {
                if (pos + 1 >= packet.Length) return false;
                if (++hops > MaxCompressionHops) return false;
                int ptr = ((len & 0x3F) << 8) | packet[pos + 1];
                if (ptr >= packet.Length) return false;
                if (endOffset < 0) endOffset = pos + 2;
                pos = ptr;
                continue;
            }

            if ((len & 0xC0) != 0) return false; // Reserved label type
            pos++;
            if (pos + len > packet.Length) return false;

            if (!hasFirstLabel)
            {
                if (len != NetBiosConstants.EncodedNameLength) return false;
                if (!TryDecodeFirstLevel(packet.Slice(pos, NetBiosConstants.EncodedNameLength), raw16)) return false;
                hasFirstLabel = true;
            }
            else
            {
                scopeBuilder ??= new StringBuilder();
                if (scopeBuilder.Length > 0) scopeBuilder.Append('.');
                scopeBuilder.Append(Encoding.ASCII.GetString(packet.Slice(pos, len)));
            }

            pos += len;
        }

        if (!hasFirstLabel) return false;
        offset = endOffset;
        name = FromRaw16(raw16, scopeBuilder?.ToString() ?? "");
        return true;
    }

    private static string NormalizeScope(string? scope)
    {
        if (string.IsNullOrWhiteSpace(scope)) return "";
        string trimmed = scope.Trim().Trim('.');
        if (trimmed.Length == 0) return "";
        if (trimmed.Length > NetBiosConstants.MaxWireNameLength - 35)
            throw new ArgumentException("NetBIOS scope ID is too long.", nameof(scope));

        int labelLen = 0;
        for (int i = 0; i < trimmed.Length; i++)
        {
            char c = trimmed[i];
            if (c == '.')
            {
                if (labelLen == 0) throw new ArgumentException("NetBIOS scope ID contains an empty label.", nameof(scope));
                labelLen = 0;
            }
            else
            {
                if (c < 0x21 || c > 0x7E) throw new ArgumentException("NetBIOS scope ID must be printable ASCII.", nameof(scope));
                if (++labelLen > 63) throw new ArgumentException("NetBIOS scope ID label exceeds 63 bytes.", nameof(scope));
            }
        }
        return trimmed.ToLowerInvariant();
    }

    public bool Equals(NetBiosName other) =>
        IsWildcard == other.IsWildcard
        && Suffix == other.Suffix
        && string.Equals(Name ?? "", other.Name ?? "", StringComparison.OrdinalIgnoreCase)
        && string.Equals(Scope ?? "", other.Scope ?? "", StringComparison.OrdinalIgnoreCase);

    public override bool Equals(object? obj) => obj is NetBiosName other && Equals(other);

    public override int GetHashCode() =>
        HashCode.Combine(
            IsWildcard,
            Suffix,
            StringComparer.OrdinalIgnoreCase.GetHashCode(Name ?? ""),
            StringComparer.OrdinalIgnoreCase.GetHashCode(Scope ?? ""));

    public static bool operator ==(NetBiosName left, NetBiosName right) => left.Equals(right);
    public static bool operator !=(NetBiosName left, NetBiosName right) => !left.Equals(right);

    /// <summary>Returns the name formatted as "NAME&lt;XX&gt;" (with optional ".scope").</summary>
    public override string ToString()
    {
        if (IsWildcard) return string.IsNullOrEmpty(Scope) ? "*" : $"*.{Scope}";
        return string.IsNullOrEmpty(Scope) ? $"{Name}<{Suffix:X2}>" : $"{Name}<{Suffix:X2}>.{Scope}";
    }
}
