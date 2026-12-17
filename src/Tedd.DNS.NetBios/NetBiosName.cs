using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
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
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void WriteRaw16(Span<byte> destination)
    {
        if (destination.Length < NetBiosConstants.RawNameLength)
            ThrowRaw16BufferTooSmall();

        ref byte dst = ref MemoryMarshal.GetReference(destination);
        if (IsWildcard)
        {
            if (Vector128.IsHardwareAccelerated)
                Vector128<byte>.Zero.StoreUnsafe(ref dst);
            else
                destination.Slice(1, 15).Clear();
            dst = (byte)'*';
            return;
        }

        if (Vector128.IsHardwareAccelerated)
            Vector128.Create((byte)' ').StoreUnsafe(ref dst);
        else
            destination.Slice(0, NetBiosConstants.MaxNameLength).Fill((byte)' ');

        string n = Name ?? "";
        int len = Math.Min(n.Length, NetBiosConstants.MaxNameLength);
        ref char src = ref MemoryMarshal.GetReference(n.AsSpan());
        for (int i = 0; i < len; i++)
            Unsafe.Add(ref dst, i) = (byte)Unsafe.Add(ref src, i);
        Unsafe.Add(ref dst, 15) = Suffix;
    }

    [DoesNotReturn]
    private static void ThrowRaw16BufferTooSmall() =>
        throw new ArgumentException("Destination must be at least 16 bytes.");

    /// <summary>Encodes 16 raw bytes into 32 RFC 1001 first-level encoded ASCII bytes ('A'..'P').</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void EncodeFirstLevel(ReadOnlySpan<byte> raw16, Span<byte> encoded32)
    {
        if (raw16.Length < NetBiosConstants.RawNameLength || encoded32.Length < NetBiosConstants.EncodedNameLength)
            ThrowFirstLevelBufferTooSmall();

        if (Sse2.IsSupported)
        {
            Vector128<byte> raw = Vector128.LoadUnsafe(ref MemoryMarshal.GetReference(raw16));
            Vector128<byte> asciiA = Vector128.Create((byte)'A');
            Vector128<byte> mask0F = Vector128.Create((byte)0x0F);
            Vector128<byte> hi = (Vector128.ShiftRightLogical(raw.AsUInt16(), 4).AsByte() & mask0F) + asciiA;
            Vector128<byte> lo = (raw & mask0F) + asciiA;
            ref byte dst = ref MemoryMarshal.GetReference(encoded32);
            Sse2.UnpackLow(hi, lo).StoreUnsafe(ref dst);
            Sse2.UnpackHigh(hi, lo).StoreUnsafe(ref dst, 16);
            return;
        }

        EncodeFirstLevelScalar(raw16, encoded32);
    }

    private static void EncodeFirstLevelScalar(ReadOnlySpan<byte> raw16, Span<byte> encoded32)
    {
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

        if (Ssse3.IsSupported)
        {
            ref byte src = ref MemoryMarshal.GetReference(encoded32);
            Vector128<byte> asciiA = Vector128.Create((byte)'A');
            Vector128<byte> d0 = Vector128.LoadUnsafe(ref src) - asciiA;
            Vector128<byte> d1 = Vector128.LoadUnsafe(ref src, 16) - asciiA;

            if (((d0 | d1) & Vector128.Create((byte)0xF0)) != Vector128<byte>.Zero)
                return false;

            Vector128<sbyte> mul = Vector128.Create((short)0x0110).AsSByte();
            Vector128<short> p0 = Ssse3.MultiplyAddAdjacent(d0, mul);
            Vector128<short> p1 = Ssse3.MultiplyAddAdjacent(d1, mul);
            Sse2.PackUnsignedSaturate(p0, p1).StoreUnsafe(ref MemoryMarshal.GetReference(raw16));
            return true;
        }

        return TryDecodeFirstLevelScalar(encoded32, raw16);
    }

    private static bool TryDecodeFirstLevelScalar(ReadOnlySpan<byte> encoded32, Span<byte> raw16)
    {
        for (int i = 0; i < NetBiosConstants.RawNameLength; i++)
        {
            int hi = encoded32[i * 2] - 'A';
            int lo = encoded32[i * 2 + 1] - 'A';
            if ((uint)hi > 15 || (uint)lo > 15) return false;
            raw16[i] = (byte)((hi << 4) | lo);
        }
        return true;
    }

    [DoesNotReturn]
    private static void ThrowFirstLevelBufferTooSmall() =>
        throw new ArgumentException("Source must be at least 16 bytes and destination at least 32 bytes.");

    /// <summary>Creates a <see cref="NetBiosName"/> from 16 raw bytes and an optional scope ID.</summary>
    [SkipLocalsInit]
    public static NetBiosName FromRaw16(ReadOnlySpan<byte> raw16, string scope = "")
    {
        if (raw16.Length < NetBiosConstants.RawNameLength)
            ThrowRaw16BufferTooSmall();

        // Wildcard check: '*' followed by 15 NUL bytes.
        if (raw16[0] == (byte)'*' && raw16.Slice(1, 15).IndexOfAnyExcept((byte)0) < 0)
            return scope.Length == 0 ? Wildcard : new NetBiosName("*", 0, scope, isWildcard: true);

        byte suffix = raw16[15];
        int end = NetBiosConstants.MaxNameLength;
        while (end > 0 && (raw16[end - 1] == (byte)' ' || raw16[end - 1] == 0))
            end--;

        if (end == 0)
            return new NetBiosName("", suffix, scope, isWildcard: false);

        Span<char> chars = stackalloc char[NetBiosConstants.MaxNameLength];
        for (int i = 0; i < end; i++)
        {
            byte b = raw16[i];
            chars[i] = (uint)(b - 'a') <= ('z' - 'a') ? (char)(b - 32) : (char)b;
        }
        return new NetBiosName(new string(chars[..end]), suffix, scope, isWildcard: false);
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
    [SkipLocalsInit]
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
    [SkipLocalsInit]
    public static bool TryReadWire(ReadOnlySpan<byte> packet, ref int offset, out NetBiosName name)
    {
        name = default;
        if ((uint)offset >= (uint)packet.Length) return false;

        // Fast path for the 99% case: direct unscoped 34-byte NetBIOS name (0x20, 32 encoded bytes, 0x00).
        int pos = offset;
        if (pos + 34 <= packet.Length && packet[pos] == NetBiosConstants.EncodedNameLength && packet[pos + 33] == 0)
        {
            Span<byte> fastRaw16 = stackalloc byte[NetBiosConstants.RawNameLength];
            if (!TryDecodeFirstLevel(packet.Slice(pos + 1, NetBiosConstants.EncodedNameLength), fastRaw16))
                return false;
            offset = pos + 34;
            name = FromRaw16(fastRaw16, "");
            return true;
        }

        return TryReadWireSlow(packet, ref offset, out name);
    }

    [SkipLocalsInit]
    private static bool TryReadWireSlow(ReadOnlySpan<byte> packet, ref int offset, out NetBiosName name)
    {
        name = default;
        int pos = offset;
        int endOffset = -1;
        int hops = 0;
        bool hasFirstLabel = false;
        Span<byte> raw16 = stackalloc byte[NetBiosConstants.RawNameLength];
        Span<char> scopeChars = stackalloc char[NetBiosConstants.MaxWireNameLength];
        int scopeLen = 0;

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
                int extra = (scopeLen > 0 ? 1 : 0) + len;
                if (scopeLen + extra > scopeChars.Length) return false;
                if (scopeLen > 0) scopeChars[scopeLen++] = '.';
                for (int i = 0; i < len; i++)
                {
                    byte b = packet[pos + i];
                    scopeChars[scopeLen++] = (uint)(b - 'A') <= ('Z' - 'A') ? (char)(b + 32) : (char)b;
                }
            }

            pos += len;
        }

        if (!hasFirstLabel) return false;
        offset = endOffset;
        string scope = scopeLen == 0 ? "" : new string(scopeChars[..scopeLen]);
        name = FromRaw16(raw16, scope);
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
