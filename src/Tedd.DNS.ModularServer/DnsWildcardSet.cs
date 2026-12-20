using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;

namespace Tedd.DNS.Modular;

/// <summary>
/// A set of wildcard patterns for domain names. In a pattern <c>*</c> is zero or more characters (periods included) and
/// <c>?</c> is one character; all other characters are literal. A pattern must match the full name. Case is ignored.
/// </summary>
/// <remarks>
/// <para>Backed by <see cref="WildcardSet"/> (SwissTable exact index, compressed Adaptive Radix Trees for prefix and
/// suffix wildcards, and n-gram anchor prefiltering for general wildcards).</para>
/// <para>A match does not allocate. The object does not change after its construction, so it is safe for concurrent use.</para>
/// </remarks>
public sealed class DnsWildcardSet
{
    [StructLayout(LayoutKind.Sequential)]
    private readonly struct PatternSlice(Utf8StringHandle handle, int offset, int length)
    {
        public readonly Utf8StringHandle Handle = handle;
        public readonly int Offset = offset;
        public readonly int Length = length;
    }

    private const WildcardOptions MatchOptions = WildcardOptions.IgnoreCase | WildcardOptions.CultureInvariant;

    private readonly WildcardSet _set;
    private readonly Utf8ValueList _values;
    private readonly PatternSlice[] _patterns;

    /// <summary>The number of patterns, without duplicates.</summary>
    public int Count => _patterns.Length;

    /// <param name="patterns">The patterns. Blank values and values that start with <c>#</c> are ignored.</param>
    public DnsWildcardSet(IEnumerable<string> patterns)
        : this(Utf8ValueList.Create(WithoutNulls(patterns ?? throw new ArgumentNullException(nameof(patterns)))))
    {
    }

    // A null pattern is ignored, as a blank one is.
    private static IReadOnlyList<string> WithoutNulls(IEnumerable<string> patterns) =>
        patterns is IReadOnlyList<string> list && !list.Contains(null!) ? list : [.. patterns.Where(p => p is not null)];

    /// <summary>Builds the set from a list snapshot without allocating a string per pattern.</summary>
    /// <remarks>A value with a lone surrogate has no UTF-8 form and is ignored.</remarks>
    internal DnsWildcardSet(Utf8ValueList values)
    {
        ArgumentNullException.ThrowIfNull(values);
        _values = values;
        var seen = new Utf8SliceSet(values, values.Count);
        var builder = new WildcardSetBuilder(MatchOptions);
        var patterns = new List<PatternSlice>(values.Count);
        Utf8Text.ForEachDecoded(values, (handle, value) =>
        {
            ReadOnlySpan<char> normalized = Normalize(value);
            if (normalized.IsEmpty) return;
            int start = Utf8Text.CharOffset(value, normalized);
            (int offset, int length) = Utf8Text.ByteRange(value, start, normalized.Length);
            if (!seen.Add(handle, offset, length)) return;
            builder.Add(values.GetUtf8(handle).Slice(offset, length));
            patterns.Add(new PatternSlice(handle, offset, length));
        });
        _set = builder.Compile();
        _patterns = [.. patterns];
    }

    /// <summary>The form of a pattern or a name in the set: no surrounding white space and no last period. Empty for a blank value or a comment.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ReadOnlySpan<char> Normalize(ReadOnlySpan<char> value)
    {
        value = value.Trim();
        if (value.IsEmpty || value[0] == '#') return default;
        if (value.Length > 1 && value[^1] == '.') value = value[..^1];
        return value;
    }

    /// <summary>True if one of the patterns matches the full name.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool IsMatch(ReadOnlySpan<char> name)
    {
        if (_patterns.Length == 0 || name.IsEmpty) return false;
        char first = name[0];
        char last = name[^1];
        if ((uint)(first - 0x21) <= (0x7E - 0x21) && first != '#' && (uint)(last - 0x21) <= (0x7E - 0x21) && last != '.')
            return _set.IsMatch(name);
        name = Normalize(name);
        return !name.IsEmpty && _set.IsMatch(name);
    }

    /// <summary>A pattern in the set that matches the full name, or null. This call allocates the text of the pattern it returns.</summary>
    public string? FindMatch(ReadOnlySpan<char> name)
    {
        if (_patterns.Length == 0) return null;
        name = Normalize(name);
        if (name.IsEmpty || !_set.TryMatch(name, out int index)) return null;
        PatternSlice slice = _patterns[index];
        return Encoding.UTF8.GetString(_values.GetUtf8(slice.Handle).Slice(slice.Offset, slice.Length));
    }
}
