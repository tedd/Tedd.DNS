using System.Globalization;
using Tedd.DNS.Modular;
using Tedd.DNS.Web.Services;

namespace Tedd.DNS.Web.Components.Pages.SettingsPages;

/// <summary>
/// One configuration value in a settings form: the stored value, and the value that the user edits. Both are in the
/// normal form of the value (for example "true", or a number without white space), so that a comparison of the two
/// texts tells if the user changed something.
/// </summary>
public sealed class SettingsField
{
    private readonly Func<string?, string> _read;
    private readonly Func<string, string>? _write;

    internal SettingsField(string key, Func<string?, string> read, string? raw, Func<string, string>? write = null)
    {
        Key = key;
        _read = read;
        _write = write;
        Stored = Value = read(raw);
    }

    /// <summary>The text that the store gets for <see cref="Value"/>: the value itself, or for a duration the number.</summary>
    internal string StoredForm => _write is null ? Value : _write(Value);

    /// <summary>The length of one unit of the stored number in seconds, for a duration field; otherwise 0.</summary>
    public long DurationUnit { get; internal init; }

    public string Key { get; }

    /// <summary>The value of the store in its normal form. An absent key gives the default value.</summary>
    public string Stored { get; private set; }

    /// <summary>The value in the form.</summary>
    public string Value { get; set; }

    /// <summary>The validation message, or null.</summary>
    public string? Error { get; set; }

    public bool IsDirty => !string.Equals(Value, Stored, StringComparison.Ordinal);

    /// <summary>True if the stored value changed (another administrator, another server) while this field had an edit.</summary>
    public bool ChangedElsewhere { get; private set; }

    /// <summary>The value as a switch.</summary>
    public bool IsOn
    {
        get => Value == "true";
        set => Value = value ? "true" : "false";
    }

    /// <summary>Takes a new stored value. A field without an edit follows it; a field with an edit keeps the edit.</summary>
    internal void Follow(string? raw)
    {
        string stored = _read(raw);
        if (stored == Stored) return;
        bool wasDirty = IsDirty;
        Stored = stored;
        if (!wasDirty) Value = stored;
        ChangedElsewhere = wasDirty && IsDirty;
    }

    /// <summary>Takes the stored value after the form wrote this field.</summary>
    internal void Accept(string? raw)
    {
        Stored = Value = _read(raw);
        Error = null;
        ChangedElsewhere = false;
    }

    internal void Discard()
    {
        Value = Stored;
        Error = null;
        ChangedElsewhere = false;
    }

    /// <summary>Checks that the value is a whole number in a range, and writes it in its normal form.</summary>
    /// <returns>False with <see cref="Error"/> set if the value is not valid.</returns>
    public bool RequireNumber(long minimum, long maximum)
    {
        if (!long.TryParse(Value.Trim(), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out long number) || number < minimum || number > maximum)
        {
            Error = string.Create(CultureInfo.InvariantCulture, $"Enter a whole number from {minimum} to {maximum}.");
            return false;
        }
        Value = number.ToString(CultureInfo.InvariantCulture);
        return true;
    }

    /// <summary>
    /// Checks that the value is a count ("100000", "125k", "10m") in a range, and writes it in its short form ("125k").
    /// </summary>
    public bool RequireCount(long minimum, long maximum)
    {
        if (!DnsCount.TryParse(Value, out long count) || count < minimum || count > maximum)
        {
            Error = string.Create(CultureInfo.InvariantCulture, $"Enter a whole number from {minimum} to {maximum}, for example 100000, 125k or 10m (k is thousand, m is million).");
            return false;
        }
        Value = DnsCount.Format(count);
        return true;
    }

    /// <summary>
    /// Checks that the value is a duration ("90", "5m", "1h 30m", "2d") in a range of the stored unit (seconds, or days for
    /// a field of days), and writes it in its short form ("1h 30m").
    /// </summary>
    /// <returns>False with <see cref="Error"/> set if the value is not valid.</returns>
    public bool RequireDuration(long minimum, long maximum)
    {
        long unit = Math.Max(1, DurationUnit);
        string text = Value.Trim();
        // For a field of days a plain number is days, as the store keeps it.
        bool parsed = unit > 1 && long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out long plain)
            ? TryScale(plain, unit, out long seconds)
            : DnsDuration.TryParse(text, out seconds);
        if (!parsed || seconds % unit != 0 || seconds / unit < minimum || seconds / unit > maximum)
        {
            Error = unit == DnsDuration.Day
                ? $"Enter a number of days or a duration in whole days from {DnsDuration.Format(minimum * unit)} to {DnsDuration.Format(maximum * unit)}, for example 30, 30d, 2w or 1y."
                : $"Enter a duration from {DnsDuration.Format(minimum * unit)} to {DnsDuration.Format(maximum * unit)}, for example 90s, 5m, 1h 30m or 2d. A plain number is seconds.";
            return false;
        }
        Value = FormatDuration(seconds, unit);
        return true;
    }

    /// <summary>The short form of a duration; 0 of a field of days is "0d".</summary>
    internal static string FormatDuration(long seconds, long unit) => seconds == 0 && unit == DnsDuration.Day ? "0d" : DnsDuration.Format(seconds);

    private static bool TryScale(long value, long unit, out long seconds)
    {
        seconds = 0;
        if (value > long.MaxValue / unit) return false;
        seconds = value * unit;
        return true;
    }
}

/// <summary>
/// The fields of one settings card. The card stores them together with its Save button. While the user edits, a change
/// of the store by another administrator or another server does not remove the edits: see <see cref="Refresh"/>.
/// </summary>
public sealed class SettingsDraft(SettingsService settings)
{
    private readonly List<SettingsField> _fields = [];

    public bool IsDirty => _fields.Exists(f => f.IsDirty);
    public bool HasErrors => _fields.Exists(f => f.Error is not null);
    public bool ChangedElsewhere => _fields.Exists(f => f.IsDirty && f.ChangedElsewhere);

    private string? Raw(string key) => settings.Current.TryGetValue(key, out string? value) ? value : null;

    /// <summary>Adds a field with its own reader: a function from the stored text (null for an absent key) to the normal form.</summary>
    public SettingsField Add(string key, Func<string?, string> read)
    {
        var field = new SettingsField(key, read, Raw(key));
        _fields.Add(field);
        return field;
    }

    /// <summary>A text value. An absent or empty value gives the default, as the readers of the store do.</summary>
    public SettingsField Text(string key, string defaultValue = "") =>
        Add(key, raw => string.IsNullOrWhiteSpace(raw) ? defaultValue : raw.Trim());

    /// <summary>A whole number. A stored text that is not a number gives the default, as the readers of the store do.</summary>
    public SettingsField Number(string key, long defaultValue) =>
        Add(key, raw => (long.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out long number) ? number : defaultValue).ToString(CultureInfo.InvariantCulture));

    /// <summary>
    /// A count. The store keeps the whole number; the form shows and takes text such as "125k" or "10m". The key must be a
    /// key of a count (<see cref="DnsCount.IsCountKey"/>), so that the server reads a stored text in the same way.
    /// Validate with <see cref="SettingsField.RequireCount"/>.
    /// </summary>
    public SettingsField Count(string key, long defaultValue)
    {
        if (!DnsCount.IsCountKey(key)) throw new ArgumentException($"The key '{key}' is not a key of a count.", nameof(key));
        string Read(string? raw) => DnsCount.Format(DnsDuration.TryParseConfigValue(key, raw, out long number) ? number : defaultValue);
        static string Write(string value) => DnsCount.TryParse(value, out long count) ? count.ToString(CultureInfo.InvariantCulture) : value;
        var field = new SettingsField(key, Read, Raw(key), Write);
        _fields.Add(field);
        return field;
    }

    /// <summary>
    /// A duration. The store keeps a whole number of <paramref name="unitSeconds"/> (1: seconds, 86400: days); the form shows
    /// and takes text such as "1h 30m". Validate with <see cref="SettingsField.RequireDuration"/>.
    /// </summary>
    public SettingsField Duration(string key, long defaultValue, long unitSeconds = 1) => Duration(key, () => defaultValue, unitSeconds);

    /// <summary>
    /// A duration whose default comes from another setting: <paramref name="defaultValue"/> is read again each time the
    /// field follows the store, so that the field shows the value that the server uses.
    /// </summary>
    public SettingsField Duration(string key, Func<long> defaultValue, long unitSeconds = 1)
    {
        string Read(string? raw) => SettingsField.FormatDuration((DnsDuration.TryParseConfigValue(key, raw, out long number) ? number : defaultValue()) * unitSeconds, unitSeconds);
        string Write(string value)
        {
            if (unitSeconds > 1 && long.TryParse(value.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out long plain)) return plain.ToString(CultureInfo.InvariantCulture);
            return DnsDuration.TryParse(value, out long seconds) ? (seconds / unitSeconds).ToString(CultureInfo.InvariantCulture) : value;
        }
        var field = new SettingsField(key, Read, Raw(key), Write) { DurationUnit = unitSeconds };
        _fields.Add(field);
        return field;
    }

    /// <summary>A switch that the DNS server reads. The server accepts true/1/on/yes and false/0/off/no.</summary>
    public SettingsField ServerSwitch(string key, bool defaultValue) => Add(key, raw => raw?.Trim().ToLowerInvariant() switch
    {
        "true" or "1" or "on" or "yes" => "true",
        "false" or "0" or "off" or "no" => "false",
        _ => defaultValue ? "true" : "false",
    });

    /// <summary>A switch that only the web interface reads (<see cref="SettingsService.GetBoolean"/>).</summary>
    public SettingsField WebSwitch(string key, bool defaultValue) =>
        Add(key, raw => (bool.TryParse(raw, out bool value) ? value : defaultValue) ? "true" : "false");

    /// <summary>Reads the store again: each field without an edit takes the stored value, each field with an edit keeps it.</summary>
    public void Refresh()
    {
        foreach (SettingsField field in _fields) field.Follow(Raw(field.Key));
    }

    /// <summary>Removes the edits and the validation messages.</summary>
    public void Discard()
    {
        foreach (SettingsField field in _fields) field.Discard();
    }

    public void ClearErrors()
    {
        foreach (SettingsField field in _fields) field.Error = null;
    }

    /// <summary>Stores each field that has an edit. An empty value removes the key, so the default applies again.</summary>
    public async Task SaveAsync(CancellationToken cancellationToken = default)
    {
        foreach (SettingsField field in _fields.Where(f => f.IsDirty).ToList())
        {
            await settings.SetAsync(field.Key, field.StoredForm, cancellationToken);
            field.Accept(Raw(field.Key));
        }
    }
}
