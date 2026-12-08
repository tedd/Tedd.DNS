using System.Globalization;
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

    internal SettingsField(string key, Func<string?, string> read, string? raw)
    {
        Key = key;
        _read = read;
        Stored = Value = read(raw);
    }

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
            await settings.SetAsync(field.Key, field.Value, cancellationToken);
            field.Accept(Raw(field.Key));
        }
    }
}
