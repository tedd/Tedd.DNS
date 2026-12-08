using System.Buffers;
using System.Text.Json;
using Tedd.DNS.Modular;

namespace Tedd.DNS.Modules.FileSystem;

public sealed partial class FileSystemIoModule
{
    private const string ScriptExtension = ".cs";
    private const string ScriptSettingsFile = "scripts.json";

    private readonly record struct ScriptSettings(bool Enabled, int Order, bool ReadOnly)
    {
        public static readonly ScriptSettings Default = new(true, 100, false);
    }

    /// <summary>
    /// Reads each <c>scripts/&lt;name&gt;.cs</c> file with a valid name, in the order of <see cref="DnsScriptSource.Order"/> and
    /// then of the name (ordinal). <see cref="DnsScriptSource.Modified"/> is the modification time of the file. A file without
    /// an entry in <c>scripts.json</c> is enabled, has the order 100, and is not read-only.
    /// </summary>
    public async ValueTask<IReadOnlyList<DnsScriptSource>> GetScriptsAsync(CancellationToken cancellationToken = default)
    {
        string directory = Path.Combine(Root, ScriptsDirectory);
        string settingsPath = Path.Combine(directory, ScriptSettingsFile);
        OrderedDictionary<string, ScriptSettings> settings = ParseScriptSettings(await FileIo.ReadAsync(settingsPath, cancellationToken).ConfigureAwait(false), settingsPath);
        List<DnsScriptSource> scripts = [];
        foreach (string name in EnumerateNames(directory, ScriptExtension))
        {
            string path = Path.Combine(directory, name + ScriptExtension);
            long ticks = FileIo.GetTicks(path);
            // Null: the file was deleted after the directory was read.
            if (await FileIo.ReadAsync(path, cancellationToken).ConfigureAwait(false) is not { } content) continue;
            ScriptSettings setting = settings.TryGetValue(name, out ScriptSettings found) ? found : ScriptSettings.Default;
            long modified = new DateTimeOffset(Math.Max(ticks, DateTime.UnixEpoch.Ticks), TimeSpan.Zero).ToUnixTimeMilliseconds();
            scripts.Add(new DnsScriptSource(name, Utf8.GetString(WithoutByteOrderMark(content)), setting.Enabled, setting.Order, setting.ReadOnly, modified));
        }
        scripts.Sort(static (a, b) => a.Order != b.Order ? a.Order.CompareTo(b.Order) : string.CompareOrdinal(a.Name, b.Name));
        return scripts;
    }

    /// <summary>
    /// Writes <c>scripts/&lt;name&gt;.cs</c> and the entry of the script in <c>scripts.json</c>. The modification time of the
    /// file, and so <see cref="DnsScriptSource.Modified"/>, is the current time.
    /// </summary>
    public async ValueTask SaveScriptAsync(DnsScriptSource script, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(script);
        DnsStoreNames.Validate(script.Name, "script");
        if (script.Code is null) throw new ArgumentException("The script has no code.", nameof(script));
        string directory = Path.Combine(Root, ScriptsDirectory);
        string path = StorePath(ScriptsDirectory, script.Name, ScriptExtension);
        string settingsPath = Path.Combine(directory, ScriptSettingsFile);

        using FileLock fileLock = await LockAsync("scripts", "", cancellationToken).ConfigureAwait(false);
        // The settings are read first: a settings file that cannot be read stops the operation before a file changes.
        OrderedDictionary<string, ScriptSettings> settings = ParseScriptSettings(await FileIo.ReadAsync(settingsPath, cancellationToken).ConfigureAwait(false), settingsPath);
        await FileIo.ReplaceAsync(path, Utf8.GetBytes(script.Code), GetScriptsToken(directory), durable: true, cancellationToken).ConfigureAwait(false);

        // On a file system that is not case-sensitive the file can have a name that differs in case from the name of this
        // call. The settings use the name of the file, because that is the name that GetScriptsAsync finds.
        List<string> names = EnumerateNames(directory, ScriptExtension);
        string name = names.Contains(script.Name, StringComparer.Ordinal)
            ? script.Name
            : names.FirstOrDefault(n => string.Equals(n, script.Name, StringComparison.OrdinalIgnoreCase)) ?? script.Name;
        settings[name] = new ScriptSettings(script.Enabled, script.Order, script.ReadOnly);
        // The settings file is written last, with a time after all other times of the directory: the token changes after
        // the code and the settings are both in place.
        await WriteScriptSettingsAsync(directory, settings, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Deletes <c>scripts/&lt;name&gt;.cs</c> and the entry of the script in <c>scripts.json</c>.</summary>
    /// <returns>False if no script has that name.</returns>
    public async ValueTask<bool> DeleteScriptAsync(string name, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(name, "script");
        string directory = Path.Combine(Root, ScriptsDirectory);
        string path = StorePath(ScriptsDirectory, name, ScriptExtension);
        string settingsPath = Path.Combine(directory, ScriptSettingsFile);

        using FileLock fileLock = await LockAsync("scripts", "", cancellationToken).ConfigureAwait(false);
        if (!File.Exists(path)) return false;
        OrderedDictionary<string, ScriptSettings> settings = ParseScriptSettings(await FileIo.ReadAsync(settingsPath, cancellationToken).ConfigureAwait(false), settingsPath);
        // The deleted file can have the latest time of the directory. The settings file gets a later time before the
        // delete, so the token (the latest time) cannot go back when the file disappears.
        await TouchScriptSettingsAsync(directory, GetScriptsToken(directory), cancellationToken).ConfigureAwait(false);
        if (!await FileIo.DeleteAsync(path, cancellationToken).ConfigureAwait(false)) return false;
        await WriteScriptSettingsAsync(directory, settings, cancellationToken).ConfigureAwait(false);
        return true;
    }

    /// <summary>
    /// The version of the <c>scripts</c> token: the latest modification time of the directory and of its files. The time of
    /// the directory changes when a person adds, renames, or deletes a file.
    /// </summary>
    private static long GetScriptsToken(string directory)
    {
        long token = FileIo.GetDirectoryTicks(directory);
        try
        {
            foreach (string file in Directory.EnumerateFiles(directory))
                if (!file.EndsWith(TemporaryExtension, StringComparison.OrdinalIgnoreCase)) token = Math.Max(token, FileIo.GetTicks(file));
        }
        catch (DirectoryNotFoundException)
        {
            // A directory that a person removed has no scripts.
        }
        return token;
    }

    /// <summary>Gives the settings file a modification time after <paramref name="token"/>. Creates the file if it does not exist.</summary>
    private static async ValueTask TouchScriptSettingsAsync(string directory, long token, CancellationToken cancellationToken)
    {
        string path = Path.Combine(directory, ScriptSettingsFile);
        if (File.Exists(path)) await FileIo.TouchAsync(path, token, cancellationToken).ConfigureAwait(false);
        else await FileIo.ReplaceAsync(path, "{}\n"u8.ToArray(), token, durable: false, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Writes the settings of the scripts that have a file, with a modification time after the current token.</summary>
    private static async ValueTask WriteScriptSettingsAsync(string directory, OrderedDictionary<string, ScriptSettings> settings, CancellationToken cancellationToken)
    {
        HashSet<string> files = new(EnumerateNames(directory, ScriptExtension), StringComparer.Ordinal);
        ArrayBufferWriter<byte> buffer = new();
        using (Utf8JsonWriter writer = new(buffer, IndentedJson))
        {
            writer.WriteStartObject();
            foreach ((string name, ScriptSettings setting) in settings)
            {
                if (!files.Contains(name)) continue;
                writer.WriteStartObject(name);
                writer.WriteBoolean("enabled", setting.Enabled);
                writer.WriteNumber("order", setting.Order);
                writer.WriteBoolean("readOnly", setting.ReadOnly);
                writer.WriteEndObject();
            }
            writer.WriteEndObject();
        }
        buffer.Write("\n"u8);
        await FileIo.ReplaceAsync(Path.Combine(directory, ScriptSettingsFile), buffer.WrittenMemory, GetScriptsToken(directory), durable: true, cancellationToken).ConfigureAwait(false);
    }

    private static OrderedDictionary<string, ScriptSettings> ParseScriptSettings(byte[]? content, string path)
    {
        OrderedDictionary<string, ScriptSettings> settings = new(StringComparer.Ordinal);
        if (content is null || IsBlank(WithoutByteOrderMark(content))) return settings;
        try
        {
            using JsonDocument document = JsonDocument.Parse(content.AsMemory(content.Length - WithoutByteOrderMark(content).Length), TolerantDocument);
            if (document.RootElement.ValueKind != JsonValueKind.Object) throw new JsonException("The root is not an object.");
            foreach (JsonProperty script in document.RootElement.EnumerateObject())
            {
                if (script.Value.ValueKind != JsonValueKind.Object) continue;
                ScriptSettings setting = ScriptSettings.Default;
                foreach (JsonProperty property in script.Value.EnumerateObject())
                {
                    JsonElement value = property.Value;
                    if (property.Name.Equals("enabled", StringComparison.OrdinalIgnoreCase) && value.ValueKind is JsonValueKind.True or JsonValueKind.False)
                        setting = setting with { Enabled = value.GetBoolean() };
                    else if (property.Name.Equals("order", StringComparison.OrdinalIgnoreCase) && value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out int order))
                        setting = setting with { Order = order };
                    else if (property.Name.Equals("readOnly", StringComparison.OrdinalIgnoreCase) && value.ValueKind is JsonValueKind.True or JsonValueKind.False)
                        setting = setting with { ReadOnly = value.GetBoolean() };
                }
                settings[script.Name] = setting;
            }
            return settings;
        }
        catch (JsonException e)
        {
            throw new InvalidDataException($"The script settings file '{path}' is not a JSON object: {e.Message}", e);
        }
    }
}
