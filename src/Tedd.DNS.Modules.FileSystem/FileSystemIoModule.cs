using System.Buffers;
using System.Collections.Concurrent;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Tedd.DNS.Modular;

namespace Tedd.DNS.Modules.FileSystem;

/// <summary>
/// The storage module that keeps all data in files of one directory. A person can read and change the files with a text
/// editor, and can add a script or a list as a file.
/// </summary>
/// <remarks>
/// <para>The configuration string is the root directory. Layout:</para>
/// <list type="bullet">
/// <item><c>config.json</c>: one JSON object of strings.</item>
/// <item><c>scripts/&lt;name&gt;.cs</c>: the code of a script. <c>scripts/scripts.json</c>: <c>{ "&lt;name&gt;": { "enabled": true, "order": 100, "readOnly": false } }</c>.
/// A script file without an entry is enabled, has the order 100, and is not read-only.</item>
/// <item><c>kv/&lt;store&gt;.jsonl</c>: a journal with one JSON array for each line. <c>["key","value"]</c> sets a key and <c>["key"]</c> removes it.</item>
/// <item><c>lists/&lt;store&gt;.txt</c>: one value for each line, UTF-8, each line ends with a line feed.</item>
/// <item><c>tokens/&lt;name&gt;.token</c>: empty files for the custom synchronization tokens.</item>
/// <item><c>querylog/&lt;yyyyMMddHH&gt;/&lt;unixMs&gt;-&lt;node&gt;-&lt;sequence&gt;-&lt;records&gt;.tql</c>: one file for each block of the query log.</item>
/// <item><c>locks/</c>: lock files. They have no content.</item>
/// </list>
/// <para><b>Synchronization tokens are modification times.</b> The version of a token is the modification time of its file
/// in ticks (100 ns, UTC): <c>config</c> is <c>config.json</c>; <c>scripts</c> is the latest time of the <c>scripts</c>
/// directory and of the files in it; <c>kv:&lt;store&gt;</c> and <c>list:&lt;store&gt;</c> are the store files; a custom token is
/// its file in <c>tokens</c>. A change that a person makes by hand therefore also changes the token, and all servers of a
/// cluster that use the directory find the change. Each write of the module sets a time that is later than the time before,
/// also for two writes inside the resolution of the clock. The time of a file that is copied into the directory with an old
/// modification time can be earlier than the token was before; change the time of such a file.</para>
/// <para><b>Concurrency.</b> A file is replaced in one step (temporary file, then rename), so a reader never sees a part of
/// a file. A sequence that reads and then writes a file holds the lock of that file: a semaphore inside the process and a
/// lock file between processes. A change by hand does not take the lock.</para>
/// <para><b>Durability.</b> A replaced file (configuration, script, list, compacted journal) is on the disk before it gets
/// its name. An append to a journal or a list, and a block of the query log, are written without a flush of the disk
/// cache.</para>
/// <para><b>Names.</b> A store, script, or token name is a part of a file name. On a file system that is not case-sensitive
/// (Windows, macOS), two names that differ only in case are the same store, script, or token. Keys and values are always
/// case-sensitive. A name that the operating system reserves for a device (for example <c>NUL</c> on older versions of
/// Windows) is refused.</para>
/// </remarks>
[DnsIoModule("filesystem", "fs", "directory")]
public sealed partial class FileSystemIoModule : IDnsIoModule, IDnsMaintenanceStore
{
    private const string ConfigFile = "config.json";
    private const string ScriptsDirectory = "scripts";
    private const string KvDirectory = "kv";
    private const string ListsDirectory = "lists";
    private const string TokensDirectory = "tokens";
    private const string QueryLogDirectory = "querylog";
    private const string LocksDirectory = "locks";
    private const string TokenExtension = ".token";
    private const string TemporaryExtension = ".tmp";

    private static readonly UTF8Encoding Utf8 = new(encoderShouldEmitUTF8Identifier: false);
    // The relaxed encoder keeps letters of all languages and most punctuation readable in the files.
    private static readonly JsonWriterOptions IndentedJson = new() { Indented = true, NewLine = "\n", Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
    private static readonly JsonWriterOptions CompactJson = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
    private static readonly JsonReaderOptions TolerantReader = new() { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true };
    private static readonly JsonDocumentOptions TolerantDocument = new() { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true };

    private volatile string? _root;
    private int _disposed;

    /// <inheritdoc />
    public string Name => "filesystem";

    private string Root
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed != 0, this);
            return _root ?? throw new InvalidOperationException($"Call {nameof(InitializeAsync)} before the first use of the module.");
        }
    }

    // ----- Life cycle -----

    /// <summary>Creates the root directory and its subdirectories if they do not exist. The call can be repeated.</summary>
    /// <param name="configuration">The root directory.</param>
    public ValueTask InitializeAsync(string configuration, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(configuration);
        ObjectDisposedException.ThrowIf(_disposed != 0, this);
        string root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(configuration.Trim()));
        Directory.CreateDirectory(root);
        foreach (string directory in (ReadOnlySpan<string>)[ScriptsDirectory, KvDirectory, ListsDirectory, TokensDirectory, QueryLogDirectory, LocksDirectory])
            Directory.CreateDirectory(Path.Combine(root, directory));
        _kv.Clear();
        _root = root;
        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0) _kv.Clear();
        return ValueTask.CompletedTask;
    }

    // ----- Configuration -----

    /// <summary>Reads <c>config.json</c>. A value that is not a JSON string is returned as its JSON text.</summary>
    /// <exception cref="InvalidDataException">The file is not a JSON object.</exception>
    public async ValueTask<IReadOnlyDictionary<string, string>> GetConfigAsync(CancellationToken cancellationToken = default)
    {
        string path = Path.Combine(Root, ConfigFile);
        OrderedDictionary<string, string> config = ParseConfig(await FileIo.ReadAsync(path, cancellationToken).ConfigureAwait(false), path);
        return new Dictionary<string, string>(config, StringComparer.Ordinal);
    }

    /// <summary>Sets a configuration value and writes <c>config.json</c>. Null removes the key. The other keys keep their order.</summary>
    public async ValueTask SetConfigAsync(string key, string? value, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.ValidateKey(key);
        string path = Path.Combine(Root, ConfigFile);
        using FileLock fileLock = await LockAsync("config", "", cancellationToken).ConfigureAwait(false);
        long oldTicks = FileIo.GetTicks(path);
        OrderedDictionary<string, string> config = ParseConfig(await FileIo.ReadAsync(path, cancellationToken).ConfigureAwait(false), path);
        if (value is null)
        {
            if (!config.Remove(key)) return;
        }
        else config[key] = value;

        ArrayBufferWriter<byte> buffer = new();
        using (Utf8JsonWriter writer = new(buffer, IndentedJson))
        {
            writer.WriteStartObject();
            foreach ((string name, string text) in config) writer.WriteString(name, text);
            writer.WriteEndObject();
        }
        buffer.Write("\n"u8);
        await FileIo.ReplaceAsync(path, buffer.WrittenMemory, oldTicks, durable: true, cancellationToken).ConfigureAwait(false);
    }

    private static OrderedDictionary<string, string> ParseConfig(byte[]? content, string path)
    {
        OrderedDictionary<string, string> config = new(StringComparer.Ordinal);
        ReadOnlySpan<byte> json = WithoutByteOrderMark(content);
        if (IsBlank(json)) return config;
        try
        {
            Utf8JsonReader reader = new(json, TolerantReader);
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject) throw new JsonException("The root is not an object.");
            while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
            {
                string key = reader.GetString()!;
                reader.Read();
                switch (reader.TokenType)
                {
                    case JsonTokenType.String:
                        config[key] = reader.GetString()!;
                        break;
                    case JsonTokenType.Null:
                        config.Remove(key);
                        break;
                    case JsonTokenType.Number or JsonTokenType.True or JsonTokenType.False:
                        config[key] = Utf8.GetString(reader.ValueSpan);
                        break;
                    default:
                        using (JsonDocument value = JsonDocument.ParseValue(ref reader)) config[key] = value.RootElement.GetRawText();
                        break;
                }
            }
            return config;
        }
        catch (JsonException e)
        {
            throw new InvalidDataException($"The configuration file '{path}' is not a JSON object of strings: {e.Message}", e);
        }
    }

    // ----- Synchronization tokens -----

    /// <summary>
    /// Reads the tokens: the modification times of <c>config.json</c>, of the <c>scripts</c> directory, of each store file
    /// (also of an empty one), and of each file in <c>tokens</c>. The version is in ticks (100 ns, UTC).
    /// </summary>
    public ValueTask<IReadOnlyList<SyncToken>> GetSyncTokensAsync(CancellationToken cancellationToken = default)
    {
        string root = Root;
        List<SyncToken> tokens = [];
        long config = FileIo.GetTicks(Path.Combine(root, ConfigFile));
        if (config > 0) tokens.Add(new SyncToken(DnsSyncTokens.Config, config));
        tokens.Add(new SyncToken(DnsSyncTokens.Scripts, GetScriptsToken(Path.Combine(root, ScriptsDirectory))));
        AddFileTokens(tokens, Path.Combine(root, KvDirectory), KvExtension, DnsSyncTokens.KeyValuePrefix);
        AddFileTokens(tokens, Path.Combine(root, ListsDirectory), ListExtension, DnsSyncTokens.ListPrefix);
        AddFileTokens(tokens, Path.Combine(root, TokensDirectory), TokenExtension, "");
        tokens.Sort(static (a, b) => string.CompareOrdinal(a.Name, b.Name));
        return ValueTask.FromResult<IReadOnlyList<SyncToken>>(tokens);
    }

    private static void AddFileTokens(List<SyncToken> tokens, string directory, string extension, string prefix)
    {
        foreach (string name in EnumerateNames(directory, extension))
        {
            // The files of these two names in "tokens" are not used: the tokens belong to config.json and to the scripts directory.
            if (prefix.Length == 0 && name is DnsSyncTokens.Config or DnsSyncTokens.Scripts) continue;
            long ticks = FileIo.GetTicks(Path.Combine(directory, name + extension));
            if (ticks > 0) tokens.Add(new SyncToken(prefix + name, ticks));
        }
    }

    /// <summary>
    /// Sets the modification time of the file of the token to the current time, or to one tick after the old time if the
    /// clock is not ahead of it. Creates an empty file if the token does not exist.
    /// </summary>
    /// <param name="name">A name that <see cref="DnsStoreNames.IsValid"/> accepts, or the name of a store token (<c>kv:&lt;store&gt;</c>, <c>list:&lt;store&gt;</c>).</param>
    /// <returns>The new version: the modification time in ticks.</returns>
    public async ValueTask<long> TouchSyncTokenAsync(string name, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(name);
        string root = Root;
        if (name == DnsSyncTokens.Scripts)
        {
            string directory = Path.Combine(root, ScriptsDirectory);
            using FileLock scriptsLock = await LockAsync("scripts", "", cancellationToken).ConfigureAwait(false);
            await TouchScriptSettingsAsync(directory, GetScriptsToken(directory), cancellationToken).ConfigureAwait(false);
            return GetScriptsToken(directory);
        }

        string path, lockKind, lockName;
        ReadOnlyMemory<byte> newContent = default;
        if (name == DnsSyncTokens.Config)
        {
            (path, lockKind, lockName) = (Path.Combine(root, ConfigFile), "config", "");
            newContent = "{}\n"u8.ToArray();
        }
        else if (name.StartsWith(DnsSyncTokens.KeyValuePrefix, StringComparison.Ordinal))
        {
            lockName = ValidateTokenName(name, name[DnsSyncTokens.KeyValuePrefix.Length..]);
            (path, lockKind) = (StorePath(KvDirectory, lockName, KvExtension), "kv");
        }
        else if (name.StartsWith(DnsSyncTokens.ListPrefix, StringComparison.Ordinal))
        {
            lockName = ValidateTokenName(name, name[DnsSyncTokens.ListPrefix.Length..]);
            (path, lockKind) = (StorePath(ListsDirectory, lockName, ListExtension), "list");
        }
        else
        {
            lockName = ValidateTokenName(name, name);
            (path, lockKind) = (StorePath(TokensDirectory, lockName, TokenExtension), "token");
        }

        using FileLock fileLock = await LockAsync(lockKind, lockName, cancellationToken).ConfigureAwait(false);
        (long oldTicks, long length) = FileIo.GetStamp(path);
        long ticks = oldTicks == 0 && !File.Exists(path)
            ? await FileIo.ReplaceAsync(path, newContent, 0, durable: false, cancellationToken).ConfigureAwait(false)
            : await FileIo.TouchAsync(path, oldTicks, cancellationToken).ConfigureAwait(false);
        if (lockKind == "kv") KeepKvStateAfterTouch(path, oldTicks, length, ticks);
        return ticks;
    }

    private static string ValidateTokenName(string token, string name)
    {
        if (!DnsStoreNames.IsValid(name))
            throw new ArgumentException($"'{token}' is not a valid synchronization token name. Use a name of 1 to {DnsStoreNames.MaxNameLength} characters from A-Z, a-z, 0-9, '.', '_', '-' that does not start with '.', or 'kv:<store>' or 'list:<store>'.");
        return name;
    }

    // ----- Maintenance -----

    /// <inheritdoc />
    public string MaintenanceDescription =>
        "Compacts key-value journals to remove dead entries, removes empty query log directories, and deletes stale temporary files.";

    /// <inheritdoc />
    public async ValueTask RunMaintenanceAsync(CancellationToken cancellationToken = default)
    {
        string root = Root;

        // 1. Compact key-value journals that contain dead or damaged lines.
        string kvDir = Path.Combine(root, KvDirectory);
        foreach (string store in EnumerateNames(kvDir, KvExtension))
        {
            cancellationToken.ThrowIfCancellationRequested();
            string path = StorePath(KvDirectory, store, KvExtension);
            using FileLock fileLock = await LockAsync("kv", store, cancellationToken).ConfigureAwait(false);
            KvState state = await GetKvStateAsync(path, cancellationToken).ConfigureAwait(false);
            bool needsCompact;
            lock (state) needsCompact = state.Damaged || state.Lines > state.Live.Count;
            if (needsCompact)
                await ReplaceKvAsync(path, Snapshot(state, []), cancellationToken).ConfigureAwait(false);
        }

        // 2. Remove empty query log hour directories from past hours.
        long currentHourStart = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / MillisecondsPerHour * MillisecondsPerHour;
        string queryLogDir = Path.Combine(root, QueryLogDirectory);
        foreach ((string hour, long start) in EnumerateHours(queryLogDir))
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (start < currentHourStart)
                RemoveHourIfEmpty(Path.Combine(queryLogDir, hour), expired: true);
        }

        // 3. Delete stale temporary files left behind by interrupted writes.
        DateTime cutoff = DateTime.UtcNow.AddHours(-1);
        foreach (string dir in (ReadOnlySpan<string>)[root, kvDir, Path.Combine(root, ListsDirectory), Path.Combine(root, ScriptsDirectory)])
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                foreach (string file in Directory.EnumerateFiles(dir, "*" + TemporaryExtension))
                {
                    if (File.GetLastWriteTimeUtc(file) < cutoff)
                        File.Delete(file);
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                // Ignore files currently in use or directories that do not exist.
            }
        }
    }

    // ----- Shared helpers -----

    /// <summary>The path of the file of a store, script, or token.</summary>
    private string StorePath(string directory, string name, string extension)
    {
        string path = Path.Combine(Root, directory, name + extension);
        // An operating system that reserves the name for a device (CON, NUL, COM1, ...) resolves the path to the device.
        if (!string.Equals(Path.GetFullPath(path), path, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException($"'{name}' cannot be a name in the filesystem storage module, because the operating system reserves it for a device.");
        return path;
    }

    private ValueTask<FileLock> LockAsync(string kind, string name, CancellationToken cancellationToken) =>
        FileLock.AcquireAsync(Path.Combine(Root, LocksDirectory, name.Length == 0 ? kind + ".lock" : $"{kind}-{name}.lock"), cancellationToken);

    /// <summary>The valid names of the files with the extension in a directory, in ordinal order.</summary>
    private static List<string> EnumerateNames(string directory, string extension)
    {
        List<string> names = [];
        try
        {
            foreach (string file in Directory.EnumerateFiles(directory, "*" + extension))
            {
                string fileName = Path.GetFileName(file);
                if (!fileName.EndsWith(extension, StringComparison.OrdinalIgnoreCase)) continue;
                string name = fileName[..^extension.Length];
                if (DnsStoreNames.IsValid(name)) names.Add(name);
            }
        }
        catch (DirectoryNotFoundException)
        {
            // A directory that a person removed has no stores.
        }
        names.Sort(StringComparer.Ordinal);
        return names;
    }

    private static ReadOnlySpan<byte> WithoutByteOrderMark(ReadOnlySpan<byte> content) => content.StartsWith(Encoding.UTF8.Preamble) ? content[3..] : content;

    private static bool IsBlank(ReadOnlySpan<byte> content) => content.IndexOfAnyExcept(" \t\r\n"u8) < 0;
}
