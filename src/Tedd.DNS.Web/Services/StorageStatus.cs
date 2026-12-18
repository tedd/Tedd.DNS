using System.Runtime.CompilerServices;
using Tedd.DNS.Modular;

namespace Tedd.DNS.Web.Services;

/// <summary>
/// Tracks whether the configured storage module opened at startup. When storage is unavailable (for example, SQL Server
/// is unreachable or the login is rejected), the web server still starts in degraded mode so the sign-in page can show
/// the status while refusing all sign-in attempts.
/// </summary>
public sealed class StorageStatus
{
    private StorageStatus(string moduleName, bool isAvailable, string? errorMessage, Exception? exception)
    {
        ModuleName = moduleName;
        IsAvailable = isAvailable;
        ErrorMessage = errorMessage;
        Exception = exception;
    }

    /// <summary>The configured storage module name (for example "sqlserver" or "sqlite").</summary>
    public string ModuleName { get; }

    /// <summary>True if the storage module opened successfully at startup.</summary>
    public bool IsAvailable { get; }

    /// <summary>The reason storage is unavailable, or null when <see cref="IsAvailable"/> is true.</summary>
    public string? ErrorMessage { get; }

    /// <summary>The exception that prevented storage from opening, if any.</summary>
    public Exception? Exception { get; }

    public static StorageStatus Available(string moduleName) => new(moduleName, true, null, null);

    public static StorageStatus Unavailable(string moduleName, Exception exception) =>
        new(moduleName, false, FormatError(exception), exception);

    public static StorageStatus Unavailable(string moduleName, string errorMessage) =>
        new(moduleName, false, string.IsNullOrWhiteSpace(errorMessage) ? "The storage module could not be opened." : errorMessage.Trim(), null);

    /// <summary>Produces a concise, readable error message from a storage exception.</summary>
    public static string FormatError(Exception exception)
    {
        ArgumentNullException.ThrowIfNull(exception);
        string message = exception.Message.Trim();
        if (exception.InnerException is { Message: { Length: > 0 } inner }
            && !message.Contains(inner.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            message = string.IsNullOrEmpty(message) ? inner.Trim() : $"{message} ({inner.Trim()})";
        }
        return string.IsNullOrEmpty(message) ? exception.GetType().Name : message;
    }
}

/// <summary>
/// Placeholder <see cref="IDnsIoModule"/> registered in DI when the configured storage module could not be opened at
/// startup. Every data operation throws <see cref="InvalidOperationException"/>; disposal is a no-op.
/// </summary>
public sealed class UnavailableIoModule(string moduleName, string errorMessage) : IDnsIoModule
{
    public string Name { get; } = moduleName;

    private InvalidOperationException Fail() =>
        new($"Storage module '{Name}' is not available: {errorMessage}");

    public ValueTask InitializeAsync(string configuration, CancellationToken cancellationToken = default) => throw Fail();
    public ValueTask<IReadOnlyDictionary<string, string>> GetConfigAsync(CancellationToken cancellationToken = default) => throw Fail();
    public ValueTask SetConfigAsync(string key, string? value, CancellationToken cancellationToken = default) => throw Fail();
    public ValueTask<IReadOnlyList<DnsScriptSource>> GetScriptsAsync(CancellationToken cancellationToken = default) => throw Fail();
    public ValueTask SaveScriptAsync(DnsScriptSource script, CancellationToken cancellationToken = default) => throw Fail();
    public ValueTask<bool> DeleteScriptAsync(string name, CancellationToken cancellationToken = default) => throw Fail();
    public ValueTask<IReadOnlyList<string>> GetKeyValueStoresAsync(CancellationToken cancellationToken = default) => throw Fail();
    public ValueTask<IReadOnlyList<KeyValueEntry>> GetKeyValuesAsync(string store, CancellationToken cancellationToken = default) => throw Fail();
    public ValueTask<string?> GetValueAsync(string store, string key, CancellationToken cancellationToken = default) => throw Fail();
    public ValueTask SetValueAsync(string store, string key, string value, CancellationToken cancellationToken = default) => throw Fail();
    public ValueTask SetValuesAsync(string store, IEnumerable<KeyValuePair<string, string>> values, bool replaceStore = false, CancellationToken cancellationToken = default) => throw Fail();
    public ValueTask<bool> DeleteValueAsync(string store, string key, CancellationToken cancellationToken = default) => throw Fail();
    public ValueTask<bool> CompareAndSetValueAsync(string store, string key, string? expected, string? value, CancellationToken cancellationToken = default) => throw Fail();
    public ValueTask DeleteKeyValueStoreAsync(string store, CancellationToken cancellationToken = default) => throw Fail();
    public ValueTask<IReadOnlyList<string>> GetListStoresAsync(CancellationToken cancellationToken = default) => throw Fail();
    public ValueTask<IReadOnlyList<ListEntry>> GetListAsync(string store, CancellationToken cancellationToken = default) => throw Fail();
    public ValueTask<long> GetListCountAsync(string store, CancellationToken cancellationToken = default) => throw Fail();
    public ValueTask AddListValuesAsync(string store, IEnumerable<string> values, CancellationToken cancellationToken = default) => throw Fail();
    public ValueTask<int> RemoveListValuesAsync(string store, IEnumerable<string> values, CancellationToken cancellationToken = default) => throw Fail();
    public ValueTask<ListChange> ChangeListValuesAsync(string store, IEnumerable<string> remove, IEnumerable<string> add, CancellationToken cancellationToken = default) => throw Fail();
    public ValueTask ReplaceListAsync(string store, IEnumerable<string> values, CancellationToken cancellationToken = default) => throw Fail();
    public ValueTask DeleteListAsync(string store, CancellationToken cancellationToken = default) => throw Fail();
    public ValueTask<IReadOnlyList<SyncToken>> GetSyncTokensAsync(CancellationToken cancellationToken = default) => throw Fail();
    public ValueTask<long> TouchSyncTokenAsync(string name, CancellationToken cancellationToken = default) => throw Fail();
    public ValueTask AppendQueryLogAsync(long writtenAt, int recordCount, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default) => throw Fail();
    public ValueTask<long> PurgeQueryLogAsync(long writtenBefore, CancellationToken cancellationToken = default) => throw Fail();

    public async IAsyncEnumerable<QueryLogBatch> ReadQueryLogAsync(long writtenAfter, [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        await Task.CompletedTask;
        throw Fail();
#pragma warning disable CS0162
        yield break;
#pragma warning restore CS0162
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;
}
