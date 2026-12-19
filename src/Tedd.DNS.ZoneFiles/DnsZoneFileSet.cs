using System.Globalization;
using System.Text;

namespace Tedd.DNS.ZoneFiles;

/// <summary>
/// The zone files of a list of paths on disk, for a server that answers zones from files. The list has one entry for
/// each line:
/// <list type="bullet">
/// <item>the full path of a zone file;</item>
/// <item><c>zone=path</c>: the full path of a zone file, with the name of its zone, as the <c>zone</c> statement of BIND gives it;</item>
/// <item>the full path of a directory: each file in it with the extension <see cref="DnsZoneFile.FileExtension"/>;</item>
/// <item>an empty line, or a line that starts with <c>#</c>: ignored.</item>
/// </list>
/// A path must be complete (from the root or the drive), because the directory of the server process is not a fixed
/// place. <see cref="DnsZoneFile.Load"/> reads each file. The first file of a zone name wins; a later file of the same
/// zone has an error.
/// </summary>
public sealed class DnsZoneFileSet
{
    private static readonly StringComparer PathComparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

    private readonly string _paths;
    private readonly List<DnsZoneFile> _files = [];
    private readonly List<DnsZoneFileError> _errors = [];
    private readonly Dictionary<string, IReadOnlyList<DnsZoneFile.FileStamp>> _stamps = new(PathComparer);

    private DnsZoneFileSet(string paths) => _paths = paths;

    /// <summary>One file of the list.</summary>
    private readonly record struct Entry(string Path, DnsName? Zone);

    /// <summary>The files of the list in the order of the list, also those with an error. A file with <see cref="DnsZoneFile.Success"/> is a zone to answer.</summary>
    public IReadOnlyList<DnsZoneFile> Files => _files;

    /// <summary>The lines of the list that are not valid. <see cref="DnsZoneFileError.Line"/> is the line of the list.</summary>
    public IReadOnlyList<DnsZoneFileError> Errors => _errors;

    /// <summary>The state of the disk when the files were read: the lines of the list, and the size and the time of each file.</summary>
    public string Signature { get; private set; } = "";

    /// <summary>Reads the zone files of a list of paths. Errors do not throw: see <see cref="Errors"/> and the errors of each file.</summary>
    /// <param name="paths">The list. Null or empty: no files.</param>
    /// <param name="loaded">Zone names that another source has already. A file of such a zone has an error: the other source wins.</param>
    /// <param name="defaultTtl">The TTL for a record that gets no TTL from its file.</param>
    public static DnsZoneFileSet Load(string? paths, IEnumerable<DnsName>? loaded = null, uint defaultTtl = 3600)
    {
        var set = new DnsZoneFileSet(paths ?? "");
        List<Entry> entries = Find(set._paths, set._errors);
        var names = new Dictionary<DnsName, string?>();
        if (loaded is not null)
            foreach (DnsName name in loaded) names[name.ToLowerInvariant()] = null;
        foreach (Entry entry in entries)
        {
            DnsZoneFile file = DnsZoneFile.Load(entry.Path, entry.Zone, defaultTtl);
            set._files.Add(file);
            if (file.Path is not null) set._stamps[file.Path] = file.Stamps;
            if (!file.Success) continue;
            DnsName zone = file.Origin.ToLowerInvariant();
            if (!names.TryGetValue(zone, out string? first)) names[zone] = file.Path;
            else if (first is null) file.Reject($"The zone {zone.ToString(false)} exists already. This file is not used.");
            else file.Reject($"The file {first} is the zone {zone.ToString(false)} already. This file is not used.");
        }
        set.Signature = Sign(entries, set._errors, set._stamps, fresh: false);
        return set;
    }

    /// <summary>
    /// Releases the parsed <see cref="Files"/> and <see cref="Errors"/> while retaining the file stamps needed by
    /// <see cref="ReadSignature"/>. Call after copying records into a compact runtime representation so parsed
    /// <see cref="DnsRecord"/> graphs are not pinned in Gen2.
    /// </summary>
    public void ReleaseFiles()
    {
        _files.Clear();
        _files.TrimExcess();
        _errors.Clear();
        _errors.TrimExcess();
    }

    /// <summary>
    /// The state of the disk at this moment, in the form of <see cref="Signature"/>. A value that is not equal to
    /// <see cref="Signature"/> shows a change: a file of the set or a file of an <c>$INCLUDE</c> directive has another
    /// size or time, or a directory of the list has another set of zone files. This reads no file content.
    /// </summary>
    public string ReadSignature()
    {
        var errors = new List<DnsZoneFileError>();
        List<Entry> entries = Find(_paths, errors);
        return Sign(entries, errors, _stamps, fresh: true);
    }

    private static string Sign(List<Entry> entries, List<DnsZoneFileError> errors, Dictionary<string, IReadOnlyList<DnsZoneFile.FileStamp>> stamps, bool fresh)
    {
        var text = new StringBuilder();
        foreach (DnsZoneFileError error in errors) text.Append('!').Append(error.Line.ToString(CultureInfo.InvariantCulture)).Append(' ').Append(error.Message).Append('\n');
        foreach (Entry entry in entries)
        {
            text.Append(entry.Path).Append('=').Append(entry.Zone?.ToString(false)).Append('\n');
            // A file that was not in the last read has only its own stamp.
            IReadOnlyList<DnsZoneFile.FileStamp> files = stamps.TryGetValue(entry.Path, out IReadOnlyList<DnsZoneFile.FileStamp>? known) ? known : [new DnsZoneFile.FileStamp(entry.Path, 0, 0)];
            foreach (DnsZoneFile.FileStamp stamp in files)
            {
                DnsZoneFile.FileStamp now = fresh || known is null ? DnsZoneFile.FileStamp.Read(stamp.Path) : stamp;
                text.Append(' ').Append(now.Path).Append('|').Append(now.Length.ToString(CultureInfo.InvariantCulture)).Append('|').Append(now.Ticks.ToString(CultureInfo.InvariantCulture)).Append('\n');
            }
        }
        return text.ToString();
    }

    /// <summary>Reads the lines of the list and gives the files in order. A file that two lines give is in the result one time, with the zone name of the line that has one.</summary>
    private static List<Entry> Find(string paths, List<DnsZoneFileError> errors)
    {
        var entries = new List<Entry>();
        int number = 0;
        foreach (string raw in paths.Split('\n'))
        {
            number++;
            string line = raw.Trim();
            if (line.Length == 0 || line[0] == '#') continue;
            string path = Unquote(line);
            DnsName? zone = null;
            // "zone=path". A complete path can have the character "=" itself, so the line is a path if it is complete.
            int equals = line.IndexOf('=');
            if (!IsFullPath(path) && equals > 0)
            {
                string left = line[..equals].Trim();
                path = Unquote(line[(equals + 1)..].Trim());
                if (!DnsName.TryParse(left, out DnsName name) || !DnsZoneFile.IsZoneName(name))
                {
                    errors.Add(new DnsZoneFileError(number, $"'{left}' is not a zone name. Write the line as zone=path, for example example.com=/etc/bind/db.example.com"));
                    continue;
                }
                zone = name.ToLowerInvariant();
            }
            if (!IsFullPath(path))
            {
                errors.Add(new DnsZoneFileError(number, $"'{path}' is not a full path. Write the path from the root or from the drive, for example {(OperatingSystem.IsWindows() ? @"C:\zones" : "/etc/bind/zones")}"));
                continue;
            }
            try
            {
                path = Path.GetFullPath(path);
                if (!Directory.Exists(path))
                {
                    // A file. A file that does not exist is in the result too: DnsZoneFile.Load reports it.
                    entries.Add(new Entry(path, zone));
                    continue;
                }
                if (zone is not null)
                {
                    errors.Add(new DnsZoneFileError(number, $"'{path}' is a directory. A zone name is for one file."));
                    continue;
                }
                string[] files = [.. Directory.EnumerateFiles(path).Where(f => f.EndsWith(DnsZoneFile.FileExtension, StringComparison.OrdinalIgnoreCase))];
                Array.Sort(files, PathComparer);
                foreach (string file in files) entries.Add(new Entry(file, null));
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException or System.Security.SecurityException)
            {
                errors.Add(new DnsZoneFileError(number, $"'{path}' can not be read: {e.Message}"));
            }
        }
        // One file from two lines: the line with a zone name wins, at the place of the first line.
        var result = new List<Entry>(entries.Count);
        var index = new Dictionary<string, int>(PathComparer);
        foreach (Entry entry in entries)
        {
            if (!index.TryGetValue(entry.Path, out int at))
            {
                index[entry.Path] = result.Count;
                result.Add(entry);
            }
            else if (result[at].Zone is null && entry.Zone is not null) result[at] = entry;
        }
        return result;
    }

    private static string Unquote(string text) => text.Length >= 2 && text[0] == '"' && text[^1] == '"' ? text[1..^1].Trim() : text;

    private static bool IsFullPath(string path)
    {
        // A path with a character that the file system does not permit is not a path of this system.
        try
        {
            return path.Length > 0 && Path.IsPathFullyQualified(path);
        }
        catch (ArgumentException)
        {
            return false;
        }
    }
}
