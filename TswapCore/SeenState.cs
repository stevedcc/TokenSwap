using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using TswapCore.Keyring;

namespace TswapCore;

/// <summary>Brief T61 (#197), Task 1: how a seen file read went.</summary>
public enum SeenFileState { Present, Missing, Damaged, Unreadable, Newer }

/// <summary>Brief T61: the result of reading <c>seen-records</c> (never serialised).</summary>
internal sealed record SeenRecordsFile(SeenFileState State, IReadOnlyDictionary<string, RecordFloor> Floors);

/// <summary>Brief T61: the JSON form of <c>seen-records-&lt;16 hex&gt;.json</c> (design §2.3). Every member is checked by the reader.</summary>
internal sealed record SeenRecordsDocument(int? Format, string? Vault, SortedDictionary<string, SeenRecordJson>? Records);

/// <summary>Brief T61: one record's floor in the JSON. <c>Deleted</c>, <c>Burn</c> and the lists are omitted when false, null or empty.</summary>
internal sealed record SeenRecordJson(string? Write, string? Version, string? Burn, bool? Deleted, List<SeenEntryJson>? Discarded, List<string>? Retired);

/// <summary>Brief T61: one floor entry in the JSON (<c>Burned</c> omitted when false).</summary>
internal sealed record SeenEntryJson(string? Stamp, bool? Burned);

/// <summary>Brief T61: the strict reader and the compact writer of the seen-records file (parser-first: our own format, read only here).</summary>
[JsonSerializable(typeof(SeenRecordsDocument))]
[JsonSourceGenerationOptions(
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    AllowDuplicateProperties = false,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
internal partial class SeenStateJsonContext : JsonSerializerContext;

/// <summary>
/// Brief T61 (#197), Task 1: this machine's two seen files in its config folder, keyed by the vault id's first 16 hex:
/// <c>seen-records-&lt;16 hex&gt;.json</c> (the floors) and <c>seen-keyring-&lt;16 hex&gt;</c> (every keyring slot this
/// machine saw, a complete keyring). Both are written 0600 through <see cref="DirectoryOwnerMatcher.WriteAtomic"/> alone
/// (R-12: never <c>TightenModes</c>). A read that throws <see cref="IOException"/> or
/// <see cref="UnauthorizedAccessException"/> is <see cref="SeenFileState.Unreadable"/> (a missing file:
/// <see cref="SeenFileState.Missing"/>); a <see cref="TswapException"/> propagates.
/// </summary>
internal sealed partial class SeenState(string configDir, DirectoryOwnerMatcher owner, TextWriter? warnings)
{
    private const int Format = 1;
    private readonly Dictionary<string, string> _warnedFor = new(StringComparer.Ordinal);
    private bool _writeFailureWarned;

    /// <summary>Where this command's warnings go (the store's writer; it changes per command in the broker).</summary>
    public TextWriter? Warnings { get; set; } = warnings;

    /// <summary>Test seam: the file read (default <see cref="DirectoryOwnerMatcher.ReadAllBytes"/>).</summary>
    internal Func<string, byte[]>? Read { get; set; }

    /// <summary>Test seam: the file write (default <see cref="DirectoryOwnerMatcher.WriteAtomic"/>, <c>keepMode: false</c>).</summary>
    internal Action<string, byte[]>? Write { get; set; }

    public static string Prefix(byte[] vaultId) => Convert.ToHexStringLower(vaultId)[..16];

    public string RecordsPath(byte[] vaultId) => Path.Combine(configDir, $"seen-records-{Prefix(vaultId)}.json");

    public string KeyringPath(byte[] vaultId) => Path.Combine(configDir, KeyringName(Prefix(vaultId)));

    [GeneratedRegex(@"^-?[0-9]{1,19}\.[0-9]{1,10}@[0-9a-f]{32}\z")]
    private static partial Regex StampPattern();

    [GeneratedRegex(@"^[0-9a-f]{64}\z")]
    private static partial Regex RecordFileName();

    [GeneratedRegex(@"^[0-9a-f]{16}\z")]
    private static partial Regex VaultIdText();

    /// <summary>
    /// The seen-keyring files in the config folder, by tswap's own (lower-case) names <c>seen-keyring-&lt;16 hex&gt;</c>,
    /// ordinal: exactly the files <see cref="ReadKeyring"/> reads, by construction. Each name on disk that matches tswap's
    /// shape in any case (the whole name, anchored with <c>\z</c>) gives a vault prefix; the prefix's path is built as
    /// <see cref="KeyringPath"/> builds it, and listed when that path exists. So a case variant is listed where the file
    /// system resolves tswap's path to it (case-insensitive) and left out where it is another file; a name with a trailing
    /// line feed, a temp file or any other name gives no prefix.
    /// </summary>
    public IReadOnlyList<string> KeyringFiles()
    {
        if (!Directory.Exists(configDir))
            return [];
        return [.. Directory.EnumerateFiles(configDir).Select(Path.GetFileName).OfType<string>()
            .Select(n => KeyringFileNameAnyCase().Match(n))
            .Where(m => m.Success)
            .Select(m => KeyringName(m.Groups[1].Value.ToLowerInvariant()))
            .Distinct(StringComparer.Ordinal)
            .Where(n => File.Exists(Path.Combine(configDir, n)))
            .Order(StringComparer.Ordinal)];
    }

    /// <summary>tswap's seen-keyring file name for a 16-hex vault prefix (what <see cref="KeyringPath"/> joins to the folder).</summary>
    private static string KeyringName(string prefix) => $"seen-keyring-{prefix}";

    [GeneratedRegex(@"^seen-keyring-([0-9a-f]{16})\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex KeyringFileNameAnyCase();

    // ---------------------------------------------------------------- seen-records

    /// <summary>Reads the floors; prints the damaged, unreadable or newer warning (once per file state).</summary>
    public SeenRecordsFile ReadRecords(byte[] vaultId) => ReadRecordsAndBytes(vaultId).File;

    private (SeenRecordsFile File, byte[]? Bytes) ReadRecordsAndBytes(byte[] vaultId)
    {
        var path = RecordsPath(vaultId);
        var (state, bytes) = ReadFile(path);
        if (state != SeenFileState.Present)
            return (new SeenRecordsFile(state, Empty), null);
        var (parsed, floors, reason) = Parse(bytes!, Prefix(vaultId));
        switch (parsed)
        {
            case SeenFileState.Damaged:
                WarnOnce(path, $"Warning: {path} can't be read ({reason}); this machine starts tracking record versions again from now.");
                return (new SeenRecordsFile(SeenFileState.Damaged, Empty), bytes);
            case SeenFileState.Newer:
                WarnOnce(path, NewerText(path));
                return (new SeenRecordsFile(SeenFileState.Newer, Empty), bytes);
            default:
                _warnedFor.Remove(path);
                return (new SeenRecordsFile(SeenFileState.Present, floors!), bytes);
        }
    }

    /// <summary>
    /// Re-reads the file, applies <paramref name="apply"/> to what is on disk now (empty floors for a missing or damaged
    /// file), writes only when the bytes change. Never writes over an unreadable or newer file. A write failure
    /// (<see cref="IOException"/>, <see cref="UnauthorizedAccessException"/>) is the write-failure warning; anything else
    /// propagates.
    /// </summary>
    /// <param name="atSave">
    /// The end-of-operation save (GLM r11 M-3): a <see cref="TswapException"/> from the re-read is the write-failure
    /// warning, nothing written, never thrown.
    /// </param>
    public void SaveRecords(byte[] vaultId, Func<IReadOnlyDictionary<string, RecordFloor>, IReadOnlyDictionary<string, RecordFloor>> apply,
        bool atSave = false)
    {
        var path = RecordsPath(vaultId);
        SeenRecordsFile file;
        byte[]? current;
        try
        {
            (file, current) = ReadRecordsAndBytes(vaultId);
        }
        catch (TswapException ex) when (atSave)
        {
            WriteFailed(path, ex.Message);
            return;
        }
        if (file.State is SeenFileState.Unreadable or SeenFileState.Newer)
            return;
        var result = apply(file.Floors);
        if (result.Count == 0 && file.State == SeenFileState.Missing)
            return;
        var bytes = Serialize(Prefix(vaultId), result);
        if (current is not null && current.AsSpan().SequenceEqual(bytes))
            return;
        WriteFile(path, bytes);
    }

    private static readonly IReadOnlyDictionary<string, RecordFloor> Empty = new Dictionary<string, RecordFloor>();

    internal static byte[] Serialize(string vaultPrefix, IReadOnlyDictionary<string, RecordFloor> floors)
    {
        var records = new SortedDictionary<string, SeenRecordJson>(StringComparer.Ordinal);
        foreach (var (file, floor) in floors)
            records[file] = new SeenRecordJson(
                StampText(floor.Write), StampText(floor.Version), floor.Burn is { } b ? StampText(b) : null,
                floor.Deleted ? true : null,
                floor.Discarded.Count == 0 ? null : [.. floor.Discarded.OrderBy(e => e.Stamp).Select(e => new SeenEntryJson(StampText(e.Stamp), e.Burned ? true : null))],
                floor.Retired.Count == 0 ? null : [.. floor.Retired.Order().Select(StampText)]);
        return JsonSerializer.SerializeToUtf8Bytes(new SeenRecordsDocument(Format, vaultPrefix, records),
            SeenStateJsonContext.Default.SeenRecordsDocument);
    }

    /// <summary>A stamp's full form, <c>&lt;ms&gt;.&lt;logical&gt;@&lt;32 lower hex&gt;</c>.</summary>
    internal static string StampText(Stamp stamp) => $"{stamp.Hlc}@{Convert.ToHexStringLower(stamp.Origin)}";

    private static Stamp? ParseStamp(string? text)
    {
        if (text is null || !StampPattern().IsMatch(text))
            return null;
        var at = text.IndexOf('@');
        var dot = text.IndexOf('.');
        if (!long.TryParse(text.AsSpan(0, dot), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var ms)
            || !uint.TryParse(text.AsSpan(dot + 1, at - dot - 1), NumberStyles.None, CultureInfo.InvariantCulture, out var logical))
            return null;
        var stamp = new Stamp(new Hlc(ms, logical), Convert.FromHexString(text.AsSpan(at + 1)));
        return StampText(stamp) == text ? stamp : null;
    }

    /// <summary>The tolerant <c>Format</c> pre-pass, then the strict format 1 read (Task 1's rules, in their order).</summary>
    internal static (SeenFileState State, IReadOnlyDictionary<string, RecordFloor>? Floors, string? Reason) Parse(byte[] bytes, string vaultPrefix)
    {
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(bytes);
        }
        catch (JsonException)
        {
            return Damaged("it is not valid JSON");
        }
        using (document)
        {
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                return Damaged("it is not a JSON object");
            var sawFormat = false;
            var newer = false;
            var notWhole = false;
            long? below = null;
            foreach (var property in root.EnumerateObject())
            {
                if (property.Name != "Format")
                    continue;
                sawFormat = true;
                var value = property.Value;
                if (value.ValueKind != JsonValueKind.Number)
                    notWhole = true;
                else if (value.TryGetInt64(out var n))
                {
                    if (n > 1)
                        newer = true;
                    else if (n < 1)
                        below ??= n;
                }
                else if (AboveOne(value))
                    newer = true;
                else
                    notWhole = true;
            }
            if (!sawFormat)
                return Damaged("it has no Format");
            if (newer)
                return (SeenFileState.Newer, null, null);
            if (notWhole)
                return Damaged("its Format is not a whole number");
            if (below is { } low)
                return Damaged($"its Format is {low.ToString(CultureInfo.InvariantCulture)}, not 1");
            if (NullMember(root) is { } nullReason)
                return Damaged(nullReason);
        }

        SeenRecordsDocument? parsed;
        try
        {
            parsed = JsonSerializer.Deserialize(bytes, SeenStateJsonContext.Default.SeenRecordsDocument);
        }
        catch (JsonException ex)
        {
            return Damaged($"it doesn't follow format 1 at {ex.Path ?? "$"}");
        }
        if (parsed is null)
            return Damaged("it is not a JSON object");
        if (parsed.Vault is null)
            return Damaged("it has no Vault");
        if (parsed.Records is null)
            return Damaged("it has no Records");
        if (!VaultIdText().IsMatch(parsed.Vault))
            return Damaged("its Vault is not a vault id");
        if (parsed.Vault != vaultPrefix)
            return Damaged($"it names another vault ({parsed.Vault})");
        Dictionary<string, RecordFloor> floors = new(StringComparer.Ordinal);
        foreach (var (file, json) in parsed.Records)
        {
            if (!RecordFileName().IsMatch(file))
                return Damaged("a key is not a record file name");
            if (json.Write is null)
                return Damaged("it has no Write");
            if (json.Version is null)
                return Damaged("it has no Version");
            var write = ParseStamp(json.Write);
            if (write is null)
                return Damaged($"record {file}'s Write is not a stamp");
            var version = ParseStamp(json.Version);
            if (version is null)
                return Damaged($"record {file}'s Version is not a stamp");
            Stamp? burn = null;
            if (json.Burn is not null && (burn = ParseStamp(json.Burn)) is null)
                return Damaged($"record {file}'s Burn is not a stamp");
            List<FloorEntry> discarded = [];
            foreach (var entry in json.Discarded ?? [])
            {
                if (ParseStamp(entry.Stamp) is not { } stamp)
                    return Damaged($"record {file}'s Discarded is not a stamp");
                discarded.Add(new FloorEntry(stamp, entry.Burned == true));
            }
            List<Stamp> retired = [];
            foreach (var text in json.Retired ?? [])
            {
                if (ParseStamp(text) is not { } stamp)
                    return Damaged($"record {file}'s Retired is not a stamp");
                retired.Add(stamp);
            }
            var all = discarded.Select(e => e.Stamp).Concat(retired).ToList();
            if (all.Distinct().Count() != all.Count)
                return Damaged($"record {file} lists a stamp twice");
            floors[file] = new RecordFloor(write, version, json.Deleted == true, burn,
                [.. discarded.OrderBy(e => e.Stamp)], [.. retired.Order()]);
        }
        return (SeenFileState.Present, floors, null);

        static (SeenFileState, IReadOnlyDictionary<string, RecordFloor>?, string?) Damaged(string reason) => (SeenFileState.Damaged, null, reason);
    }

    private static bool AboveOne(JsonElement number)
    {
        if (number.TryGetDecimal(out var d))
            return d > 1;
        return double.TryParse(number.GetRawText(), NumberStyles.Float, CultureInfo.InvariantCulture, out var x) && x > 1;
    }

    /// <summary>MiMo r6 M-1: an explicit <c>null</c> anywhere the writer writes a value (the strict parse would read it as absent).</summary>
    private static string? NullMember(JsonElement root)
    {
        foreach (var member in root.EnumerateObject())
        {
            if (member.Value.ValueKind == JsonValueKind.Null)
                return $"it has a null {member.Name}";
            if (member.Name != "Records" || member.Value.ValueKind != JsonValueKind.Object)
                continue;
            foreach (var record in member.Value.EnumerateObject())
            {
                if (record.Value.ValueKind == JsonValueKind.Null)
                    return $"record {record.Name}'s floor is null";
                if (record.Value.ValueKind != JsonValueKind.Object)
                    continue;
                foreach (var field in record.Value.EnumerateObject())
                {
                    if (field.Value.ValueKind == JsonValueKind.Null)
                        return $"record {record.Name}'s {field.Name} is null";
                    if (field.Value.ValueKind != JsonValueKind.Array)
                        continue;
                    foreach (var item in field.Value.EnumerateArray())
                    {
                        if (item.ValueKind == JsonValueKind.Null)
                            return $"record {record.Name}'s {field.Name} is null";
                        if (item.ValueKind != JsonValueKind.Object)
                            continue;
                        foreach (var inner in item.EnumerateObject())
                            if (inner.Value.ValueKind == JsonValueKind.Null)
                                return $"record {record.Name}'s {inner.Name} is null";
                    }
                }
            }
        }
        return null;
    }

    // ---------------------------------------------------------------- seen-keyring

    /// <summary>
    /// Reads <c>seen-keyring</c>: Missing, Unreadable, Newer (first byte above
    /// <see cref="KeyringFormat.KeyringFormatVersion"/>), Damaged (the codec refuses it, or another vault's), or Present.
    /// </summary>
    public (SeenFileState State, Keyring.Keyring? Keyring) ReadKeyring(byte[] vaultId)
    {
        var (state, keyring, _) = ReadKeyringAndBytes(vaultId);
        return (state, keyring);
    }

    private (SeenFileState State, Keyring.Keyring? Keyring, byte[]? Bytes) ReadKeyringAndBytes(byte[] vaultId)
    {
        var path = KeyringPath(vaultId);
        var (state, bytes) = ReadFile(path);
        if (state != SeenFileState.Present)
            return (state, null, null);
        if (bytes!.Length > 0 && bytes[0] > KeyringFormat.KeyringFormatVersion)
        {
            WarnOnce(path, NewerText(path));
            return (SeenFileState.Newer, null, bytes);
        }
        string reason;
        try
        {
            var keyring = KeyringCodec.Decode(bytes);
            if (keyring.VaultId.AsSpan().SequenceEqual(vaultId))
            {
                _warnedFor.Remove(path);
                return (SeenFileState.Present, keyring, bytes);
            }
            reason = "it holds another vault's keyring";
        }
        catch (TswapException ex)
        {
            reason = $"it isn't a keyring this tswap reads ({ex.Message})";
        }
        WarnOnce(path, $"Warning: {path} can't be read ({reason}); this machine starts tracking the keyring's slots again from now.");
        return (SeenFileState.Damaged, null, bytes);
    }

    /// <summary>True when <paramref name="seen"/> and <paramref name="folder"/> share format version and k (I-7).</summary>
    public static bool SameHeader(Keyring.Keyring seen, Keyring.Keyring folder) =>
        seen.FormatVersion == folder.FormatVersion && seen.K == folder.K;

    /// <summary>
    /// Adds <paramref name="add"/> to the file on disk (a union by slot id; a slot already there is kept as it is), as
    /// the folder keyring's header when there is no usable file. Writes nothing when the re-read is unreadable or newer,
    /// when the file's format version or k differs from <paramref name="folder"/>'s, or when the bytes don't change.
    /// </summary>
    public void SaveKeyring(Keyring.Keyring folder, IReadOnlyList<Slot> add, bool atSave = false)
    {
        var path = KeyringPath(folder.VaultId);
        SeenFileState state;
        Keyring.Keyring? seen;
        byte[]? current;
        try
        {
            (state, seen, current) = ReadKeyringAndBytes(folder.VaultId);
        }
        catch (TswapException ex) when (atSave)
        {
            WriteFailed(path, ex.Message);
            return;
        }
        if (state is SeenFileState.Unreadable or SeenFileState.Newer)
            return;
        if (seen is not null && !SameHeader(seen, folder))
            return;
        if (seen is null && add.Count == 0)
            return;
        var slots = (seen?.Slots ?? []).ToList();
        foreach (var slot in add)
            if (!slots.Any(s => s.SlotId.AsSpan().SequenceEqual(slot.SlotId)))
                slots.Add(slot);
        var next = (seen ?? folder) with { Slots = slots };
        var bytes = KeyringCodec.Encode(next);
        if (current is not null && current.AsSpan().SequenceEqual(bytes))
            return;
        WriteFile(path, bytes);
    }

    // ---------------------------------------------------------------- shared

    private (SeenFileState State, byte[]? Bytes) ReadFile(string path)
    {
        try
        {
            return (SeenFileState.Present, (Read ?? owner.ReadAllBytes)(path));
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            _warnedFor.Remove(path);
            return (SeenFileState.Missing, null);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            WarnOnce(path, $"Warning: {path} can't be read now ({ex.Message}); rollback detection skips this command.");
            return (SeenFileState.Unreadable, null);
        }
    }

    private void WriteFile(string path, byte[] bytes)
    {
        try
        {
            if (Write is { } write)
                write(path, bytes);
            else
                owner.WriteAtomic(path, bytes, keepMode: false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            WriteFailed(path, ex.Message);
        }
    }

    /// <summary>
    /// The write-failure warning: once per store (the first failure, whichever file); in the CLI that is once per command.
    /// </summary>
    public void WriteFailed(string path, string message)
    {
        if (_writeFailureWarned)
            return;
        _writeFailureWarned = true;
        Warnings?.WriteLine($"Warning: {path} can't be written ({message}); rollback detection goes on from what was saved before.");
    }

    /// <summary>A file-level warning: printed again only when the file's state (its text) changes.</summary>
    internal void WarnOnce(string key, string text)
    {
        if (_warnedFor.TryGetValue(key, out var last) && last == text)
            return;
        _warnedFor[key] = text;
        Warnings?.WriteLine(text);
    }

    private static string NewerText(string path) => $"Warning: {path} was written by a newer tswap; this one doesn't use or change it.";
}
