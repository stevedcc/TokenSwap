namespace TswapCore.Keyring;

/// <summary>Brief T61 (#197): one value a merge set aside, as this machine saw it: its version stamp and whether it was burned.</summary>
public sealed record FloorEntry(Stamp Stamp, bool Burned);

/// <summary>
/// Brief T61 (#197), design §2.3: what this machine saw of one record, the floor. <see cref="Discarded"/> and
/// <see cref="Retired"/> never share a stamp; both are ascending by stamp.
/// </summary>
public sealed record RecordFloor(Stamp Write, Stamp Version, bool Deleted, Stamp? Burn,
    IReadOnlyList<FloorEntry> Discarded, IReadOnlyList<Stamp> Retired);

/// <summary>
/// Brief T61: one record's merged state (main file and usable copies) as one operation authenticated it: what R1 and R4
/// check. <see cref="LineageUnknown"/>: the record has a newer-format lineage, so R4 is skipped and the floor's
/// <c>Discarded</c> and <c>Retired</c> are left as they are.
/// </summary>
public sealed record SeenRecord(string Name, Stamp Write, Stamp Version, bool Deleted, Stamp? Burn,
    IReadOnlyList<FloorEntry> Entries, IReadOnlySet<Stamp> Retired, bool LineageUnknown = false);

/// <summary>
/// Brief T61 (round 8 model 1): the entries and retirements held in a record's authenticated files, the only thing the
/// floor's <c>Discarded</c> and <c>Retired</c> may rise from (never a fold's in-memory result).
/// </summary>
public sealed record PersistedLineage(IReadOnlyList<FloorEntry> Entries, IReadOnlySet<Stamp> Retired, bool LineageUnknown = false)
{
    /// <summary>Nothing persisted.</summary>
    public static PersistedLineage Empty { get; } = new([], new HashSet<Stamp>());

    /// <summary>The union over <paramref name="files"/>: entries by stamp with <c>Burned</c> OR-ed, retirements a union.</summary>
    public static PersistedLineage Of(IEnumerable<RecordMetadata> files) => Of(files.Select(f => f.Extensions));

    /// <summary>As <see cref="Of(IEnumerable{RecordMetadata})"/>, for decoded records.</summary>
    public static PersistedLineage Of(IEnumerable<SecretRecord> files) => Of(files.Select(f => f.Extensions));

    private static PersistedLineage Of(IEnumerable<IReadOnlyList<RecordExtension>> lists)
    {
        Dictionary<Stamp, bool> entries = [];
        HashSet<Stamp> retired = [];
        var unknown = false;
        foreach (var list in lists)
        {
            var read = ValueLineageCodec.Read(list);
            unknown |= read.NewerFormat;
            if (read.Lineage is not { } lineage)
                continue;
            foreach (var entry in lineage.Discarded)
                entries[entry.Version] = entries.GetValueOrDefault(entry.Version) | entry.Burn is not null;
            retired.UnionWith(lineage.Retired);
        }
        return new([.. entries.Select(e => new FloorEntry(e.Key, e.Value)).OrderBy(e => e.Stamp)], retired, unknown);
    }

    /// <summary>The union of two persisted lineages (a written state and the copies decoded with it).</summary>
    public PersistedLineage Union(PersistedLineage other)
    {
        Dictionary<Stamp, bool> entries = [];
        foreach (var entry in Entries.Concat(other.Entries))
            entries[entry.Stamp] = entries.GetValueOrDefault(entry.Stamp) | entry.Burned;
        return new([.. entries.Select(e => new FloorEntry(e.Key, e.Value)).OrderBy(e => e.Stamp)],
            Retired.Union(other.Retired).ToHashSet(), LineageUnknown || other.LineageUnknown);
    }
}

/// <summary>Brief T61: R1 (<see cref="Older"/>) and R2 (<see cref="Missing"/>).</summary>
public enum Rollback { None, Older, Missing }

/// <summary>Brief T61: what <see cref="SeenFloor.Check"/> found.</summary>
public sealed record FloorCheck(Rollback Rollback, IReadOnlyList<FloorEntry> EntriesGone, IReadOnlyList<FloorEntry> BurnsGone,
    IReadOnlyList<FloorEntry> RetiredBack)
{
    /// <summary>Any finding at all.</summary>
    public bool Flagged => Rollback != Rollback.None || EntriesGone.Count > 0 || BurnsGone.Count > 0 || RetiredBack.Count > 0;
}

/// <summary>Brief T61 (#197), design §2.4: the rollback rules as pure functions.</summary>
public static class SeenFloor
{
    /// <summary>
    /// The state R1 and R4 check: <c>Deleted</c> for a tombstone, <c>Burn</c> the earliest burn of the record's own
    /// version (null for a tombstone), the entries and retirements of its lineage.
    /// </summary>
    public static SeenRecord Observe(RecordMetadata merged)
    {
        ArgumentNullException.ThrowIfNull(merged);
        return Observe(merged.Name, merged.Write, merged.Version, merged.Type, merged.Burns, merged.Extensions);
    }

    /// <summary>As <see cref="Observe(RecordMetadata)"/>, for a decoded record.</summary>
    public static SeenRecord Observe(SecretRecord merged)
    {
        ArgumentNullException.ThrowIfNull(merged);
        return Observe(merged.Name, merged.Write, merged.Version, merged.Type, merged.Burns, merged.Extensions);
    }

    private static SeenRecord Observe(string name, Stamp write, Stamp version, RecordType type, IReadOnlyList<BurnEntry> burns,
        IReadOnlyList<RecordExtension> extensions)
    {
        var deleted = type == RecordType.Tombstone;
        var burn = deleted ? null : burns.Where(b => b.Version.Equals(version)).Select(b => b.Burn).Min();
        var read = ValueLineageCodec.Read(extensions);
        var entries = read.Lineage?.Discarded.Select(e => new FloorEntry(e.Version, e.Burn is not null)).OrderBy(e => e.Stamp).ToList() ?? [];
        var retired = read.Lineage?.Retired.ToHashSet() ?? [];
        return new SeenRecord(name, write, version, deleted, burn, entries, retired, read.NewerFormat);
    }

    /// <summary>
    /// R1 (<see cref="Rollback.Older"/>), R2 (<see cref="Rollback.Missing"/>, <paramref name="merged"/> null: no file at
    /// all) and R4 against <paramref name="floor"/> (null: nothing seen, nothing checked).
    /// </summary>
    public static FloorCheck Check(RecordFloor? floor, SeenRecord? merged)
    {
        if (floor is null)
            return new FloorCheck(Rollback.None, [], [], []);
        if (merged is null)
            return new FloorCheck(Rollback.Missing, [], [], []);
        var older = merged.Write.CompareTo(floor.Write) < 0
            || merged.Version.CompareTo(floor.Version) < 0
            || (merged.Version.Equals(floor.Version) && floor.Burn is not null && merged.Burn is null);
        if (merged.LineageUnknown)
            return new FloorCheck(older ? Rollback.Older : Rollback.None, [], [], []);
        var held = merged.Entries.ToDictionary(e => e.Stamp, e => e.Burned);
        var retired = floor.Retired.ToHashSet();
        List<FloorEntry> gone = [.. floor.Discarded.Where(e => !held.ContainsKey(e.Stamp) && !merged.Retired.Contains(e.Stamp))];
        List<FloorEntry> burnsGone = [.. floor.Discarded.Where(e => e.Burned && held.TryGetValue(e.Stamp, out var burned) && !burned)];
        List<FloorEntry> back = [.. merged.Entries.Where(e => retired.Contains(e.Stamp))];
        return new FloorCheck(older ? Rollback.Older : Rollback.None, gone, burnsGone, back);
    }

    /// <summary>
    /// The floor after an operation authenticated <paramref name="merged"/>: <c>Write</c> the larger, the
    /// (version, deleted, burn) pair from the larger version (the earlier burn at equal versions), <c>Retired</c> a
    /// union never shrunk, <c>Discarded</c> the union with what <paramref name="persisted"/> holds, minus the retired.
    /// </summary>
    public static RecordFloor Raise(RecordFloor? floor, SeenRecord merged, PersistedLineage persisted)
    {
        ArgumentNullException.ThrowIfNull(merged);
        ArgumentNullException.ThrowIfNull(persisted);
        var write = floor is null ? merged.Write : Stamp.Max(floor.Write, merged.Write);
        Stamp version;
        bool deleted;
        Stamp? burn;
        if (floor is null || merged.Version.CompareTo(floor.Version) > 0)
            (version, deleted, burn) = (merged.Version, merged.Deleted, merged.Burn);
        else if (merged.Version.Equals(floor.Version))
            (version, deleted, burn) = (floor.Version, floor.Deleted, Earlier(floor.Burn, merged.Burn));
        else
            (version, deleted, burn) = (floor.Version, floor.Deleted, floor.Burn);

        if (merged.LineageUnknown || persisted.LineageUnknown)
            return new RecordFloor(write, version, deleted, burn, floor?.Discarded ?? [], floor?.Retired ?? []);
        var retired = (floor?.Retired ?? []).Concat(persisted.Retired).ToHashSet();
        Dictionary<Stamp, bool> discarded = [];
        foreach (var entry in (floor?.Discarded ?? []).Concat(persisted.Entries))
            discarded[entry.Stamp] = discarded.GetValueOrDefault(entry.Stamp) | entry.Burned;
        return new RecordFloor(write, version, deleted, burn,
            [.. discarded.Where(e => !retired.Contains(e.Key)).Select(e => new FloorEntry(e.Key, e.Value)).OrderBy(e => e.Stamp)],
            [.. retired.Order()]);
    }

    /// <summary>
    /// R-17: the floor that accepts <paramref name="current"/> as it is (an R1 or R4 record; an R2 record has no current
    /// state, and accepting it removes its floor instead). <c>Discarded</c> becomes the persisted entries, and the
    /// retired stamps that are entries again leave <c>Retired</c>.
    /// </summary>
    public static RecordFloor Accept(RecordFloor? floor, SeenRecord current, PersistedLineage persisted)
    {
        ArgumentNullException.ThrowIfNull(current);
        ArgumentNullException.ThrowIfNull(persisted);
        if (current.LineageUnknown || persisted.LineageUnknown)
            return new RecordFloor(current.Write, current.Version, current.Deleted, current.Burn, floor?.Discarded ?? [], floor?.Retired ?? []);
        var entries = persisted.Entries.Select(e => e.Stamp).ToHashSet();
        return new RecordFloor(current.Write, current.Version, current.Deleted, current.Burn,
            [.. persisted.Entries.OrderBy(e => e.Stamp)],
            [.. (floor?.Retired ?? []).Concat(persisted.Retired).Where(s => !entries.Contains(s)).Distinct().Order()]);
    }

    private static Stamp? Earlier(Stamp? a, Stamp? b) => a is null ? b : b is null ? a : a.CompareTo(b) <= 0 ? a : b;

    /// <summary>R-16: <c>'sudo tswap &lt;command&gt;'</c>, or on Windows <c>'tswap &lt;command&gt;' (from an elevated command prompt)</c>.</summary>
    public static string Sudo(string command, bool windows) =>
        windows ? $"'tswap {command}' (from an elevated command prompt)" : $"'sudo tswap {command}'";

    // ---------------------------------------------------------------- texts (Task 2)

    /// <summary>A time as every T61 text prints it: <c>yyyy-MM-ddTHH:mm:ssZ</c>, or <c>far future</c> for a clamped stamp.</summary>
    public static string Time(Stamp stamp)
    {
        var date = Hlc.ToDisplayDate(stamp.Hlc.PhysicalMs);
        return date == DateTime.MaxValue ? "far future" : date.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture);
    }

    /// <summary>A stamp's machine: the first 8 hex of its origin.</summary>
    public static string Machine(Stamp stamp) => Convert.ToHexStringLower(stamp.Origin)[..8];

    /// <summary>R-3: the short file form, <c>3f2a…c9</c>.</summary>
    public static string ShortFile(string fileName) => $"{fileName[..4]}…{fileName[^2..]}";

    private static string Shown(string name) => Validation.Printable(name);

    /// <summary>R1's warning (one line).</summary>
    public static string OlderWarning(string fileName, RecordFloor floor, SeenRecord merged) =>
        OlderWarning(fileName, floor, merged, OperatingSystem.IsWindows());

    /// <inheritdoc cref="OlderWarning(string, RecordFloor, SeenRecord)"/>
    public static string OlderWarning(string fileName, RecordFloor floor, SeenRecord merged, bool windows)
    {
        ArgumentNullException.ThrowIfNull(floor);
        ArgumentNullException.ThrowIfNull(merged);
        var name = Shown(merged.Name);
        return $"⚠ Record {ShortFile(fileName)} (secret '{name}') is older than the copy this machine saw on {Time(floor.Write)}: " +
            $"{OlderState(floor, merged)}. A sync restore, a backup you restored, a stale copy or someone with access to the vault folder " +
            "replaced it. If a sync is in progress, wait for it to finish and run again. Changes to it are refused until it is repaired: " +
            $"{Sudo("vault merge <a newer copy>", windows)}, or keep this version with {Sudo($"vault accept-rollback {name}", windows)}.";
    }

    /// <summary>R1's <c>&lt;state&gt;</c>: the first of Task 2's rows that applies.</summary>
    public static string OlderState(RecordFloor floor, SeenRecord merged)
    {
        var olderVersion = merged.Version.CompareTo(floor.Version) < 0;
        if (olderVersion && floor.Deleted && !merged.Deleted)
            return $"then its version was from machine {Machine(floor.Version)} at {Time(floor.Version)} and it was deleted; now it holds a value " +
                $"from machine {Machine(merged.Version)} at {Time(merged.Version)}";
        if (olderVersion && !floor.Deleted && !merged.Deleted)
            return $"then its value was from machine {Machine(floor.Version)} at {Time(floor.Version)}; now it holds an older value from machine " +
                $"{Machine(merged.Version)} at {Time(merged.Version)}";
        if (olderVersion && merged.Deleted)
            return $"then its version was from machine {Machine(floor.Version)} at {Time(floor.Version)}; now it holds an older delete from machine " +
                $"{Machine(merged.Version)} at {Time(merged.Version)}";
        if (merged.Version.Equals(floor.Version) && floor.Burn is { } burn && merged.Burn is null)
            return $"it was burned on {Time(burn)}; now the burn is gone";
        return $"a change made at {Time(floor.Write)} by machine {Machine(floor.Write)} is missing";
    }

    /// <summary>R2's warning (one line): the full 64-hex file name (R-3).</summary>
    public static string MissingWarning(string fileName, RecordFloor floor) => MissingWarning(fileName, floor, OperatingSystem.IsWindows());

    /// <inheritdoc cref="MissingWarning(string, RecordFloor)"/>
    public static string MissingWarning(string fileName, RecordFloor floor, bool windows)
    {
        ArgumentNullException.ThrowIfNull(floor);
        var gone = floor.Deleted ? "(it recorded a delete; without it a stale copy can bring the secret back)" : "(its secret is gone)";
        return $"⚠ Record {fileName}, which this machine saw on {Time(floor.Write)}, is missing from the vault folder {gone}. A sync restore, " +
            "a backup you restored, a stale copy or someone with access to the vault folder removed it. If a sync is in progress, wait for it " +
            $"to finish and run again. Changes to it are refused until it is repaired: {Sudo("vault merge <a newer copy>", windows)}, or accept " +
            $"that it is gone with {Sudo($"vault accept-rollback --file {fileName}", windows)} (or --all).";
    }

    /// <summary>
    /// R-4's summary for two or more R1/R2 records in one all-metadata load: items in ordinal file order, <c>'name'</c> for
    /// R1 and <c>&lt;64 hex&gt; (missing)</c> for R2, up to 5, then <c>and &lt;k&gt; more</c>.
    /// </summary>
    public static string Summary(IReadOnlyList<(string FileName, string? Name)> flagged, bool windows)
    {
        ArgumentNullException.ThrowIfNull(flagged);
        var items = flagged.OrderBy(f => f.FileName, StringComparer.Ordinal)
            .Select(f => f.Name is { } name ? $"'{Shown(name)}'" : $"{f.FileName} (missing)").ToList();
        var shown = string.Join(", ", items.Take(5)) + (items.Count > 5 ? $" and {items.Count - 5} more" : "");
        return $"⚠ {items.Count} records are older than this machine saw: {shown}. Changes to them are refused until they are repaired: " +
            $"{Sudo("vault merge <a newer copy>", windows)}, or keep them as they are with {Sudo("vault accept-rollback NAME…", windows)} " +
            "(--file <hash> for a missing record, --all for every one).";
    }

    /// <summary>R4's lines, one per finding: entries gone, burns gone, retired values back.</summary>
    public static IEnumerable<string> R4Lines(string name, FloorCheck check, bool windows)
    {
        ArgumentNullException.ThrowIfNull(check);
        var shown = Shown(name);
        foreach (var entry in check.EntriesGone)
            yield return $"⚠ {shown}: a value a merge had set aside (machine {Machine(entry.Stamp)}, {Time(entry.Stamp)}) is gone from its record; " +
                $"an older tswap's merge or a rolled-back file dropped it. To stop this warning: {Sudo($"vault accept-rollback {shown}", windows)}.";
        foreach (var entry in check.BurnsGone)
            yield return $"⚠ {shown}: the value machine {Machine(entry.Stamp)} wrote at {Time(entry.Stamp)} (set aside by a merge) was burned when " +
                $"this machine last saw it; its burn is gone. It is still compromised. To stop this warning: {Sudo($"vault accept-rollback {shown}", windows)}.";
        foreach (var entry in check.RetiredBack)
            yield return $"⚠ {shown}: the value machine {Machine(entry.Stamp)} wrote at {Time(entry.Stamp)} was dropped on purpose (here or on another " +
                "machine), but an older tswap's merge, a rolled-back file, or 64 later drops on this secret brought it back. Drop it again with " +
                $"{Sudo($"conflicts --clear {shown}", windows)}.";
    }

    /// <summary>The cap order sentence (Appendix A), word for word.</summary>
    public static string CapOrderSentence(string name, bool windows)
    {
        var shown = Shown(name);
        return $"Because it also holds as many set-aside values as a record can store, repair it in this order: {Sudo($"vault accept-rollback {shown}", windows)}, " +
            $"then {Sudo($"conflicts --clear {shown}", windows)}, then {Sudo("vault merge <a newer copy>", windows)} if one exists.";
    }

    /// <summary>Task 2's refusal of a change to a flagged record (Commit, the save-time check, Restore and the T60 methods).</summary>
    public static string Refusal(string name, Rollback rollback, bool delete, bool atCap, bool windows)
    {
        var shown = Shown(name);
        var text = rollback == Rollback.Missing
            ? $"Refused: the record of '{shown}' is missing from the vault folder, though this machine saw it (see the warning above), so writing it " +
              $"could undo a change made elsewhere, such as a delete or a burn. Repair it first: {Sudo("vault merge <a newer copy>", windows)}, or " +
              $"{Sudo($"vault accept-rollback {shown}", windows)} to accept that it is gone."
            : $"Refused: the record of '{shown}' is older than the copy this machine saw (see the warning above), so changing it could undo a change " +
              $"made elsewhere, such as a delete or a burn. Repair it first: {Sudo("vault merge <a newer copy>", windows)}, or " +
              $"{Sudo($"vault accept-rollback {shown}", windows)} to keep this version.";
        if (delete)
            text += rollback == Rollback.Missing
                ? $" It is already gone from the vault folder: accept that with {Sudo($"vault accept-rollback {shown}", windows)}; there is nothing to delete."
                : windows
                    ? $" To delete it anyway, accept its current state first: 'tswap vault accept-rollback {shown}', then 'tswap delete {shown}' (from an elevated command prompt)."
                    : $" To delete it anyway, accept its current state first: 'sudo tswap vault accept-rollback {shown} && sudo tswap delete {shown}'.";
        if (atCap)
            text += " " + CapOrderSentence(name, windows);
        return text + " Nothing was written.";
    }

    /// <summary>The reindex refusal for <c>Older</c> records.</summary>
    public static string ReindexRefusal(IReadOnlyList<string> files, bool windows) =>
        $"Refusing to reindex: {files.Count} record(s) are older than this machine saw ({string.Join(", ", files)}). Repair each first: " +
        $"{Sudo("vault merge <a newer copy>", windows)}, or keep its current state with {Sudo("vault accept-rollback --file <file>", windows)}. " +
        "Nothing was written.";

    /// <summary>The newer-lineage warning (I-8).</summary>
    public static string NewerLineageWarning(string fileName, string name) =>
        $"Warning: record {fileName} ('{Shown(name)}') carries value lineage written by a newer tswap; this one can't tell whether a value a " +
        "merge set aside is missing from it.";

    /// <summary>R-7's upgrade notice.</summary>
    public const string Notice =
        "Notice: this machine starts tracking record versions for this vault now; a record that was rolled back before now can't be detected.";
}
