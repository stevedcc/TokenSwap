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
}
