using TswapCore.Fields;
using TswapCore.Keyring;

namespace TswapTests;

/// <summary>
/// What v0.3.2 does to a record's extensions (no 0x0101 or 0x0103 code: it keeps both byte for byte and merges them by
/// the whole-list rule), for mixed-version tests. Fingerprint sets follow this build's join rule (JoinGroup, T54),
/// where v0.3.2 conflicted on unequal sets of one variant-set version. T60 and T61 cite it.
/// </summary>
internal static class Older032
{
    /// <summary>
    /// A new value version as v0.3.2's RecordWrites.NewVersion writes it: RecordVaultStore.NextRecord's version, burns
    /// and previous value, with the extensions FieldEdits.ForWrite(state?.Extensions ?? [], live ? null : version, …)
    /// gives (a live record's list unchanged; a new life a fresh Fields, the rest kept). Write = version.
    /// </summary>
    internal static SecretRecord ValueWrite(SecretRecord? state, byte[] recordId, string name, byte[] value, Stamp version,
        DateTime created)
    {
        var live = state is { Type: not RecordType.Tombstone };
        var previous = live ? new PreviousValue(state!.Version, state.Value, state.Fingerprints) : null;
        IReadOnlyDictionary<Stamp, byte[]>? sealedPrevious = live && state!.Sealed is { } sections
            && sections.TryGetValue(state.Version, out var previousSection)
                ? new Dictionary<Stamp, byte[]> { [state.Version] = previousSection }
                : null;
        var createdMs = live ? state!.CreatedMs : new DateTimeOffset(DateTime.SpecifyKind(created, DateTimeKind.Utc)).ToUnixTimeMilliseconds();
        return RecordMerge.Normalize(new SecretRecord(recordId, version, RecordType.Value, version, name, createdMs, value,
            [.. state?.Burns ?? []], previous)
        {
            Extensions = FieldEdits.ForWrite(state?.Extensions ?? [], live ? null : version, null, null, null, name),
            Sealed = sealedPrevious,
        });
    }

    /// <summary>A burn of the current version (extensions unchanged). Write = burn.</summary>
    internal static SecretRecord Burn(SecretRecord state, Stamp burn, string? reason) =>
        RecordMerge.Normalize(state with { Write = burn, Burns = [.. state.Burns, new BurnEntry(state.Version, burn, reason)] });

    /// <summary>A delete: a tombstone that drops only Fields (FieldsCodec.With(extensions, null)), keeping 0x0101 and 0x0103.</summary>
    internal static SecretRecord Delete(SecretRecord state, Stamp version) => RecordMerge.Normalize(state with
    {
        Write = version, Type = RecordType.Tombstone, Version = version, Value = [], Previous = null, Fingerprints = null,
        Sealed = null, UnsealedDiscards = null, Extensions = FieldsCodec.With(state.Extensions, null),
    });

    /// <summary>v0.3.2's merge: RecordMerge.MergeAll(inputs, LineageRule.WholeList), and the metadata path likewise.</summary>
    internal static SecretRecord MergeAll(IReadOnlyList<SecretRecord> inputs) => RecordMerge.MergeAll(inputs, LineageRule.WholeList);

    internal static (RecordMetadata Metadata, IReadOnlyDictionary<Stamp, byte[]> Sealed) MergeAllMetadata(
        IReadOnlyList<(RecordMetadata Metadata, IReadOnlyDictionary<Stamp, byte[]> Sealed)> inputs) =>
        RecordMerge.MergeAllMetadata(inputs, LineageRule.WholeList);

    /// <summary>
    /// Writes record as format 3 (SecretRecordCodec.Encode(record, vaultKey, 3)) to machine's records folder, as the
    /// main file or, with conflictSuffix, as "&lt;hash&gt;&lt;conflictSuffix&gt;".
    /// </summary>
    internal static void Plant(FleetMachine machine, byte[] vaultKey, SecretRecord record, string? conflictSuffix = null) =>
        File.WriteAllBytes(Path.Combine(machine.RecordsDir, FilenameHasher.ToFilename(record.RecordId) + (conflictSuffix ?? "")),
            SecretRecordCodec.Encode(record, vaultKey, 3));
}
