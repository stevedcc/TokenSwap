using System.Security.Cryptography;
using System.Text;
using TswapCore.Fields;
using TswapCore.Keyring;

namespace TswapCore;

/// <summary>
/// Brief T16-S2b: the vault as the write commands see it, decrypting no value they don't use. Each
/// name is opened once (<see cref="RecordVaultStore.OpenForWrite"/>: that record only, from its
/// metadata on format 3); operations are staged and written together by <see cref="Commit"/>,
/// which applies <see cref="RecordVaultStore.SaveSecrets"/>' rules record by record. The answers
/// and exception texts are <see cref="SecretsDb"/>'s.
/// <para>
/// <b>Unreadable records, one rule.</b> <see cref="Find"/> returns null for them, as
/// <see cref="SecretsDb"/> does; <see cref="ThrowIfUnreadable"/> and <see cref="Restore"/> throw
/// <see cref="SecretsDb.UnreadableRecordText"/> naming the file at once; <see cref="SetValue"/>,
/// <see cref="Burn"/> and <see cref="Delete"/> stage nothing for them and <see cref="Commit"/>
/// throws the first in ordinal name order before any write, as <see cref="RecordVaultStore.SaveSecrets"/>
/// throws while building its writes. Such a record is never skipped as absent or overwritten.
/// </para>
/// <para>
/// The writer holds a reference to the vault key (no copy). <see cref="Dispose"/> zeroes the opened
/// entries (held sections, a decoded record's values) and the values staged.
/// </para>
/// </summary>
/// <summary>Brief T61 (#197): which lines a refusal of a change to a rolled-back record adds.</summary>
internal enum RefusedWrite { Value, Fields, Delete, Lineage, Restore }

public sealed class VaultWriter : IDisposable
{
    /// <summary>One opened record: its entry (null: no file), or the hashed file of a record that can't be read.</summary>
    private sealed record Opened(SecretEntry? Entry, string? UnreadableFile);

    private readonly RecordVaultStore _store;
    private readonly RecordVaultStore.WriteSession _session;
    private readonly Dictionary<string, Opened> _opened = new(StringComparer.Ordinal);
    private readonly Dictionary<string, PendingWrite> _staged = new(StringComparer.Ordinal);
    private readonly SortedDictionary<string, string> _unreadableStaged = new(StringComparer.Ordinal);
    private readonly SortedDictionary<string, (Rollback Rollback, RefusedWrite Write)> _rolledBackStaged = new(StringComparer.Ordinal);
    private readonly List<byte[]> _values = [];
    private bool _committed;
    private bool _disposed;

    /// <param name="warnings">Where this command's findings about its records go (stderr in the CLI).</param>
    public VaultWriter(RecordVaultStore store, byte[] vaultKey, TextWriter? warnings)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(vaultKey);
        _store = store;
        _session = store.BeginWrite(vaultKey, warnings);
    }

    /// <summary>
    /// The secret <paramref name="name"/> from its record's metadata, or null when there is none (no
    /// record, a tombstone, or a record that can't be read: <see cref="ThrowIfUnreadable"/> tells
    /// those apart). Decrypts no value, except a format 2 record's, which can only be read whole.
    /// </summary>
    public SecretInfo? Find(string name)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return Open(name).Entry?.Info;
    }

    /// <summary>
    /// Brief T58 (#374): the current value's bytes of <paramref name="name"/> (one value section, the read <c>get</c> uses),
    /// so <c>rotate</c> can refuse a TOTP seed; null when there is no live secret or that section can't be decrypted. The
    /// caller zeroes the bytes.
    /// </summary>
    public byte[]? ReadCurrentValue(string name)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (Open(name).Entry is not { Info: not null } entry)
            return null;
        try
        {
            return entry.DecryptValue(previous: false);
        }
        catch (UnreadableRecordException)
        {
            return null;
        }
    }

    /// <summary><see cref="SecretsDb.ThrowIfUnreadable"/>: throws, naming the file, when <paramref name="name"/>'s record can't be read.</summary>
    public void ThrowIfUnreadable(string name)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (Open(name).UnreadableFile is { } file)
            throw new TswapException(SecretsDb.UnreadableRecordText(name, file));
    }

    /// <summary>
    /// Stages <paramref name="value"/> for <paramref name="name"/>: a new version when there is no
    /// live record, when <paramref name="always"/> (<c>rotate</c>, <c>ingest --rotate</c>), or
    /// when the value differs from the current one (<c>add</c>, decided at <see cref="Commit"/> from
    /// the stored fingerprints where they can tell). <paramref name="created"/> is used only when
    /// there is no live record; an imported burn is kept on the new version with its own time.
    /// Issue #311: <paramref name="fields"/> (made by <paramref name="who"/>) are written in the same
    /// record write; when the value is the same they are still written, as a metadata-only field write.
    /// A write with fields is written in format 3. With <paramref name="checkFieldCaps"/> false (<c>import</c>, final
    /// review I2 ruling) the fields' caps are not checked, as a merge doesn't check them.
    /// </summary>
    public void SetValue(string name, string value, DateTime created, bool always = false,
        DateTime? importedBurnAt = null, string? importedBurnReason = null, IReadOnlyList<FieldEdit>? fields = null, FieldWho? who = null,
        bool checkFieldCaps = true)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (fields is { Count: > 0 })
            ArgumentNullException.ThrowIfNull(who);
        if (Stageable(name, RefusedWrite.Value) is not { } opened)
            return;
        var bytes = Encoding.UTF8.GetBytes(value);
        _values.Add(bytes);
        Stage(new ValueWrite(name, opened.Entry, bytes, always, Restored: false, created, importedBurnAt, importedBurnReason, fields, who,
            checkFieldCaps));
    }

    /// <summary>
    /// Issue #311: stages a metadata-only field write (<c>field set</c>/<c>unset</c>) on
    /// <paramref name="name"/>: the edits change its <c>Fields</c> extension and its write stamp only,
    /// never its value version. Nothing is written when no edit changes anything. Applied (and refused
    /// over a cap) at <see cref="Commit"/>. A record that can't be read stages nothing (as
    /// <see cref="SetValue"/>); a format 2 record is written in format 3.
    /// </summary>
    /// <exception cref="TswapException">No live secret <paramref name="name"/>: <c>No secret 'NAME'.</c></exception>
    public void SetFields(string name, IReadOnlyList<FieldEdit> edits, FieldWho who)
    {
        ArgumentNullException.ThrowIfNull(edits);
        ArgumentNullException.ThrowIfNull(who);
        if (Stageable(name, RefusedWrite.Fields) is not { } opened)
            return;
        if (opened.Entry is not { Info: not null } entry)
            throw new TswapException($"No secret '{name}'.");
        Stage(new FieldsWrite(name, entry, edits, who));
    }

    /// <summary>
    /// Issue #311: <paramref name="name"/>'s fields as stored (delete markers included), or null when
    /// there is no live secret (no record, a tombstone, or a record that can't be read). A record
    /// written before fields existed has none: an empty set with <c>Since</c> = <see cref="Stamp.Zero"/>.
    /// </summary>
    public FieldSet? Fields(string name)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return Open(name).Entry is { Info: not null } entry ? FieldsOf(entry.Metadata) : null;
    }

    /// <summary>The fields of a live record's metadata (<see cref="Fields"/>, <see cref="VaultView.Fields"/>).</summary>
    internal static FieldSet FieldsOf(RecordMetadata metadata) => FieldsCodec.TryGet(metadata.Extensions) ?? new FieldSet(Stamp.Zero, []);

    /// <summary>Stages a burn of <paramref name="name"/>'s current value (nothing is written when it is burned already).</summary>
    public void Burn(string name, string? reason)
    {
        // Brief T61: a flagged burn writes (the design's one carve-out): nothing is recorded.
        if (Stageable(name, refused: null) is { Entry: { } entry })
            Stage(new BurnWrite(name, entry, reason));
    }

    /// <summary>Stages a delete of <paramref name="name"/>: one tombstone for one name.</summary>
    public void Delete(string name)
    {
        if (Stageable(name, RefusedWrite.Delete) is { Entry: { } entry })
            Stage(new DeleteWrite(name, entry));
    }

    /// <summary>
    /// Stages <c>restore</c>: the previous value becomes the current one as a new version, its burns
    /// outstanding again. Throws <see cref="SecretsDb.ResolveToken"/>'s errors for <c>name:previous</c>,
    /// in its order (an unreadable record named at once, "not found", "no previous value"); then
    /// decrypts that one value (format 3: the previous value section only).
    /// </summary>
    /// <remarks>Brief T73 (D9): <paramref name="inspect"/>, when given, sees the decrypted previous value before it is staged (restore's plain-type warning; no second decryption).</remarks>
    public void Restore(string name, Action<ReadOnlySpan<byte>>? inspect = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var opened = Open(name);
        // Brief T61 (GLM r3 M-7): the unreadable refusal, then the rollback refusal, then "not found" / "no previous".
        if (opened.UnreadableFile is { } unreadable)
            throw new TswapException(SecretsDb.UnreadableRecordText(name, unreadable));
        ThrowIfRolledBack(name, opened);
        if (opened.Entry?.Info is not { } info)
        {
            ThrowIfUnreadable(name);
            throw new TswapException($"Secret '{name}' not found");
        }
        if (!info.HasPrevious)
            throw new TswapException(
                $"'{name}{SecretsDb.PreviousSuffix}': secret '{name}' has no previous value (it has not been rotated since it was created).");
        byte[]? previous;
        try
        {
            previous = opened.Entry.DecryptValue(previous: true);
        }
        catch (UnreadableRecordException ex)
        {
            throw new TswapException(SecretsDb.UnreadableRecordText(name, ex.FileName));
        }
        if (previous is null)
            throw new TswapException($"Secret '{name}' not found");
        _values.Add(previous);
        inspect?.Invoke(previous);
        Stage(new ValueWrite(name, opened.Entry, previous, Always: true, Restored: true, DateTime.UnixEpoch));
    }

    /// <summary>
    /// Brief T60 (#312): the opened record's merged metadata, tombstone included; null for no record or an unreadable one.
    /// </summary>
    public RecordMetadata? Record(string name)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        // Brief T60 (#312), Task 4: a record decoded whole carries its sets in its decoded state (the display rules need them).
        return Open(name).Entry is { } entry ? entry.Decoded is { } decoded ? RecordVaultStore.MetadataWithSets(decoded) : entry.Metadata : null;
    }

    /// <summary>
    /// Brief T60 (#312), Task 3 (<c>restore --discarded</c>): stages the value a merge set aside under
    /// <paramref name="stamp"/> (or the only one) as a new version; the entry is retired and its own burn issued again.
    /// Refuses, in order: an unreadable record (named), no record (<c>Secret 'x' not found</c>), a newer-format lineage
    /// (ruling R8), a tombstone without entries (not found), no entry, several and no stamp, the <c>--stamp</c> texts, a
    /// section that can't be decrypted. Returns the entry's stamp.
    /// </summary>
    public Stamp RestoreDiscarded(string name, string? stamp, DateTime created)
    {
        RefuseIfRolledBack(name);
        var (entry, lineage) = OpenEntries(name);
        var shown = Validation.Printable(name);
        if (lineage.Discarded.Count == 0)
            throw new TswapException($"'{shown}' has no value a merge set aside.");
        if (stamp is null && lineage.Discarded.Count > 1)
            throw new TswapException(
                $"'{shown}' has {lineage.Discarded.Count} values a merge set aside; name one with --stamp (see 'tswap conflicts {shown}').");
        var chosen = DiscardedStamps.Select(lineage, name, stamp)[0];
        byte[] value;
        try
        {
            value = entry.DecryptDiscarded(chosen.Version);
        }
        catch (UnreadableRecordException ex)
        {
            throw new TswapException(SecretsDb.UnreadableRecordText(name, ex.FileName));
        }
        _values.Add(value);
        Stage(new ValueWrite(name, entry, value, Always: true, Restored: false, created, RestoredDiscarded: chosen.Version));
        return chosen.Version;
    }

    /// <summary>
    /// Brief T60 (#312), Task 3 (<c>conflicts --ack</c>): stages an acknowledgement on the entry <paramref name="stamp"/>
    /// names, or, without one, on every open entry (<see cref="ConflictDisplay.Warns"/>). An entry at or below the
    /// lineage's <c>Forgotten</c> is never acknowledged (its state stays forgotten): it is returned in
    /// <c>Forgotten</c> instead. Refuses as <see cref="RestoreDiscarded"/> does, before naming entries. Returns how many
    /// entries were acknowledged (0: nothing staged).
    /// </summary>
    /// <exception cref="TswapException">Also ruling R5's: a label of more than 255 UTF-8 bytes (an empty one is no label).</exception>
    public (int Acknowledged, IReadOnlyList<DiscardedValue> Forgotten) Acknowledge(string name, string? stamp, string? by, byte[] thisOrigin)
    {
        ArgumentNullException.ThrowIfNull(thisOrigin);
        // Brief T61 (round 15, GLM r14 M-3): the writer's own guards before the session's open.
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_committed)
            throw new InvalidOperationException("This vault writer has committed already.");
        // Ruling R5: --by "" is no label; more than 255 UTF-8 bytes is refused (the codec's bound, as a TswapException).
        if (by == "")
            by = null;
        if (by is not null && Encoding.UTF8.GetByteCount(by) > 255)
            throw new TswapException("--by: a label is at most 255 bytes in UTF-8.");
        RefuseIfRolledBack(name);
        var (entry, lineage) = OpenEntries(name);
        var named = stamp is null
            ? ConflictDisplay.Of(Record(name)!, thisOrigin).Where(ConflictDisplay.Warns).Select(v => v.Entry).ToList()
            : DiscardedStamps.Select(lineage, name, stamp);
        var forgotten = named.Where(e => e.Version.CompareTo(lineage.Forgotten) <= 0).ToList();
        var acknowledged = named.Where(e => e.Version.CompareTo(lineage.Forgotten) > 0).Select(e => e.Version).ToList();
        if (acknowledged.Count > 0)
            Stage(new LineageWrite(name, entry, new AckEdit(acknowledged, by)));
        return (acknowledged.Count, forgotten);
    }

    /// <summary>
    /// Brief T60 (#312), Task 3 (<c>conflicts --clear</c>): stages the retirement of the entry <paramref name="stamp"/>
    /// names, or of every entry. Refuses as <see cref="RestoreDiscarded"/> does. Returns how many (0: nothing staged).
    /// </summary>
    public int ClearDiscarded(string name, string? stamp)
    {
        RefuseIfRolledBack(name);
        var (entry, lineage) = OpenEntries(name);
        var named = DiscardedStamps.Select(lineage, name, stamp);
        if (named.Count > 0)
            Stage(new LineageWrite(name, entry, new ClearEdit([.. named.Select(e => e.Version)])));
        return named.Count;
    }

    /// <summary>
    /// The entry commands' shared refusals, in order: an unreadable record (named first), no record at all, a newer-format
    /// lineage (ruling R8: <see cref="ValueLineageCodec.Read"/> hides its entries, so "without entries" can't be decided),
    /// a tombstone without entries; then the opened entry and its lineage.
    /// </summary>
    private (SecretEntry Entry, ValueLineage Lineage) OpenEntries(string name)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_committed)
            throw new InvalidOperationException("This vault writer has committed already.");
        var opened = Open(name);
        if (opened.UnreadableFile is { } file)
            throw new TswapException(SecretsDb.UnreadableRecordText(name, file));
        if (opened.Entry is not { } entry)
            throw new TswapException($"Secret '{Validation.Printable(name)}' not found");
        if (entry.LineageNewerFormat)
            throw new TswapException(RecordVaultStore.NewerLineageRefusal(entry.FileName, name));
        var lineage = ValueLineageCodec.Read(entry.Metadata.Extensions).Lineage ?? ValueLineage.None;
        if (entry.Metadata.Type == RecordType.Tombstone && lineage.Discarded.Count == 0)
            throw new TswapException($"Secret '{Validation.Printable(name)}' not found");
        return (entry, lineage);
    }

    /// <summary>
    /// Writes everything staged: first the unreadable-record refusal (the ordinally first name),
    /// then every record checked against its bytes as opened, then the writes (nothing on any
    /// refusal). Returns the states written, by name (null: a tombstone); a name whose write
    /// changed nothing (<c>add</c> of the same value, a burn of a burned value) is absent.
    /// </summary>
    public IReadOnlyDictionary<string, SecretInfo?> Commit()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_committed)
            throw new InvalidOperationException("A vault writer commits once.");
        _committed = true;
        if (_unreadableStaged.Count > 0)
        {
            var (name, file) = _unreadableStaged.First();
            throw new TswapException(SecretsDb.UnreadableRecordText(name, file));
        }
        // Brief T61: a change to a rolled-back record (R1 or R2) is refused before anything is written.
        if (_rolledBackStaged.Count > 0)
        {
            var (name, (rollback, write)) = _rolledBackStaged.First();
            throw new TswapException(SeenFloor.Refusal(name, rollback, delete: write == RefusedWrite.Delete,
                atCap: RecordVaultStore.EntryAtCap(_opened.GetValueOrDefault(name)?.Entry), OperatingSystem.IsWindows()));
        }
        var written = _store.CommitWrites(_session, [.. _staged.Values]);
        ZeroValues();
        return written.ToDictionary(m => m.Name, SecretInfo.From, StringComparer.Ordinal);
    }

    /// <summary>
    /// Records opened so far whose files include a format 2 one, so they were decoded whole: the
    /// count the format 2 warning reports. A format 3 record decoded whole because only plaintext
    /// could merge its copies is not counted.
    /// </summary>
    public int FormatTwoDecoded => _opened.Values.Count(o => o.Entry is { IsFormatTwo: true });

    /// <summary>Zeroes every opened entry and every staged value.</summary>
    public void Dispose()
    {
        if (_disposed)
            return;
        _disposed = true;
        // Brief T61: the session's one save when CommitWrites never ran (a no-op once it did).
        _store.EndWrite(_session);
        foreach (var opened in _opened.Values)
            opened.Entry?.Dispose();
        ZeroValues();
    }

    private void ZeroValues()
    {
        foreach (var value in _values)
            CryptographicOperations.ZeroMemory(value);
    }

    /// <summary>The opened record of a name that may be staged, or null when it can't be read (the error is kept for <see cref="Commit"/>).</summary>
    /// <param name="refused">
    /// Brief T61: the write's kind; with it non-null and the name rolled back (R1 or R2), the refusal is recorded for
    /// <see cref="Commit"/> and nothing is staged. Null (a burn): staged as always.
    /// </param>
    private Opened? Stageable(string name, RefusedWrite? refused)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_committed)
            throw new InvalidOperationException("This vault writer has committed already.");
        var opened = Open(name);
        if (refused is { } kind && _store.RollbackOf(_session, name) is var rollback and not Rollback.None)
        {
            _rolledBackStaged.TryAdd(name, (rollback, kind));
            return null;
        }
        if (opened.UnreadableFile is { } file)
        {
            _unreadableStaged.TryAdd(name, file);
            return null;
        }
        return opened;
    }

    /// <summary>Brief T61: R1 or R2 of <paramref name="name"/> as this writer's open found it (None otherwise).</summary>
    public Rollback RolledBack(string name)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        _ = Open(name);
        return _store.RollbackOf(_session, name);
    }

    /// <summary>Brief T61 (round 13, ruling d): the T60 methods' at-once refusal, before <see cref="OpenEntries"/>'s refusals.</summary>
    private void RefuseIfRolledBack(string name)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_committed)
            throw new InvalidOperationException("This vault writer has committed already.");
        ThrowIfRolledBack(name, Open(name));
    }

    private void ThrowIfRolledBack(string name, Opened opened)
    {
        if (_store.RollbackOf(_session, name) is var rollback and not Rollback.None)
            throw new TswapException(SeenFloor.Refusal(name, rollback, delete: false, atCap: RecordVaultStore.EntryAtCap(opened.Entry),
                OperatingSystem.IsWindows()));
    }

    private void Stage(PendingWrite write)
    {
        if (!_staged.TryAdd(write.Name, write))
            throw new InvalidOperationException($"'{write.Name}' is staged already.");
    }

    private Opened Open(string name)
    {
        if (_opened.TryGetValue(name, out var opened))
            return opened;
        try
        {
            opened = new Opened(_store.OpenForWrite(_session, name), null);
        }
        catch (UnreadableRecordException ex)
        {
            opened = new Opened(null, ex.FileName);
        }
        _opened[name] = opened;
        return opened;
    }
}
