using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using TswapCore.Keyring;

namespace TswapCore;

/// <summary>
/// Brief T61 (#197), Task 2: rollback detection in the record store. Each operation (a load, an open, a write session,
/// a merge, a reindex, an accept) reads this machine's <c>seen-records</c> once at its start, checks what it
/// authenticated against the floors (R1, R2, R4), and saves once at its end, raising each floor against what is on disk
/// then (<see cref="SeenFloor.Raise"/>), never from a fold's in-memory result. A detached store, and one with no vault id
/// (no keyring read and no keyring file), does none of it.
/// </summary>
public sealed partial class RecordVaultStore
{
    private SeenState? _seenState;
    private byte[]? _vaultId;
    private Action? _beforeSaveCheck;
    private readonly Dictionary<string, string> _recordWarned = new(StringComparer.Ordinal);

    /// <summary>This machine's seen files (null for a detached store); test seams <see cref="SeenState.Read"/> and <see cref="SeenState.Write"/>.</summary>
    internal SeenState? Seen => _detached ? null : _seenState ??= new SeenState(ConfigDir, _owner, _warnings);

    /// <summary>Test seam: runs before the end-of-operation save's re-read of <c>seen-records</c>.</summary>
    internal Action? BeforeSeenSave { get; set; }

    /// <summary>Test seam (one-shot, round 15): runs before step 1 of the save-time check; the store clears it before running it.</summary>
    internal Action? BeforeSaveCheck
    {
        get => _beforeSaveCheck;
        set => _beforeSaveCheck = value;
    }

    /// <summary>Test seam (round 14): runs before the cap check's re-read of <c>seen-records</c>, only when a cap fires.</summary>
    internal Action? BeforeCapLookup { get; set; }

    /// <summary>Brief T61 (Task 3): the seen copy of the keyring the last keyring read compared with (null: none usable).</summary>
    private Keyring.Keyring? _seenKeyring;

    /// <summary>
    /// Task 3: compares the folder's keyring (after the union with its conflicted copies) with this machine's seen copy,
    /// slot by slot by id (<see cref="KeyringUnion.SameSlot"/>, never <see cref="KeyringUnion.Union"/>): a lost slot is one
    /// line, a differing same-id slot a warning (not added), new slots are added; a seen copy of another format version
    /// or k is evidence, left as it is (I-7).
    /// </summary>
    private void CheckSeenKeyring(Keyring.Keyring folder)
    {
        _seenKeyring = null;
        if (_detached)
            return;
        var seenState = Seen!;
        seenState.Warnings = _warnings;
        var (state, seen) = seenState.ReadKeyring(folder.VaultId);
        if (state is SeenFileState.Unreadable or SeenFileState.Newer)
            return;
        if (seen is null)
        {
            seenState.SaveKeyring(folder, folder.Slots);
            return;
        }
        if (!SeenState.SameHeader(seen, folder))
        {
            var path = seenState.KeyringPath(folder.VaultId);
            seenState.WarnOnce("keyring-header", KeyringDiffersWarning(KeyringFile, path));
            return;
        }
        _seenKeyring = seen;
        var windows = OperatingSystem.IsWindows();
        var lost = seen.Slots.Where(s => !folder.Slots.Any(f => f.SlotId.AsSpan().SequenceEqual(s.SlotId))).ToList();
        if (lost.Count > 0)
        {
            var own = OwnSlotId();
            var items = string.Join(", ", lost.Select(s => $"{Convert.ToHexStringLower(s.SlotId)[..8]} ({SlotKindWord(s)}" +
                (own is not null && s.SlotId.AsSpan().SequenceEqual(own) ? ", this machine's" : "") + ")"));
            seenState.WarnOnce("keyring-lost", $"⚠ The vault folder's keyring has lost {lost.Count} {(lost.Count == 1 ? "slot" : "slots")} this machine saw " +
                $"before: {items}. The keyring file was replaced by an older copy (a sync restore, a stale copy, or someone with access to the folder); " +
                $"machines whose slot is missing can't open the vault. Put it back with {SeenFloor.Sudo("vault restore-slots", windows)}.");
        }
        List<Slot> add = [];
        foreach (var slot in folder.Slots)
        {
            var known = seen.Slots.FirstOrDefault(s => s.SlotId.AsSpan().SequenceEqual(slot.SlotId));
            if (known is null)
                add.Add(slot);
            else if (!KeyringUnion.SameSlot(known, slot))
                seenState.WarnOnce($"keyring-differs-{Convert.ToHexStringLower(slot.SlotId)}", SlotDiffersWarning(slot, KeyringFile, seenState.KeyringPath(folder.VaultId)));
        }
        if (add.Count > 0)
            seenState.SaveKeyring(folder, add);
    }

    private byte[]? OwnSlotId()
    {
        try
        {
            return MachineConfig.KeyringSlotId is { } id ? Convert.FromBase64String(id) : null;
        }
        catch (FormatException)
        {
            return null;
        }
    }

    /// <summary>I-7's warning: the folder keyring and the seen copy disagree on format version or k.</summary>
    public static string KeyringDiffersWarning(string folderKeyring, string seenPath) =>
        $"Warning: the vault folder's keyring ({folderKeyring}) and the copy this machine saw ({seenPath}) have a different keyring version or k, " +
        "which tswap never changes, so one of them was damaged or replaced; the keyring's slots aren't checked until they agree. Compare both " +
        $"with the keyring on another machine: if the vault folder's is the odd one, copy {seenPath} to {folderKeyring}; if this machine's copy is, " +
        $"delete {seenPath} and this machine starts tracking the keyring's slots again.";

    /// <summary>A same-id slot with other bytes than the copy this machine saw.</summary>
    public static string SlotDiffersWarning(Slot slot, string folderKeyring, string seenPath) =>
        $"Warning: slot {Convert.ToHexStringLower(slot.SlotId)[..8]} in the vault folder's keyring differs from the one this machine saw. Slots " +
        "never change once written, so the keyring was damaged or tampered with; this machine keeps the copy it saw. Compare " +
        $"{folderKeyring} with {seenPath}.";

    /// <summary>R-10: the slot kind word.</summary>
    internal static string SlotKindWord(Slot slot)
    {
        if (slot.Kind == SlotKind.Recovery)
            return "recovery";
        switch (YubiKeySlotKinds.Classify(slot.HwBlob))
        {
            case YubiKeySlotKind.Otp:
                return "YubiKey";
            case YubiKeySlotKind.Fido2:
                return "FIDO2";
            case YubiKeySlotKind.NeedsNewerTswap or YubiKeySlotKind.Corrupt:
                return "unknown kind";
        }
        if (slot.HwBlob is null || slot.HwBlob.Length == 0)
            return "YubiKey";
        return HardwareSlotKinds.Classify(slot.HwBlob) switch
        {
            HardwareSlotKind.LinuxTpmEcc or HardwareSlotKind.LinuxTpmRsa or HardwareSlotKind.WindowsTpm or HardwareSlotKind.TpmPlatformNotRecorded => "TPM",
            HardwareSlotKind.SecureEnclave => "Secure Enclave",
            _ => "hardware",
        };
    }

    // ---------------------------------------------------------------- accept-rollback (Task 4)

    /// <summary>Brief T61, Task 4: one target of <see cref="AcceptRollback"/> and what was accepted for it.</summary>
    /// <param name="Unreadable">The record can't be read (R3): nothing accepted.</param>
    public sealed record AcceptedRollback(string FileName, string? Name, FloorCheck Check, RecordFloor? Floor, SeenRecord? Current,
        bool Unreadable = false);

    /// <summary>
    /// Task 4: loads every record's metadata (format 2 records decoded whole) without printing the rollback warnings and,
    /// in one save re-read at save, sets each targeted flagged record's floor to <see cref="SeenFloor.Accept"/> and removes
    /// each targeted R2 floor; unflagged records it authenticated are raised as by any load. Targets: <paramref name="names"/>
    /// (hashed) and <paramref name="files"/>, deduplicated by file name, or with <paramref name="all"/> every flagged record.
    /// </summary>
    public IReadOnlyList<AcceptedRollback> AcceptRollback(byte[] vaultKey, IReadOnlyCollection<string> names, IReadOnlyCollection<string> files, bool all)
    {
        ArgumentNullException.ThrowIfNull(vaultKey);
        return WithSeen(_warnings, session =>
        {
            var metadata = LoadMetadata(vaultKey, _warnings, FormatTwoRecords.Decode, session);
            if (session is null)
                return (IReadOnlyList<AcceptedRollback>)[];
            Dictionary<string, string?> targets = new(StringComparer.Ordinal);
            var namesKey = RecordKeyDerivation.DeriveNamesKey(vaultKey);
            try
            {
                foreach (var name in names)
                    targets[FilenameHasher.ComputeFilename(namesKey, name)] = name;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(namesKey);
            }
            foreach (var file in files)
                targets.TryAdd(file, null);
            if (all)
            {
                foreach (var observed in session.Records.Values.Where(o => o.Check.Flagged))
                    targets.TryAdd(observed.FileName, null);
                foreach (var file in session.Missing)
                    targets.TryAdd(file, null);
            }
            var unreadable = metadata.Unreadable.ToHashSet(StringComparer.Ordinal);
            List<AcceptedRollback> result = [];
            foreach (var (file, given) in targets.OrderBy(t => t.Key, StringComparer.Ordinal))
            {
                if (session.Missing.Contains(file))
                {
                    session.Edits[file] = _ => null;
                    result.Add(new AcceptedRollback(file, given, new FloorCheck(Rollback.Missing, [], [], []), session.Floors[file], null));
                }
                else if (session.Records.GetValueOrDefault(file) is { } observed)
                {
                    if (observed.Check.Flagged)
                        session.Edits[file] = floor => SeenFloor.Accept(floor, observed.Merged, observed.Persisted);
                    result.Add(new AcceptedRollback(file, given ?? observed.Merged.Name, observed.Check, session.Floors.GetValueOrDefault(file), observed.Merged));
                }
                else
                    result.Add(new AcceptedRollback(file, given, new FloorCheck(Rollback.None, [], [], []), null, null, unreadable.Contains(file)));
            }
            return result;
        });
    }

    // ---------------------------------------------------------------- restore-slots (Task 3)

    /// <summary>config.json only (no keyring read): <c>vault restore-slots</c> needs no unlock.</summary>
    public Config LoadMachineConfig() => ReadMachineConfig();

    /// <summary>The vault folder's <c>keyring</c> decoded (null: no file); a codec refusal throws.</summary>
    public Keyring.Keyring? ReadFolderKeyring() =>
        _owner.FileExists(KeyringFile) ? KeyringCodec.Decode(_owner.ReadAllBytes(KeyringFile)) : null;

    /// <summary>This machine's seen copy for <paramref name="vaultId"/>: its state and keyring (null unless Present).</summary>
    public (SeenFileState State, Keyring.Keyring? Keyring) ReadSeenKeyring(byte[] vaultId)
    {
        var seen = Seen!;
        seen.Warnings = _warnings;
        return seen.ReadKeyring(vaultId);
    }

    /// <summary>I-7: the two keyrings share format version and k.</summary>
    public static bool SameKeyringHeader(Keyring.Keyring seen, Keyring.Keyring folder) => SeenState.SameHeader(seen, folder);

    /// <summary>The <c>seen-keyring-*</c> files in the config folder, ordinal (full paths).</summary>
    public IReadOnlyList<string> SeenKeyringFiles() => [.. Seen!.KeyringFiles().Select(n => Path.Combine(ConfigDir, n))];

    /// <summary>Adds <paramref name="slots"/> to the folder keyring (through <see cref="WriteKeyring"/>'s union, as the folder's owner).</summary>
    public void RestoreSlots(Keyring.Keyring folder, IReadOnlyList<Slot> slots) => WriteKeyring(folder with { Slots = [.. folder.Slots, .. slots] });

    /// <summary>Brief T61: one record's files as an operation read them, for the save-time check (step 2).</summary>
    /// <param name="Files">
    /// Every file the operation read for the record, with its bytes: the main file, the copies it folded, and the copies it
    /// read but skipped as unusable (on the full-decode path, <see cref="LoadedRecord.SkippedCopies"/>).
    /// </param>
    /// <param name="Metadata">Format 3 inputs decoded on the metadata path, by file name (null: the record was decoded whole).</param>
    /// <param name="Decoded">Inputs decoded whole, by file name (null: the metadata path).</param>
    internal sealed record RecordSnapshot(
        IReadOnlyDictionary<string, byte[]> Files,
        IReadOnlyDictionary<string, (RecordMetadata Metadata, IReadOnlyDictionary<Stamp, byte[]> Sealed)>? Metadata,
        IReadOnlyDictionary<string, SecretRecord>? Decoded);

    /// <summary>Brief T61: what one operation authenticated of one record, and what its check found.</summary>
    internal sealed record Observed(string FileName, SeenRecord Merged, PersistedLineage Persisted, FloorCheck Check);

    /// <summary>
    /// Brief T61, Task 2: one operation's view of the seen files: the floors read at its start, what it authenticated,
    /// and what it saves at its end (exactly once).
    /// </summary>
    internal sealed class SeenSession
    {
        internal SeenSession(byte[] vaultId, SeenRecordsFile file, bool notice)
        {
            VaultId = vaultId;
            File = file;
            Notice = notice;
        }

        internal byte[] VaultId { get; }
        internal SeenRecordsFile File { get; }
        internal IReadOnlyDictionary<string, RecordFloor> Floors => File.Floors;
        internal bool Notice { get; }
        internal Dictionary<string, Observed> Records { get; } = new(StringComparer.Ordinal);
        internal Dictionary<string, RecordSnapshot> Snapshots { get; } = new(StringComparer.Ordinal);
        internal HashSet<string> Missing { get; } = new(StringComparer.Ordinal);
        internal Dictionary<string, SeenRecord> AsLoaded { get; } = new(StringComparer.Ordinal);
        internal List<(string FileName, SeenRecord Merged, PersistedLineage Persisted)> Raises { get; } = [];
        internal Dictionary<string, Func<RecordFloor?, RecordFloor?>> Edits { get; } = new(StringComparer.Ordinal);
        internal bool Ended { get; set; }
    }

    /// <summary>The operation's session, or null when nothing of T61 applies (detached, or no vault id: GLM r3 I-2).</summary>
    private SeenSession? BeginSeen(TextWriter? warnings)
    {
        if (_detached)
            return null;
        var vaultId = _vaultId;
        if (vaultId is null)
        {
            if (MachineConfig.VaultDir is null || !_owner.FileExists(KeyringFile))
                return null;
            vaultId = ReadKeyring().VaultId;
        }
        var seen = Seen!;
        seen.Warnings = warnings ?? _warnings;
        var file = seen.ReadRecords(vaultId);
        var notice = false;
        if (file.State == SeenFileState.Missing && MachineConfig.LastHlc is not null && MachineConfig.VaultIdBytes is null)
        {
            seen.WarnOnce("notice", SeenFloor.Notice);
            notice = true;
        }
        return new SeenSession(vaultId, file, notice);
    }

    /// <summary>Records what an operation authenticated of one record and checks it (nothing printed here).</summary>
    private static Observed? ObserveRecord(SeenSession? session, string fileName, SeenRecord merged, PersistedLineage persisted,
        RecordSnapshot? snapshot = null)
    {
        if (session is null)
            return null;
        merged = merged with { LineageUnknown = merged.LineageUnknown || persisted.LineageUnknown };
        var check = SeenFloor.Check(session.Floors.GetValueOrDefault(fileName), merged);
        var observed = new Observed(fileName, merged, persisted, check);
        session.Records[fileName] = observed;
        session.AsLoaded[fileName] = merged;
        if (snapshot is not null)
            session.Snapshots[fileName] = snapshot;
        return observed;
    }

    /// <summary>A record the full load (or an open decoded whole) authenticated: its merged state, its inputs as persisted.</summary>
    private static void ObserveLoaded(SeenSession? session, LoadedRecord record)
    {
        if (session is null || record.State is not { } state)
            return;
        var inputs = record.Inputs ?? [state];
        Dictionary<string, byte[]> files = new(StringComparer.Ordinal);
        Dictionary<string, SecretRecord> decoded = new(StringComparer.Ordinal);
        var copyInputs = inputs.AsEnumerable();
        if (record.MainBytes is { } mainBytes)
        {
            files[record.FileName] = mainBytes;
            if (record.MainState is { } main)
            {
                decoded[record.FileName] = main;
                copyInputs = inputs.Skip(1);
            }
        }
        foreach (var ((path, bytes), input) in (record.FoldedCopies ?? []).Zip(copyInputs))
        {
            files[Path.GetFileName(path)] = bytes;
            decoded[Path.GetFileName(path)] = input;
        }
        // Code review r1 (I-2): the copies the open skipped as unusable, by their bytes, so an unchanged one isn't decoded again.
        foreach (var (name, bytes) in record.SkippedCopies)
            files[name] = bytes;
        var merged = SeenFloor.Observe(state) with { LineageUnknown = record.NewerLineages.Count > 0 };
        ObserveRecord(session, record.FileName, merged, PersistedLineage.Of(inputs), new RecordSnapshot(files, null, decoded));
    }

    /// <summary>R2: a file name the floor has with no file at all (true when it is flagged).</summary>
    private static bool ObserveMissing(SeenSession? session, string fileName)
    {
        if (session is null || !session.Floors.ContainsKey(fileName))
            return false;
        session.Missing.Add(fileName);
        return true;
    }

    /// <summary>Brief T61: R1/R2 of <paramref name="fileName"/> in <paramref name="session"/> (None when nothing applies).</summary>
    private static Rollback RollbackIn(SeenSession? session, string fileName) =>
        session is null ? Rollback.None
        : session.Missing.Contains(fileName) ? Rollback.Missing
        : session.Records.GetValueOrDefault(fileName)?.Check.Rollback ?? Rollback.None;

    /// <summary>Prints one record's findings (R1 or R2 in full, then R4, the newer-lineage warning), each once per state.</summary>
    private void ReportRecord(SeenSession? session, string fileName, TextWriter? warnings, bool rollbackText = true)
    {
        if (session is null)
            return;
        var windows = OperatingSystem.IsWindows();
        if (session.Missing.Contains(fileName))
        {
            if (rollbackText)
                WarnRecord(fileName, "missing", SeenFloor.MissingWarning(fileName, session.Floors[fileName], windows), warnings);
            return;
        }
        if (session.Records.GetValueOrDefault(fileName) is not { } observed)
            return;
        var floor = session.Floors.GetValueOrDefault(fileName);
        if (observed.Check.Rollback == Rollback.Older && rollbackText)
            WarnRecord(fileName, $"older {observed.Merged.Write}", SeenFloor.OlderWarning(fileName, floor!, observed.Merged, windows), warnings);
        var r4 = SeenFloor.R4Lines(observed.Merged.Name, observed.Check, windows).ToList();
        if (r4.Count > 0)
            WarnRecord(fileName, $"r4 {observed.Merged.Write} {string.Join(",", r4)}", string.Join(Environment.NewLine, r4), warnings);
        if (observed.Merged.LineageUnknown && floor is not null)
            WarnRecord(fileName, $"newer-lineage {observed.Merged.Write}", SeenFloor.NewerLineageWarning(fileName, observed.Merged.Name), warnings);
    }

    /// <summary>A record's warning, printed again only when its (file, write stamp, finding) changes (Claude r2 M-3).</summary>
    private void WarnRecord(string fileName, string key, string text, TextWriter? warnings)
    {
        var slot = $"{fileName} {key.Split(' ')[0]}";
        if (_recordWarned.TryGetValue(slot, out var last) && last == key)
            return;
        _recordWarned[slot] = key;
        (warnings ?? _warnings)?.WriteLine(text);
    }

    /// <summary>R-4: the all-records report: the full text for one R1/R2 record, one summary line for two or more; R4 per record.</summary>
    private void ReportAll(SeenSession? session, TextWriter? warnings)
    {
        if (session is null)
            return;
        List<(string FileName, string? Name)> flagged = [
            .. session.Records.Values.Where(o => o.Check.Rollback == Rollback.Older).Select(o => (o.FileName, (string?)o.Merged.Name)),
            .. session.Missing.Select(f => (f, (string?)null))];
        if (flagged.Count >= 2)
            Seen!.WarnOnce("summary", SeenFloor.Summary(flagged, OperatingSystem.IsWindows()));
        foreach (var fileName in session.Records.Keys.Concat(session.Missing).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal))
            ReportRecord(session, fileName, warnings, rollbackText: flagged.Count < 2);
    }

    /// <summary>
    /// The operation's one save (in a <c>finally</c>): every authenticated record that isn't R1/R2 raised against the
    /// floors on disk now. A failure is the write-failure warning and never replaces an exception in flight; with none in
    /// flight an <see cref="OwnerSwitchException"/> from a seen write is still T12's hard stop.
    /// </summary>
    private void EndSeen(SeenSession? session, bool inFlight)
    {
        if (session is null || session.Ended)
            return;
        session.Ended = true;
        var seen = Seen!;
        try
        {
            BeforeSeenSave?.Invoke();
            List<(string FileName, SeenRecord Merged, PersistedLineage Persisted)> raises =
            [
                .. session.Records.Values.Where(o => o.Check.Rollback == Rollback.None).Select(o => (o.FileName, o.Merged, o.Persisted)),
                .. session.Raises,
            ];
            if (raises.Count > 0 || session.Edits.Count > 0)
                seen.SaveRecords(session.VaultId, disk =>
                {
                    Dictionary<string, RecordFloor> floors = new(disk, StringComparer.Ordinal);
                    foreach (var (fileName, merged, persisted) in raises)
                    {
                        if (session.Edits.ContainsKey(fileName))
                            continue;
                        floors[fileName] = SeenFloor.Raise(floors.GetValueOrDefault(fileName), merged, persisted);
                    }
                    foreach (var (fileName, edit) in session.Edits)
                    {
                        if (edit(floors.GetValueOrDefault(fileName)) is { } edited)
                            floors[fileName] = edited;
                        else
                            floors.Remove(fileName);
                    }
                    return floors;
                }, atSave: true);
            if (raises.Count > 0 || session.Notice || session.Edits.Count > 0)
                FillVaultId(session.VaultId);
        }
        catch (Exception ex) when (inFlight && ex is TswapException or IOException or UnauthorizedAccessException)
        {
            seen.WriteFailed(seen.RecordsPath(session.VaultId), ex.Message);
        }
    }

    /// <summary>
    /// R-8's fill after an authenticated load or write: re-reads <c>config.json</c> and writes it only when it still lacks
    /// this vault's valid <c>VaultId</c>, changing nothing else in it (a concurrent <c>slot approve</c> isn't reverted).
    /// </summary>
    private void FillVaultId(byte[] vaultId)
    {
        try
        {
            if (TryReadMachineConfig() is not { } onDisk || onDisk.VaultIdBytes is { } current && current.AsSpan().SequenceEqual(vaultId))
                return;
            var filled = onDisk with { VaultId = Convert.ToBase64String(vaultId) };
            _owner.WriteAtomic(ConfigFile, Encoding.UTF8.GetBytes(JsonSerializer.Serialize(filled, TswapJsonContext.Default.Config)));
            if (_machineConfig is not null)
                _machineConfig = _machineConfig with { VaultId = filled.VaultId };
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Seen!.WriteFailed(ConfigFile, ex.Message);
        }
    }

    /// <summary>Runs an operation inside a session: begin, body, the one save (also on failure).</summary>
    private T WithSeen<T>(TextWriter? warnings, Func<SeenSession?, T> body)
    {
        var session = BeginSeen(warnings);
        var ok = false;
        try
        {
            var result = body(session);
            ok = true;
            return result;
        }
        finally
        {
            EndSeen(session, inFlight: !ok);
        }
    }

    // ---------------------------------------------------------------- the save-time check (steps 2 and 3)

    /// <summary>
    /// Task 2, steps 2-3 of the save-time R1 check, for the records about to be written: <c>seen-records</c> re-read, each
    /// record's state as it is on disk now (decoding only files new or changed since the session read them), then
    /// <see cref="SeenFloor.Check"/>: R1 or R2 prints the record's warning and throws <paramref name="refusal"/>'s text
    /// for the ordinally first such record. New copies decoded here join the record's raise.
    /// </summary>
    private void CheckAtSave(SeenSession session, IReadOnlyList<RecordWrite> writes, byte[] key, Func<RecordWrite, Rollback, string> refusal)
    {
        var file = Seen!.ReadRecords(session.VaultId);
        if (file.State == SeenFileState.Unreadable)
            return;
        foreach (var write in writes.OrderBy(w => w.FileName, StringComparer.Ordinal))
        {
            if (write.Refused is null && !write.CheckAlways)
                continue;
            var floor = file.Floors.GetValueOrDefault(write.FileName);
            if (floor is null)
                continue;
            var (onDisk, extra) = StateOnDiskNow(session, write.FileName, key);
            var check = SeenFloor.Check(floor, onDisk);
            if (check.Rollback is Rollback.Older or Rollback.Missing)
            {
                var windows = OperatingSystem.IsWindows();
                if (check.Rollback == Rollback.Older)
                    WarnRecord(write.FileName, $"older {onDisk!.Write}", SeenFloor.OlderWarning(write.FileName, floor, onDisk, windows), _warnings);
                else
                    WarnRecord(write.FileName, "missing", SeenFloor.MissingWarning(write.FileName, floor, windows), _warnings);
                throw new TswapException(refusal(write, check.Rollback));
            }
            session.Raises.AddRange(extra.Select(e => (write.FileName, e.Merged, e.Persisted)));
        }
    }

    /// <summary>
    /// The record as it is on disk now (null: no file), from the session's snapshot: unchanged files reuse their decoded
    /// metadata; a new or changed file is decoded (firing the decrypt seams for it only); a new copy that can't be decoded
    /// or merged is left out (GLM r3 M-5). The merge is silent (round 14): no hook, no fold record, no notes. Also returns
    /// the new copies' own states, which join the raise.
    /// </summary>
    private (SeenRecord? State, List<(SeenRecord Merged, PersistedLineage Persisted)> Extra) StateOnDiskNow(
        SeenSession session, string fileName, byte[] key)
    {
        List<(SeenRecord, PersistedLineage)> extra = [];
        var recordsDir = RecordsDir;
        var exists = _owner.AsOwner(recordsDir, () => Directory.Exists(recordsDir));
        List<string> names = [];
        if (exists)
        {
            if (_owner.FileExists(Path.Combine(recordsDir, fileName)))
                names.Add(fileName);
            names.AddRange(_owner.AsOwner(recordsDir, () => RecordDirectoryScanner.FindConflictCopies(new DirectoryInfo(recordsDir), fileName))
                .Select(c => c.ConflictingFilename).Order(StringComparer.Ordinal));
        }
        Dictionary<string, byte[]> now = new(StringComparer.Ordinal);
        foreach (var name in names)
        {
            try
            {
                now[name] = _owner.ReadAllBytes(Path.Combine(recordsDir, name));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or TswapException)
            {
                // Gone or unreadable now: left out.
            }
        }
        if (now.Count == 0)
            return (null, extra);
        var snapshot = session.Snapshots.GetValueOrDefault(fileName);
        var same = snapshot is not null && snapshot.Files.Count == now.Count
            && now.All(kv => snapshot.Files.TryGetValue(kv.Key, out var bytes) && bytes.AsSpan().SequenceEqual(kv.Value));
        if (same && session.AsLoaded.GetValueOrDefault(fileName) is { } loaded)
            return (loaded, extra);

        if (snapshot?.Decoded is { } decodedWhole)
        {
            List<SecretRecord> inputs = [];
            foreach (var (name, bytes) in now)
            {
                if (snapshot.Files.TryGetValue(name, out var old) && old.AsSpan().SequenceEqual(bytes))
                {
                    // Unchanged: its decoded state when it was used, else a copy the open skipped as unusable (still unusable).
                    if (decodedWhole.TryGetValue(name, out var kept))
                        inputs.Add(kept);
                    continue;
                }
                try
                {
                    var state = DecodeFull(name, bytes, key);
                    if (FilenameHasher.ToFilename(state.RecordId) != fileName)
                        continue;
                    _ = RecordMerge.MergeAll([.. inputs, state]);
                    inputs.Add(state);
                    if (name != fileName)
                        extra.Add((SeenFloor.Observe(state), PersistedLineage.Of([state])));
                }
                catch (Exception ex) when (ex is TswapException or CryptographicException)
                {
                    // Left out (M-5).
                }
            }
            if (inputs.Count == 0)
                return (null, extra);
            try
            {
                return (SeenFloor.Observe(RecordMerge.MergeAll(inputs)), extra);
            }
            catch (RecordConflictException)
            {
                return (null, extra);
            }
        }

        List<(RecordMetadata Metadata, IReadOnlyDictionary<Stamp, byte[]> Sealed)> metadataInputs = [];
        foreach (var (name, bytes) in now)
        {
            if (snapshot?.Metadata is { } decoded && snapshot.Files.TryGetValue(name, out var old) && old.AsSpan().SequenceEqual(bytes)
                && decoded.TryGetValue(name, out var kept))
            {
                metadataInputs.Add(kept);
                continue;
            }
            if (snapshot is not null && snapshot.Files.TryGetValue(name, out var unusable) && unusable.AsSpan().SequenceEqual(bytes))
                continue; // a copy the session read and couldn't use, unchanged: still unusable
            if (SecretRecordCodec.FormatVersionOf(bytes) == KeyringFormat.RecordFormatVersionV2)
                continue; // a format 2 file can't join a metadata merge: left out (only older)
            try
            {
                RecordDecrypted?.Invoke(name);
                var input = SecretRecordCodec.DecodeMetadataAndSections(bytes, key);
                if (input is not { } d || FilenameHasher.ToFilename(d.Metadata.RecordId) != fileName)
                    continue;
                _ = RecordMerge.MergeAllMetadata([.. metadataInputs, d]);
                metadataInputs.Add(d);
                if (name != fileName)
                    extra.Add((SeenFloor.Observe(d.Metadata), PersistedLineage.Of([d.Metadata])));
            }
            catch (Exception ex) when (ex is TswapException or CryptographicException)
            {
                // Left out (M-5): RecordConflictException is a TswapException.
            }
        }
        if (metadataInputs.Count == 0)
            return (null, extra);
        try
        {
            return (SeenFloor.Observe(RecordMerge.MergeAllMetadata(metadataInputs).Metadata), extra);
        }
        catch (RecordConflictException)
        {
            return (null, extra);
        }
    }

    // ---------------------------------------------------------------- the cap lookup (round 13, ruling c)

    /// <summary>
    /// Whether the record a cap fired on was <c>Older</c> as this operation loaded it: <c>seen-records</c> re-read (a
    /// <see cref="TswapException"/> propagates; Unreadable, Missing, Damaged or Newer: no) and
    /// <see cref="SeenFloor.Check"/> against the session's state for it.
    /// </summary>
    private bool RolledBackAsLoaded(SeenSession? session, string fileName)
    {
        if (session is null)
            return false;
        BeforeCapLookup?.Invoke();
        var file = Seen!.ReadRecords(session.VaultId);
        if (file.State != SeenFileState.Present)
            return false;
        return SeenFloor.Check(file.Floors.GetValueOrDefault(fileName), session.AsLoaded.GetValueOrDefault(fileName)).Rollback == Rollback.Older;
    }

    // ---------------------------------------------------------------- the write session's side

    /// <summary>Brief T61: R1 or R2 of <paramref name="name"/> as this write session's open found it (None otherwise).</summary>
    internal Rollback RollbackOf(WriteSession session, string name)
    {
        ArgumentNullException.ThrowIfNull(session);
        if (session.Seen is null)
            return Rollback.None;
        var namesKey = RecordKeyDerivation.DeriveNamesKey(session.VaultKey);
        try
        {
            return RollbackIn(session.Seen, FilenameHasher.ComputeFilename(namesKey, name));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(namesKey);
        }
    }

    /// <summary>Brief T61: the session's one save when <see cref="CommitWrites"/> never ran (a no-op once it did).</summary>
    internal void EndWrite(WriteSession session)
    {
        ArgumentNullException.ThrowIfNull(session);
        EndSeen(session.Seen, inFlight: true);
    }

    /// <summary>
    /// R-9: whether this machine's floor saw the entry <paramref name="version"/> of record <paramref name="fileName"/>
    /// burned (read fresh). False for a detached store, no vault id, a seen file that isn't Present, or no such entry; a
    /// <see cref="TswapException"/> from the read propagates.
    /// </summary>
    internal bool FloorSawBurned(string fileName, Stamp version)
    {
        if (_detached)
            return false;
        var vaultId = _vaultId;
        if (vaultId is null)
        {
            if (MachineConfig.VaultDir is null || !_owner.FileExists(KeyringFile))
                return false;
            vaultId = ReadKeyring().VaultId;
        }
        var seen = Seen!;
        seen.Warnings = _warnings;
        var file = seen.ReadRecords(vaultId);
        return file.State == SeenFileState.Present && file.Floors.GetValueOrDefault(fileName) is { } floor
            && floor.Discarded.Any(e => e.Burned && e.Stamp.Equals(version));
    }

    /// <summary>Round 14 (GLM M-2): the written lineage is at or over T60's entry cap, measured before sealing.</summary>
    private static bool AtCap(IReadOnlyList<RecordExtension> extensions)
    {
        try
        {
            return ValueLineageCodec.Read(extensions).Lineage is { } lineage
                && (lineage.Discarded.Count >= ValueLineageCodec.MaxEntries
                    || lineage.Discarded.Sum(e => (long)ValueLineageCodec.EncodedEntryLength(e)) >= ValueLineageCodec.MaxEntryBytes);
        }
        catch (Exception ex) when (ex is TswapException or ArgumentException)
        {
            return false;
        }
    }

    /// <summary>Brief T61: the staging measure of the cap on an opened entry's current (sealed) lineage.</summary>
    internal static bool EntryAtCap(SecretEntry? entry) => entry is not null && AtCap(entry.Metadata.Extensions);
}
