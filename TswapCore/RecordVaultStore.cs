using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using TswapCore.Fields;
using TswapCore.Fingerprints;
using TswapCore.Keyring;

namespace TswapCore;

/// <summary>
/// The per-secret record store (brief T6, issues #111-#114, #137): <see cref="Config.Store"/> =
/// <c>"records"</c>. The machine's <c>config.json</c> stays in the config dir with machine fields
/// only; the shareable <b>vault folder</b> (<see cref="Config.VaultDir"/>) holds <c>keyring</c>
/// (the <see cref="KeyringCodec"/> bytes) and <c>records/&lt;HMAC(K_names, name) hex&gt;</c>, one
/// file per secret (<see cref="SecretRecordCodec"/>).
/// <para>
/// <see cref="LoadConfig"/> composes <see cref="Config.Keyring"/> from the vault folder,
/// <see cref="LoadSecrets"/> reads and merges every record, and <see cref="SaveSecrets"/> writes
/// only the records whose secret changed (a value write, a tombstone for a removed name, or a
/// burn), each with a fresh <see cref="Hlc"/> stamp. Before each write it re-reads the file and
/// refuses when it changed since this command loaded it (decision 6). Brief T16-S2b: the write
/// commands no longer use those two; they open one record at a time (<see cref="OpenForWrite"/>)
/// and write through <see cref="CommitWrites"/>, under the same guard and rules.
/// </para>
/// <para>Every file goes through <see cref="DirectoryOwnerMatcher"/> (decision 10).</para>
/// <para>
/// Brief T16-S1: records are written in format 3 (a metadata section with keyed fingerprints plus
/// value sections encrypted once and then copied) once the vault folder holds the
/// <see cref="RecordFormatMarkerFileName"/> marker or this command read a format 3 record
/// (<see cref="WritesV3"/>), in format 2 before that, so older machines on the folder keep reading
/// it. Every copy of a record is merged in one <see cref="RecordMerge.MergeAll"/> step; a conflict
/// makes that one record unreadable, never the load. <see cref="LoadMetadata"/> reads metadata
/// sections only, for commands that need names, burns or fingerprints but no value.
/// </para>
/// </summary>
public sealed partial class RecordVaultStore : IFileVaultStore
{
    /// <summary>The <see cref="Config.Store"/> value that selects this store.</summary>
    public const string StoreName = "records";

    /// <summary>The keyring file's name in the vault folder.</summary>
    public const string KeyringFileName = "keyring";

    /// <summary>The records folder's name in the vault folder.</summary>
    public const string RecordsFolderName = "records";

    /// <summary>
    /// Brief T16-S1 (ruling 3): the vault folder's record-format marker. Holding <c>3</c>, every
    /// machine sharing the folder writes format 3 (it lives in the shared folder so they all see it
    /// through the same sync as the records). A higher number refuses every write (a newer tswap
    /// wrote the vault); anything else is a warning and counts as absent, so a sync artefact can't
    /// block all writes. Deleting it can't downgrade a reindexed vault: reading any format 3 record
    /// also selects format 3. Its conflicted copies are ignored.
    /// </summary>
    public const string RecordFormatMarkerFileName = "record-format";

    /// <summary>
    /// Brief T17 ruling 2: the vault folder's <c>vault-password</c> file (<see cref="VaultPassword.VaultPasswordFile"/>):
    /// the vault password's salt, Argon2id parameters, verifier and key check, shared by every machine of
    /// the vault. Sync tools' conflicted copies that differ from it make every password operation refuse.
    /// </summary>
    public const string VaultPasswordFileName = "vault-password";

    private readonly DirectoryOwnerMatcher _owner;
    private readonly TimeProvider _time;

    private Config? _machineConfig;
    private readonly bool _detached;
    private bool _modesChecked;
    private bool _openModesChecked;
    private Hlc _highestSeen = Hlc.Zero;
    private Dictionary<string, LoadedRecord>? _loaded;
    private TextWriter? _warnings;
    private int? _markerFormat;
    private string? _markerText;
    private bool _sawV3;
    private readonly HashSet<string> _formatTwoWarned = new(StringComparer.Ordinal);
    private readonly HashSet<string> _newerLineageWarned = new(StringComparer.Ordinal);

    /// <summary>
    /// Brief T60 (#312), Task 4: raised once per record whose merge created an entry (a value set aside under a stamp
    /// no input held as an entry), on every load path (<see cref="FoldConflictCopies"/>, the single-record open,
    /// <see cref="LoadMetadata"/>, <see cref="MergeRecords"/>), with the merged record's metadata (fingerprint sets
    /// included). Never raised when the merge refused; <see cref="MergeRecords"/> raises it only once the merge is
    /// written (its checks, the keyring save and the write all done). The CLI warns there
    /// (<c>ConflictWarnings.ForSecret</c>).
    /// </summary>
    public Action<RecordMetadata>? ConflictCreated { get; set; }

    /// <summary>
    /// Brief B6 (D8a): until the returned scope is disposed, the store's own warnings, the seen state's (one made later
    /// in the scope picks the store's up) and <see cref="ConflictCreated"/> go to <paramref name="writer"/> and
    /// <paramref name="conflictCreated"/>; <c>Dispose</c> restores all three.
    /// </summary>
    public IDisposable HoldWarnings(TextWriter writer, Action<RecordMetadata> conflictCreated)
    {
        ArgumentNullException.ThrowIfNull(writer);
        ArgumentNullException.ThrowIfNull(conflictCreated);
        var (warnings, seenWarnings, conflict, seen) = (_warnings, _seenState?.Warnings, ConflictCreated, _seenState);
        _warnings = writer;
        if (seen is not null)
            seen.Warnings = writer;
        ConflictCreated = conflictCreated;
        return new WarningsScope(() =>
        {
            _warnings = warnings;
            if (seen is not null)
                seen.Warnings = seenWarnings;
            // A seen state made inside the scope took the held writer; it goes back to the store's own.
            if (_seenState is { } made && !ReferenceEquals(made, seen))
                made.Warnings = warnings;
            ConflictCreated = conflict;
        });
    }

    private sealed class WarningsScope(Action restore) : IDisposable
    {
        private Action? _restore = restore;

        public void Dispose()
        {
            _restore?.Invoke();
            _restore = null;
        }
    }

    /// <summary>
    /// Whole-feature review r1 (GLM Important 2): the entries a load's fold created in memory, by record file, until this
    /// store writes that record. Until then the merge is in memory only: the set-aside value is in whichever of the record's
    /// files lost (whole-feature review r2, GLM I-1), so keep the main file and every conflicted copy until the next write.
    /// </summary>
    private readonly Dictionary<string, HashSet<Stamp>> _foldedInMemory = new(StringComparer.Ordinal);

    private void FoldedInMemory(string fileName, IEnumerable<Stamp> created)
    {
        if (!_foldedInMemory.TryGetValue(fileName, out var set))
            _foldedInMemory[fileName] = set = [];
        set.UnionWith(created);
    }

    /// <summary>
    /// Whole-feature review r1 (GLM Important 2): true when the entry <paramref name="version"/> of
    /// <paramref name="record"/> was created by a fold in this store's loads and the record hasn't been written since: the
    /// merge that set the value aside is in memory only, and the value is still only in one of the record's files (the
    /// main file or one of its conflicted copies, whichever lost).
    /// </summary>
    public bool MergedInMemoryOnly(RecordMetadata record, Stamp version)
    {
        ArgumentNullException.ThrowIfNull(record);
        ArgumentNullException.ThrowIfNull(version);
        return _foldedInMemory.TryGetValue(FilenameHasher.ToFilename(record.RecordId), out var set) && set.Contains(version);
    }

    /// <param name="configDir">The machine's config dir (holds <c>config.json</c>).</param>
    /// <param name="owner">The file layer (null: <see cref="DirectoryOwnerMatcher.Default"/>).</param>
    /// <param name="time">The clock of HLC stamps and backup names (null: the system clock).</param>
    /// <param name="warnings">Where load-time findings go (conflicted copies, unreadable records); stderr in the CLI.</param>
    public RecordVaultStore(string configDir, DirectoryOwnerMatcher? owner = null, TimeProvider? time = null, TextWriter? warnings = null)
    {
        _warnings = warnings;
        ConfigDir = configDir;
        ConfigFile = Path.Combine(configDir, "config.json");
        SecretsFile = Path.Combine(configDir, "secrets.json.enc");
        _owner = owner ?? DirectoryOwnerMatcher.Default;
        _time = time ?? TimeProvider.System;
    }

    /// <summary>
    /// Brief T6 decision 8: a store over a bare vault folder with an in-memory machine config (no
    /// <c>config.json</c> is read or written): <c>migrate --to-records</c> fills its temp folder
    /// and reads it back through one.
    /// </summary>
    public static RecordVaultStore ForFolder(string vaultDir, Config machineConfig, DirectoryOwnerMatcher? owner = null, TimeProvider? time = null)
    {
        var store = new RecordVaultStore(Path.GetFullPath(vaultDir), owner, time, detached: true);
        store._machineConfig = machineConfig with { Keyring = null, Store = StoreName, VaultDir = Path.GetFullPath(vaultDir) };
        return store;
    }

    private RecordVaultStore(string vaultDir, DirectoryOwnerMatcher? owner, TimeProvider? time, bool detached)
        : this(vaultDir, owner, time)
    {
        _detached = detached;
    }

    public string ConfigDir { get; }

    /// <inheritdoc/>
    public DirectoryOwnerMatcher Owner => _owner;

    public string ConfigFile { get; }

    /// <summary>The classic store's file (absent once a vault is a record store).</summary>
    public string SecretsFile { get; }

    /// <summary>The vault folder, from the loaded config.</summary>
    public string VaultDir => _detached ? ConfigDir : Path.GetFullPath(MachineConfig.VaultDir
        ?? throw new TswapException("Config is corrupted: a record store needs VaultDir. Restore config.json from backup."));

    /// <summary>The keyring file in the vault folder.</summary>
    public string KeyringFile => Path.Combine(VaultDir, KeyringFileName);

    /// <summary>The records folder in the vault folder.</summary>
    public string RecordsDir => Path.Combine(VaultDir, RecordsFolderName);

    /// <summary>
    /// Test seam (brief T8): called with a record file's name each time one is decrypted (a format 2
    /// payload, or a format 3 metadata section).
    /// </summary>
    internal Action<string>? RecordDecrypted { get; set; }

    /// <summary>
    /// Test seam (brief T16-S1): called with the record's file name and the version stamp for every
    /// value decrypted (a format 3 value section, or a value inside a format 2 payload).
    /// </summary>
    internal Action<string, Stamp>? ValueDecrypted { get; set; }

    /// <summary>Test seam (brief T16-S1): called after each record a write writes (the reindex crash test).</summary>
    internal Action? AfterRecordWritten { get; set; }

    /// <summary>Test seam (brief T16-S1): the value sections <see cref="LoadMetadata"/> chose, by record file name.</summary>
    internal IReadOnlyDictionary<string, IReadOnlyDictionary<Stamp, byte[]>>? MetadataSections { get; private set; }

    /// <summary>
    /// Brief T16-S1 (ruling 3), evaluated after a load: true when the vault folder's
    /// <see cref="RecordFormatMarkerFileName"/> holds 3, or this command read a format 3 record (from
    /// this folder, or, in <c>vault merge</c>, from the other copy), so a deleted marker can't
    /// silently downgrade a reindexed vault. Writes are then format 3, otherwise format 2.
    /// </summary>
    public bool WritesV3 => _markerFormat == KeyringFormat.RecordFormatVersion || _sawV3;

    /// <summary>
    /// Brief T16-S1 (ruling 3): whether this store's last load read a format 3 record. <c>vault
    /// merge</c> passes the other copy's to <see cref="MergeRecords"/>, so state merged in from a
    /// format 3 copy is written in format 3 (a tombstone carries no sections to tell by).
    /// </summary>
    public bool ReadFormat3 => _sawV3;

    /// <summary>The marker file in the vault folder.</summary>
    public string RecordFormatMarkerFile => Path.Combine(VaultDir, RecordFormatMarkerFileName);

    /// <summary>Brief T17: the <c>vault-password</c> file in the vault folder.</summary>
    public string VaultPasswordPath => Path.Combine(VaultDir, VaultPasswordFileName);

    /// <summary>Test seam: removes a redundant conflicted copy (default: through the file layer).</summary>
    internal Action<string>? DeleteFile { get; init; }

    private Config MachineConfig => _machineConfig ?? ReadMachineConfig();

    // Brief T74 D5: a 0.3.3 plain pending key is left out; a 0.3.4 sealed one is copied as it is.
    public string BackupConfig() =>
        FileBackup.CopyTransformed(ConfigFile, _time.GetUtcNow().UtcDateTime, _owner, bytes => LegacyPendingKey.Strip(bytes, ConfigFile) ?? bytes);

    /// <inheritdoc/>
    public LegacyKeySweepResult SweepLegacyPendingKeys(LegacyKeySweepSeams? seams = null) =>
        _detached ? new([], []) : LegacyKeySweeper.Sweep(ConfigDir, ConfigFile, _owner, seams);

    public void WriteFile(string path, string contents) => _owner.WriteAtomic(path, Encoding.UTF8.GetBytes(contents));

    // ---------------------------------------------------------------- config + keyring

    public Config LoadConfig()
    {
        var config = ReadMachineConfig();
        TightenVaultFolderOnOpen();
        var keyring = ReadKeyring();
        return config with
        {
            Keyring = Convert.ToBase64String(KeyringCodec.Encode(keyring)),
            // Brief T61 (R-11): the unlock names a lost or differing own slot from these.
            KeyringFolder = _detached ? null : new KeyringFolderFacts(VaultDir, Seen!.KeyringPath(keyring.VaultId), _seenKeyring),
        };
    }

    public void SaveConfig(Config config)
    {
        if (config.Store != StoreName)
            throw new TswapException(
                $"This machine's {ConfigFile} belongs to a shared record-store vault ({MachineConfig.VaultDir}), so it can't be " +
                "replaced by another kind of vault here. To set up a different vault, use another config folder " +
                "(TSWAP_CONFIG_DIR) or move config.json aside first.");
        // Fix round 1 (C): the max with what is on disk now, which another process may have moved on.
        var onDisk = TryReadMachineConfig();
        _machineConfig ??= onDisk;
        var lastHlc = Hlc.Max(Hlc.Max(Hlc.TryParse(config.LastHlc) ?? Hlc.Zero, Hlc.TryParse(_machineConfig?.LastHlc) ?? Hlc.Zero),
            Hlc.TryParse(onDisk?.LastHlc) ?? Hlc.Zero);
        var machine = config with { Keyring = null, LastHlc = lastHlc == Hlc.Zero ? config.LastHlc : lastHlc.ToString() };
        var saved = config.Keyring is not null ? DecodeKeyring(config.Keyring, "the config to save") : null;
        if (!_detached)
            machine = WithVaultId(machine, saved?.VaultId ?? (machine.VaultIdBytes is null ? FolderVaultId(machine.VaultDir) : null));
        _machineConfig = machine;
        if (saved is not null)
            WriteKeyring(saved);
        WriteMachineConfig(machine);
    }

    /// <summary>
    /// Brief T61 (R-8): <paramref name="config"/> with <see cref="Config.VaultId"/> set to <paramref name="vaultId"/>
    /// (null: unchanged).
    /// </summary>
    private static Config WithVaultId(Config config, byte[]? vaultId) =>
        vaultId is null || (config.VaultIdBytes is { } current && current.AsSpan().SequenceEqual(vaultId))
            ? config
            : config with { VaultId = Convert.ToBase64String(vaultId) };

    /// <summary>
    /// Brief T61 (R-8, R-12): the vault folder keyring's vault id read plainly (never through <see cref="ReadKeyring"/>,
    /// which would take the seen-keyring baseline); null when there is no keyring or it can't be read or decoded.
    /// </summary>
    private byte[]? FolderVaultId(string? vaultDir)
    {
        if (vaultDir is null)
            return null;
        try
        {
            var path = Path.Combine(Path.GetFullPath(vaultDir), KeyringFileName);
            return _owner.FileExists(path) ? KeyringCodec.Decode(_owner.ReadAllBytes(path)).VaultId : null;
        }
        catch (Exception ex) when (ex is TswapException or IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private Config ReadMachineConfig()
    {
        if (_detached)
            return _machineConfig!;
        var config = TryReadMachineConfig() ?? throw new TswapException("Not initialised. Run: tswap init");
        if (config.Store != StoreName)
            throw new TswapException($"{ConfigFile} is not a record store's config (Store is not \"{StoreName}\").");
        if (config.Keyring is not null)
            throw new TswapException(
                $"{ConfigFile} is a record store's config but carries its own Keyring; the keyring lives in the vault folder " +
                "only. Restore config.json from backup.");
        _machineConfig = config;
        return config;
    }

    private Config? TryReadMachineConfig()
    {
        if (_detached)
            return _machineConfig;
        if (!_owner.FileExists(ConfigFile))
            return null;
        using var reader = new StreamReader(new MemoryStream(_owner.ReadAllBytes(ConfigFile)), Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        return JsonSerializer.Deserialize(reader.ReadToEnd(), TswapJsonContext.Default.Config)
            ?? throw new TswapException("Invalid config");
    }

    private void WriteMachineConfig(Config machine)
    {
        if (_detached)
        {
            _machineConfig = machine;
            return;
        }
        TightenModes();
        _owner.CreateDirectory(ConfigDir);
        _owner.WriteAtomic(ConfigFile, Encoding.UTF8.GetBytes(JsonSerializer.Serialize(machine, TswapJsonContext.Default.Config)));
    }

    /// <summary>
    /// Reads the vault folder's keyring (decision 2): the <c>keyring</c> file plus the sync tools'
    /// conflicted copies of it, as a union. A copy that can't be decoded is a warning (it is kept,
    /// never used or deleted); a copy of another vault, or one slot id with different bytes, is
    /// refused.
    /// </summary>
    public Keyring.Keyring ReadKeyring() => ReadKeyringWithCopies().Keyring;

    private (Keyring.Keyring Keyring, List<(string Path, byte[] Bytes)> FoldedCopies) ReadKeyringWithCopies()
    {
        var path = KeyringFile;
        if (!_owner.FileExists(path))
            throw new TswapException(
                $"The vault folder {VaultDir} has no keyring file. If it is synced, wait for the sync to finish; " +
                "otherwise restore the folder from a backup.");
        var keyring = DecodeKeyringBytes(_owner.ReadAllBytes(path), path);
        if (!_detached)
            _vaultId = keyring.VaultId; // brief T61: the seen files' key, kept for the store's life
        List<(string, byte[])> folded = [];
        var vaultDir = VaultDir;
        var copies = _owner.AsOwner(vaultDir, () => RecordDirectoryScanner.FindConflictCopies(new DirectoryInfo(vaultDir), KeyringFileName));
        foreach (var copy in copies)
        {
            var copyPath = Path.Combine(vaultDir, copy.ConflictingFilename);
            byte[] bytes;
            Keyring.Keyring copyKeyring;
            try
            {
                bytes = _owner.ReadAllBytes(copyPath);
                copyKeyring = KeyringCodec.Decode(bytes);
            }
            catch (Exception ex) when (ex is TswapException or IOException or UnauthorizedAccessException)
            {
                _warnings?.WriteLine(
                    $"Warning: {copy.ConflictingFilename} ({ToolName(copy.Tool)} conflicted copy of the keyring) can't be read " +
                    $"({ex.Message}); it is kept and not used.");
                continue;
            }
            keyring = KeyringUnion.Union(keyring, copyKeyring, $"the keyring's conflicted copy {copy.ConflictingFilename}");
            folded.Add((copyPath, bytes));
        }
        CheckSeenKeyring(keyring);
        return (keyring, folded);
    }

    /// <summary>
    /// Writes the keyring as the union of <paramref name="keyring"/> and what is on disk now
    /// (decision 2: a save never drops a slot it didn't know about), atomically and durably. The
    /// conflicted copies folded into it are then redundant and removed (a failed removal is a
    /// warning).
    /// </summary>
    private void WriteKeyring(Keyring.Keyring keyring)
    {
        List<(string Path, byte[] Bytes)> folded = [];
        if (_owner.FileExists(KeyringFile))
        {
            var (onDisk, copies) = ReadKeyringWithCopies();
            KeyringUnion.RequireSameVault(onDisk, keyring, "The keyring to save");
            keyring = KeyringUnion.Union(onDisk, keyring, "the keyring to save");
            folded = copies;
        }
        TightenModes();
        _owner.CreateDirectory(VaultDir);
        _owner.WriteDurable(KeyringFile, KeyringCodec.Encode(keyring));
        RemoveRedundantCopies(folded);
        // Brief T61 (GLM r3 M-8): the slots just written are seen at once; a failure is the write-failure warning only.
        if (!_detached)
        {
            try
            {
                Seen!.SaveKeyring(keyring, keyring.Slots, atSave: true);
            }
            catch (OwnerSwitchException ex)
            {
                Seen!.WriteFailed(Seen.KeyringPath(keyring.VaultId), ex.Message);
            }
        }
    }

    /// <summary>
    /// Removes conflicted copies whose content is now part of what was just written, if they are
    /// still byte-identical to what was read; a failure (a sync tool or Windows holding the file)
    /// is a warning, never a failed write.
    /// </summary>
    private void RemoveRedundantCopies(IEnumerable<(string Path, byte[] Bytes)> copies)
    {
        foreach (var (path, bytes) in copies)
        {
            try
            {
                var now = _owner.FileExists(path) ? _owner.ReadAllBytes(path) : null;
                if (now is null)
                    continue;
                if (!now.AsSpan().SequenceEqual(bytes))
                {
                    _warnings?.WriteLine($"Warning: {Path.GetFileName(path)} changed while this command ran; it was not removed.");
                    continue;
                }
                (DeleteFile ?? _owner.Delete)(path);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or TswapException)
            {
                _warnings?.WriteLine($"Warning: could not remove the redundant conflicted copy {Path.GetFileName(path)} ({ex.Message}); remove it by hand.");
            }
        }
    }

    // ------------------------------------------------------------------ brief T17: vault-password

    /// <summary>
    /// The <c>vault-password</c> file, decoded strictly for the vault <paramref name="vaultId"/>
    /// (<see cref="VaultPassword.VaultPasswordFile.Decode"/>); null when the folder has none. Throws ruling 2's
    /// conflict message when a sync tool's conflicted copy differs from it.
    /// </summary>
    public VaultPassword.VaultPasswordFile? ReadVaultPassword(byte[] vaultId) =>
        ReadVaultPasswordBytes() is { } bytes ? VaultPassword.VaultPasswordFile.Decode(bytes, vaultId) : null;

    /// <summary>
    /// The raw bytes of the <c>vault-password</c> file (for <c>slot request</c> and approve files), or null
    /// when the folder has none. Byte-identical conflicted copies are fine; a differing one throws ruling 2's
    /// conflict message.
    /// </summary>
    public byte[]? ReadVaultPasswordBytes() => ReadVaultPasswordWithCopies().Bytes;

    /// <summary>A sync tool's conflict copy of <c>vault-password</c> and no <c>vault-password</c> file ({0}: the copy's name).</summary>
    public const string LoneConflictCopyText =
        "The vault folder has a conflict copy of the vault-password file ({0}) but no vault-password file. " +
        "If it holds this vault's password, rename it to vault-password; otherwise delete it.";

    /// <summary>
    /// The <c>vault-password</c> file and its sync-tool conflict copies, grouped by content (ruling 2, review T17
    /// fix round 1): byte-identical copies are not a conflict (they are returned for removal on the next write,
    /// and a read uses any one of them); two or more different contents refuse with the "two different" text,
    /// naming every file; a lone conflict copy with no <c>vault-password</c> file refuses with
    /// <see cref="LoneConflictCopyText"/>. An unreadable copy can't be shown identical, so it counts as a
    /// content of its own. <c>Canonical</c> says whether the <c>vault-password</c> file itself exists.
    /// </summary>
    private (byte[]? Bytes, bool Canonical, List<(string Path, byte[] Bytes)> IdenticalCopies) ReadVaultPasswordWithCopies()
    {
        var vaultDir = VaultDir;
        var bytes = ReadCanonicalVaultPassword();
        var copies = _owner.AsOwner(vaultDir, () => RecordDirectoryScanner.FindConflictCopies(new DirectoryInfo(vaultDir), VaultPasswordFileName))
            .Select(c => c.ConflictingFilename)
            .Order(StringComparer.Ordinal)
            .ToList();
        List<byte[]> contents = bytes is null ? [] : [bytes];
        var unreadable = 0;
        List<(string, byte[])> readable = [];
        foreach (var name in copies)
        {
            var copyPath = Path.Combine(vaultDir, name);
            byte[] copyBytes;
            try
            {
                copyBytes = _owner.ReadAllBytes(copyPath);
            }
            catch (Exception ex) when (ex is TswapException or IOException or UnauthorizedAccessException)
            {
                unreadable++;
                continue;
            }
            readable.Add((copyPath, copyBytes));
            if (!contents.Any(c => c.AsSpan().SequenceEqual(copyBytes)))
                contents.Add(copyBytes);
        }
        if (contents.Count + unreadable >= 2)
            throw new TswapException(
                $"The vault folder has two different vault-password files ({string.Join(", ", (bytes is null ? [] : new[] { VaultPasswordFileName }).Concat(copies))}). " +
                "Keep one (delete the other) before using the vault password.");
        if (bytes is null && copies.Count == 1)
            throw new TswapException(string.Format(System.Globalization.CultureInfo.InvariantCulture, LoneConflictCopyText, copies[0]));
        return (bytes ?? (contents.Count == 1 ? contents[0] : null), bytes is not null, readable);
    }

    /// <summary>The <c>vault-password</c> file's bytes, or null when there is none (also when a sync tool removed it just now).</summary>
    private byte[]? ReadCanonicalVaultPassword()
    {
        var path = VaultPasswordPath;
        if (!_owner.FileExists(path))
            return null;
        try
        {
            return _owner.ReadAllBytes(path);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return null; // gone between the two calls: no file, as if the check had come a moment later
        }
    }

    /// <summary>
    /// Writes the <c>vault-password</c> file atomically and durably through the file layer, as the keyring
    /// is written (0600, as the folder's owner). Refuses while a differing conflicted copy exists (ruling 2)
    /// or when the folder already has a different file (another machine created the vault password first:
    /// overwriting it would lock out that machine's password slots). Byte-identical conflicted copies are
    /// then removed (only files matching the sync tools' conflict-copy names, never the file itself); a
    /// failed removal is a warning.
    /// </summary>
    public void WriteVaultPassword(VaultPassword.VaultPasswordFile file)
    {
        var bytes = file.Encode();
        var (existing, canonical, identical) = ReadVaultPasswordWithCopies();
        if (existing is not null && !existing.AsSpan().SequenceEqual(bytes))
            throw new TswapException(
                $"The vault folder {VaultDir} already has a different vault-password file. Every password slot of a vault " +
                "uses the same password: use the existing one, or remove the file by hand only if no slot uses it.");
        TightenModes();
        _owner.CreateDirectory(VaultDir);
        if (!canonical)
            _owner.WriteDurable(VaultPasswordPath, bytes);
        RemoveRedundantCopies(identical);
    }

    private static string ToolName(SyncConflictTool tool) => tool switch
    {
        SyncConflictTool.DropboxOrGoogleDrive => "Dropbox / Google Drive",
        SyncConflictTool.OneDrive => "OneDrive",
        _ => "Syncthing",
    };

    private static Keyring.Keyring DecodeKeyring(string base64, string what)
    {
        try
        {
            return KeyringCodec.Decode(Convert.FromBase64String(base64));
        }
        catch (FormatException)
        {
            throw new TswapException($"Keyring in {what} is not valid base64.");
        }
        catch (TswapException ex) when (KeyringCodec.IsMalformed(ex))
        {
            throw new TswapException($"The keyring in {what} can't be read: {ex.Message}. Restore it from a backup or another copy.");
        }
    }

    private static Keyring.Keyring DecodeKeyringBytes(byte[] bytes, string path)
    {
        try
        {
            return KeyringCodec.Decode(bytes);
        }
        catch (TswapException ex)
        {
            throw new TswapException($"The keyring file {path} can't be read: {ex.Message}. Restore it from a backup or another copy.");
        }
    }

    // ---------------------------------------------------------------- records

    /// <summary>One record file as this command loaded it.</summary>
    /// <param name="FileName">The record's hashed file name.</param>
    /// <param name="MainBytes">The main file's bytes as read (null: absent); the stale-write guard compares against them.</param>
    /// <param name="State">The merged state of the main file and its readable conflicted copies (null: absent or unreadable).</param>
    /// <param name="UnreadableReason">Why the main file can't be read (fail closed), or null.</param>
    /// <param name="FoldedCopies">The conflicted copies merged into <paramref name="State"/>: redundant once it is written.</param>
    /// <param name="MainState">The main file alone, decoded (null: absent or unreadable): its sections decide whether a merge must write.</param>
    /// <param name="Inputs">Every decoded copy merged into <paramref name="State"/> (main first): <c>vault merge</c> merges the incoming state with all of them at once.</param>
    private sealed record LoadedRecord(
        string FileName, byte[]? MainBytes, SecretRecord? State, string? UnreadableReason,
        IReadOnlyList<(string Path, byte[] Bytes)>? FoldedCopies = null, SecretRecord? MainState = null,
        IReadOnlyList<SecretRecord>? Inputs = null)
    {
        /// <summary>Brief T60 (#312), ruling R8: the <c>0x0103</c> data of every input whose lineage is a newer format.</summary>
        public IReadOnlyList<byte[]> NewerLineages { get; init; } = [];

        /// <summary>Brief T60 (#312), ruling R27: the record is unreadable because of R2's false conflict.</summary>
        public bool FormatTwoHolding { get; init; }

        /// <summary>Brief T61 (code review r1 I-2): the conflicted copies read but skipped as unusable, with their bytes (by file name).</summary>
        public IReadOnlyList<(string Name, byte[] Bytes)> SkippedCopies { get; init; } = [];

        /// <summary>Ruling R27: the file names of the inputs read from format 2 files (main by its name, a copy by its own), ordinal.</summary>
        public IReadOnlyList<string> FormatTwoFiles { get; init; } = [];

        /// <summary>Ruling R27: the record's name, from its inputs.</summary>
        public string? HoldingName { get; init; }
    }

    /// <summary>
    /// Brief T60 (#312), ruling R8: the <c>0x0103</c> data of each list whose lineage is a newer format (a list whose
    /// lineage can't be read is left to the merge, which refuses it).
    /// </summary>
    private static List<byte[]> NewerLineagesOf(IEnumerable<IReadOnlyList<RecordExtension>> lists)
    {
        List<byte[]> newer = [];
        foreach (var list in lists)
        {
            bool isNewer;
            try
            {
                isNewer = ValueLineageCodec.Read(list).NewerFormat;
            }
            catch (TswapException)
            {
                continue;
            }
            if (isNewer)
                newer.Add(list.First(e => e.Type == ValueLineageCodec.Type).Data);
        }
        return newer;
    }

    /// <summary>Ruling R8: whether <paramref name="written"/> carries each of <paramref name="newer"/> byte for byte as a <c>0x0103</c>.</summary>
    private static bool CarriesNewerLineages(IReadOnlyList<RecordExtension> written, IReadOnlyList<byte[]> newer) =>
        newer.All(data => written.Any(e => e.Type == ValueLineageCodec.Type && e.Data.AsSpan().SequenceEqual(data)));

    /// <summary>
    /// Ruling R8, the check <see cref="Reindex"/> and <see cref="WriteSnapshot"/> share: a record whose written list wouldn't
    /// carry an input's newer-format lineage byte for byte is refused, nothing written (a no-op for a snapshot, which has
    /// no input).
    /// </summary>
    private static void CheckNewerLineages(string fileName, SecretRecord state, IReadOnlyList<byte[]> newer)
    {
        if (!CarriesNewerLineages(state.Extensions, newer))
            throw new TswapException(NewerLineageRefusal(fileName, state.Name));
    }

    /// <summary>Ruling R8's refusal of a write that would have to update a newer build's value lineage.</summary>
    internal static string NewerLineageRefusal(string fileName, string name) =>
        $"Refused: record {fileName} of '{Validation.Printable(name)}' carries value lineage written by a newer tswap, and this change " +
        "would have to update it. Upgrade tswap on this machine. Nothing was written.";

    public SecretsDb LoadSecrets(byte[] key, TextWriter? warnings = null)
    {
        warnings ??= _warnings;
        _warnings = warnings;
        var loaded = WithSeen(warnings, seen =>
        {
            var records = LoadRecords(key, warnings, seen);
            ReportAll(seen, warnings);
            return records;
        });
        Dictionary<string, Secret> secrets = [];
        var unreadable = loaded.Values.Where(r => r.UnreadableReason is not null).Select(r => r.FileName).ToHashSet(StringComparer.Ordinal);
        foreach (var record in loaded.Values)
        {
            if (record.State is not { Type: not RecordType.Tombstone } state)
                continue;
            try
            {
                secrets[state.Name] = ToSecret(state);
            }
            catch (RecordConflictException ex)
            {
                // Issue #311 ruling: a damaged Fields extension makes this record unreadable, on its own.
                // Loading's merge rejects one first today (RecordMerge.MergeExtensions); this keeps the rule if it doesn't.
                warnings?.WriteLine(UnreadableText(record.FileName, ex.Message));
                unreadable.Add(record.FileName);
            }
        }
        var namesKey = RecordKeyDerivation.DeriveNamesKey(key);
        return new SecretsDb(secrets)
        {
            KeepsPreviousValues = true,
            UnreadableFiles = unreadable.Count == 0 ? null : unreadable.Order(StringComparer.Ordinal).ToList(),
            UnreadableRecord = unreadable.Count == 0
                ? null
                : name =>
                {
                    var file = FilenameHasher.ComputeFilename(namesKey, name);
                    return unreadable.Contains(file) ? file : null;
                },
        };
    }

    /// <summary>
    /// Brief T8 (owner decision, fix round 1): the current value of ONE secret, decrypting only its
    /// record (<c>records/HMAC(K_names, name)</c>) and that record's sync-conflict copies, folded by
    /// the merge rules; no other record is read. Returns null when the secret doesn't exist (no
    /// record, or a tombstone), or <paramref name="previous"/> is asked and there is no previous
    /// value. A record that can't be read or authenticated, or whose copies can't be merged, is a
    /// <see cref="TswapException"/> (fail closed) with the text of the
    /// <see cref="UnreadableRecordException"/> <see cref="OpenSecret"/> throws. Keys are zeroed before
    /// returning, and every value byte array except the copy returned (the caller zeroes that).
    /// <para>
    /// Brief T16-S1: when every file of the record is format 3, only the metadata sections and the
    /// one value section asked for are decrypted (the current value, or with
    /// <paramref name="previous"/> the value a rotation replaced, for a <c>name:previous</c> token),
    /// and the copies are folded on the metadata path (<see cref="RecordMerge.MergeAllMetadata"/>).
    /// A format 2 file has no separate sections, so such a record is decoded whole and merged by
    /// <see cref="RecordMerge.MergeAll"/>, as before. Brief T16-S2: <see cref="OpenSecret"/> plus
    /// <see cref="SecretEntry.DecryptValue"/>.
    /// </para>
    /// </summary>
    public byte[]? ReadSecretValue(string name, byte[] vaultKey, bool previous = false)
    {
        try
        {
            using var entry = OpenSecret(name, vaultKey);
            return entry?.DecryptValue(previous);
        }
        catch (UnreadableRecordException ex)
        {
            // This read's contract is a plain TswapException with exactly this text (the broker shows it).
            throw new TswapException(ex.Message);
        }
    }

    /// <summary>
    /// Brief T16-S2: ONE secret's record (its main file and its conflicted copies), nothing else
    /// read, or null when there is no file. When every file is format 3, the metadata sections are
    /// decrypted and folded (<see cref="RecordMerge.MergeAllMetadata"/>) and <b>no value</b> is
    /// decrypted; <see cref="SecretEntry.DecryptValue"/> opens one version later. A record with any
    /// format 2 file is decoded whole (the only way to read format 2: both its versions are reported
    /// to <see cref="ValueDecrypted"/>) and held until the entry is disposed. A record that can't be
    /// read, or whose copies can't be merged, throws <see cref="UnreadableRecordException"/>.
    /// </summary>
    public SecretEntry? OpenSecret(string name, byte[] vaultKey) => OpenSecret(name, vaultKey, ScanRecords());

    /// <summary>
    /// <see cref="OpenSecret(string, byte[])"/> with a scan of the records folder made earlier
    /// (<see cref="ScanRecords"/>; null: the folder doesn't exist), so a caller opening many secrets
    /// lists the folder once.
    /// </summary>
    internal SecretEntry? OpenSecret(string name, byte[] vaultKey, DirectoryScanResult? scan) =>
        WithSeen(_warnings, seen => OpenSecret(name, vaultKey, scan, forWrite: false, seen));

    /// <param name="forWrite">
    /// Brief T16-S2b (<see cref="OpenForWrite"/>): also observe every authenticated stamp of the
    /// record, note a format 3 record for <see cref="WritesV3"/>, keep the main file's bytes and the
    /// folded copies for the guard and the copy removal, print the full load's notes about this
    /// record (copy notes, a stamp a year ahead), and decode the record whole when only plaintext
    /// can merge its copies.
    /// </param>
    private SecretEntry? OpenSecret(string name, byte[] vaultKey, DirectoryScanResult? scan, bool forWrite, SeenSession? seen)
    {
        ArgumentNullException.ThrowIfNull(vaultKey);
        var namesKey = RecordKeyDerivation.DeriveNamesKey(vaultKey);
        string fileName;
        try
        {
            fileName = FilenameHasher.ComputeFilename(namesKey, name);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(namesKey);
        }
        if (scan is null)
        {
            // Brief T61 (I-5): a missing records folder is an empty scan: every floored record is R2.
            if (ObserveMissing(seen, fileName))
                ReportRecord(seen, fileName, _warnings);
            return null;
        }
        var recordsDir = RecordsDir;
        var mainPath = Path.Combine(recordsDir, fileName);
        var copies = scan.Conflicts
            .Where(c => c.RecordFilename == fileName)
            .OrderBy(c => c.ConflictingFilename, StringComparer.Ordinal)
            .ToList();
        var mainExists = _owner.FileExists(mainPath);
        if (!mainExists && copies.Count == 0)
        {
            if (ObserveMissing(seen, fileName))
                ReportRecord(seen, fileName, _warnings);
            return null;
        }

        // Code review (MiMo A I-1): only a format 2 file (its cleartext format byte) sends the record
        // down the whole-record path. A file that can't be read, or isn't a record of a format this
        // build reads, is no reason to decrypt both versions: an unreadable main file is an
        // unreadable record (as the full load says), an unusable copy is warned about and skipped.
        List<(string File, SyncConflictTool? Tool, byte[] Bytes)> files = [];
        if (mainExists)
        {
            try
            {
                files.Add((fileName, null, _owner.ReadAllBytes(mainPath)));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or TswapException)
            {
                throw new UnreadableRecordException(name, fileName, ex.Message);
            }
        }
        List<string> notes = [];
        foreach (var copy in copies)
        {
            try
            {
                files.Add((copy.ConflictingFilename, copy.Tool, _owner.ReadAllBytes(Path.Combine(recordsDir, copy.ConflictingFilename))));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or TswapException)
            {
                notes.Add(UnusableCopyText(copy.ConflictingFilename, copy.Tool, fileName, ex.Message));
            }
        }
        // The whole-record path reads the copies itself and reports the ones it can't read.
        if (files.Any(f => SecretRecordCodec.FormatVersionOf(f.Bytes) == KeyringFormat.RecordFormatVersionV2))
            return OpenFull(name, fileName, copies, mainExists, vaultKey, forWrite, formatTwo: true, seen);
        if (!forWrite)
        {
            foreach (var note in notes)
                _warnings?.WriteLine(note);
            notes.Clear();
        }
        var entry = OpenFromMetadata(name, fileName, files, vaultKey, forWrite, notes, out var createdEntries, seen);
        var created = createdEntries.Count > 0;
        if (entry is null) // writes only: the copies need their plaintext to merge
            return OpenFull(name, fileName, copies, mainExists, vaultKey, forWrite, formatTwo: false, seen);
        foreach (var note in notes)
            _warnings?.WriteLine(note);
        // Brief T60 (#312), Task 4: per record, the notes (and the R8 warning among them), then the hook.
        if (entry.LineageNewerFormat)
            WarnNewerLineage(fileName, _warnings);
        if (created)
        {
            FoldedInMemory(fileName, createdEntries);
            ConflictCreated?.Invoke(entry.Metadata);
        }
        ReportRecord(seen, fileName, _warnings);
        return entry;
    }

    /// <summary>
    /// Brief T16-S2b: the write session of one command: the marker read once (its warnings as
    /// today), this machine's clock started from <c>LastHlc</c>, and one scan of the records
    /// folder. The records are opened one at a time (<see cref="OpenForWrite"/>) and written
    /// together (<see cref="CommitWrites"/>); nothing else in the folder is read, except the probe
    /// of ruling 3 on a folder without the marker.
    /// </summary>
    internal sealed class WriteSession(byte[] vaultKey, DirectoryScanResult? scan)
    {
        internal byte[] VaultKey { get; } = vaultKey;

        internal DirectoryScanResult? Scan { get; } = scan;

        /// <summary>Brief T61: the session's seen-records view (null: nothing of T61 applies).</summary>
        internal SeenSession? Seen { get; init; }
    }

    /// <summary>Brief T16-S2b: starts a write session (see <see cref="WriteSession"/>).</summary>
    /// <param name="warnings">Where this command's findings go (stderr in the CLI); null: the store's.</param>
    internal WriteSession BeginWrite(byte[] vaultKey, TextWriter? warnings = null)
    {
        ArgumentNullException.ThrowIfNull(vaultKey);
        warnings ??= _warnings;
        _warnings = warnings;
        _highestSeen = Hlc.TryParse(MachineConfig.LastHlc) ?? Hlc.Zero;
        _sawV3 = false;
        ReadMarker(warnings);
        var seen = BeginSeen(warnings);
        return new WriteSession(vaultKey, ScanRecords()) { Seen = seen };
    }

    /// <summary>
    /// Brief T16-S2b: ONE secret's record for a write, nothing else read: <see cref="OpenSecret(string, byte[])"/>
    /// (no value of a format 3 record decrypted; a format 2 record decoded whole), plus what the
    /// write needs: the record's authenticated stamps move this machine's clock, an authenticated
    /// format 3 file selects format 3, the main file's bytes and the folded copies are kept, and
    /// copies that only plaintext can merge are merged by decoding this record whole, as the full
    /// load did. Null: no file. A record that can't be read throws <see cref="UnreadableRecordException"/>.
    /// </summary>
    internal SecretEntry? OpenForWrite(WriteSession session, string name) => OpenSecret(name, session.VaultKey, session.Scan, forWrite: true, session.Seen);

    /// <summary>The records folder's scan, or null when the folder doesn't exist.</summary>
    internal DirectoryScanResult? ScanRecords()
    {
        var recordsDir = RecordsDir;
        return _owner.AsOwner(recordsDir, () => Directory.Exists(recordsDir))
            ? _owner.AsOwner(recordsDir, () => RecordDirectoryScanner.Scan(recordsDir))
            : null;
    }

    private SecretEntry OpenFull(string name, string fileName, List<ConflictWarning> copies, bool mainExists, byte[] vaultKey,
        bool forWrite, bool formatTwo, SeenSession? seen)
    {
        LoadedRecord? main = mainExists ? ReadRecord(fileName, vaultKey) : null;
        using (var fingerprintKeys = FingerprintKeys.Derive(vaultKey))
            main = FoldConflictCopies(fileName, copies, main, vaultKey, fingerprintKeys, _warnings);
        var inputs = main.Inputs ?? [];
        if (main.UnreadableReason is { } reason)
        {
            ZeroValues(inputs);
            if (main.FormatTwoHolding)
                WarnFormatTwoHolding(main, _warnings);
            throw new UnreadableRecordException(name, fileName, reason);
        }
        if (main.State is not { } state)
            throw new UnreadableRecordException(name, fileName, "no readable copy");
        if (forWrite && MaxPhysical(state) > YearAhead())
            _warnings?.WriteLine(YearAheadText(fileName));
        ObserveLoaded(seen, main);
        ReportRecord(seen, fileName, _warnings);
        return new SecretEntry(this, name, fileName, vaultKey, state, inputs, formatTwo)
        {
            MainBytes = main.MainBytes,
            FoldedCopies = main.FoldedCopies ?? [],
            NewerLineages = main.NewerLineages,
        };
    }

    /// <summary>
    /// The metadata path. For a write (<paramref name="forWrite"/>) it returns null instead of
    /// refusing when only plaintext can merge the copies (the caller decodes the record whole), and
    /// queues its notes on <paramref name="notes"/>, which the caller prints only when this path
    /// is the one taken (the whole-record path prints its own).
    /// </summary>
    private SecretEntry? OpenFromMetadata(string name, string fileName, List<(string File, SyncConflictTool? Tool, byte[] Bytes)> files,
        byte[] vaultKey, bool forWrite, List<string> notes, out IReadOnlySet<Stamp> created, SeenSession? seen)
    {
        created = new HashSet<Stamp>();
        List<(RecordMetadata, IReadOnlyDictionary<Stamp, byte[]>)> inputs = [];
        Dictionary<string, (RecordMetadata, IReadOnlyDictionary<Stamp, byte[]>)> decodedByFile = new(StringComparer.Ordinal);
        List<(string Path, byte[] Bytes)> folded = [];
        byte[]? mainBytes = null;
        RecordMetadata? mainMetadata = null;
        List<(string File, SyncConflictTool Tool, Stamp Version)> copyVersions = [];
        foreach (var (file, tool, bytes) in files)
        {
            var isMain = tool is null;
            if (isMain)
                mainBytes = bytes;
            try
            {
                RecordDecrypted?.Invoke(file);
                var decoded = SecretRecordCodec.DecodeMetadataAndSections(bytes, vaultKey)
                    ?? throw new TswapException("it is not a format 3 record");
                if (FilenameHasher.ToFilename(decoded.Metadata.RecordId) != fileName)
                    throw new TswapException(isMain ? "its record id does not match its file name" : "its record id belongs to another record");
                inputs.Add(decoded);
                decodedByFile[file] = decoded;
                if (forWrite)
                {
                    // Ruling 3 and the HLC rules, on authenticated metadata only (fix round 1, A1).
                    _sawV3 = true;
                    Observe(decoded.Metadata.Write.Hlc);
                    Observe(decoded.Metadata.Version.Hlc);
                    foreach (var burn in decoded.Metadata.Burns)
                        Observe(burn.Burn.Hlc);
                }
                if (isMain)
                    mainMetadata = decoded.Metadata;
                else
                {
                    folded.Add((Path.Combine(RecordsDir, file), bytes));
                    copyVersions.Add((file, tool!.Value, decoded.Metadata.Version));
                }
            }
            catch (Exception ex) when (ex is TswapException or CryptographicException)
            {
                if (isMain)
                    throw new UnreadableRecordException(name, fileName, ex is CryptographicException ? "it fails authentication" : ex.Message);
                // The full load's text, sync tool included; a read prints it at once, as before.
                var text = UnusableCopyText(file, tool!.Value, fileName,
                    ex is CryptographicException ? "it can't be decrypted or authenticated" : ex.Message);
                if (forWrite)
                    notes.Add(text);
                else
                    _warnings?.WriteLine(text);
            }
        }
        if (inputs.Count == 0)
            throw new UnreadableRecordException(name, fileName, "no readable copy");

        (RecordMetadata Metadata, IReadOnlyDictionary<Stamp, byte[]> Sealed) merged;
        try
        {
            merged = RecordMerge.MergeAllMetadata(inputs);
        }
        catch (RecordConflictException ex)
        {
            if (forWrite)
                return null;
            // Ruling R8's warning also when the merge refused (the whole-record path warns for a write).
            if (NewerLineagesOf(inputs.Select(i => i.Item1.Extensions)).Count > 0)
                WarnNewerLineage(fileName, _warnings);
            var reason = $"its copies can't be merged ({ex.Message})";
            throw new UnreadableRecordException(name, fileName, reason,
                $"The record of '{Validation.Printable(name)}' can't be read: {reason}. Remove the damaged conflicted copy.");
        }
        // Brief T60 (#312), Task 4: a copy whose current version became a new entry gets the conflict warning, not a note.
        var newEntries = CreatedEntries(inputs.Select(i => i.Item1.Extensions), merged.Metadata.Extensions);
        created = newEntries;
        if (forWrite)
        {
            // The full load's notes about this record, in its order (copies, then the stamp check).
            notes.AddRange(copyVersions.Where(c => !newEntries.Contains(c.Version))
                .Select(c => CopyNote(fileName, name, c.Tool, c.File, c.Version, mainMetadata?.Version)));
            if (MaxPhysical(merged.Metadata) > YearAhead())
                notes.Add(YearAheadText(fileName));
        }
        // Brief T61: what this open authenticated, with the files as read for the save-time check.
        ObserveRecord(seen, fileName, SeenFloor.Observe(merged.Metadata), PersistedLineage.Of(inputs.Select(i => i.Item1)),
            new RecordSnapshot(files.ToDictionary(f => f.File, f => f.Bytes, StringComparer.Ordinal), decodedByFile, null));
        return new SecretEntry(this, name, fileName, vaultKey, merged.Metadata, merged.Sealed)
        {
            MainBytes = mainBytes,
            FoldedCopies = folded,
            NewerLineages = NewerLineagesOf(inputs.Select(i => i.Item1.Extensions)),
        };
    }

    /// <summary>
    /// Brief T16-S2b: writes <paramref name="writes"/> (each on the entry <see cref="OpenForWrite"/>
    /// gave), applying <see cref="SaveSecrets"/>' rules record by record: on a format 3 entry's
    /// metadata and held sections (<see cref="RecordWrites"/>; a new value is sealed here, retained
    /// sections are copied, nothing else is decrypted), on the plaintext of an entry decoded whole
    /// (<see cref="NextRecord"/>), and on nothing for a name without a record. Version and burn
    /// stamps are issued in ordinal name order, then the write stamps in that order, as
    /// <see cref="SaveSecrets"/> does. Every record is checked against its bytes as opened before
    /// the first write (a change refuses the whole commit, nothing written); a newer marker refuses
    /// too. On a folder without the marker whose target is not format 3, the folder is probed
    /// (<see cref="ProbeFormatThree"/>). Returns the metadata of what was written (empty: nothing).
    /// </summary>
    /// <exception cref="TswapException">
    /// A guard or marker refusal; or <c>add</c>'s comparison needs a current value that can't be
    /// decrypted (owner decision 8: <see cref="SecretsDb.UnreadableRecordText"/>, nothing written).
    /// </exception>
    internal IReadOnlyList<RecordMetadata> CommitWrites(WriteSession session, IReadOnlyList<PendingWrite> writes)
    {
        var key = session.VaultKey;
        var origin = OriginId();
        var namesKey = RecordKeyDerivation.DeriveNamesKey(key);
        List<RecordWrite> records = [];
        FingerprintKeys? fingerprintKeys = null;

        Stamp NextStamp()
        {
            var hlc = Hlc.Next(_highestSeen, _time.GetUtcNow().ToUnixTimeMilliseconds());
            _highestSeen = hlc;
            return new Stamp(hlc, origin);
        }

        try
        {
            foreach (var write in writes.OrderBy(w => w.Name, StringComparer.Ordinal))
            {
                var entry = write.Entry;
                var fileName = entry?.FileName ?? FilenameHasher.ComputeFilename(namesKey, write.Name);
                var recordId = FilenameHasher.ComputeRecordId(namesKey, write.Name);
                // Ruling R8: a write that would have to update a newer build's lineage is refused before any file is touched.
                if (entry is { LineageNewerFormat: true } && write is ValueWrite or DeleteWrite or LineageWrite)
                    throw new TswapException(NewerLineageRefusal(fileName, write.Name));
                // Brief T60 Task 3: the entry cap's exemptions.
                var cap = write switch
                {
                    LineageWrite { Edit: ClearEdit } or ValueWrite { RestoredDiscarded: not null } => CapExemption.All,
                    BurnWrite => CapExemption.EntryCount,
                    _ => CapExemption.None,
                };
                // A new life is always format 3 (C-1), so its Fields keeps Since (R14).
                var forceV3 = CarriesEdits(write) || (write is ValueWrite && entry?.Metadata.Type == RecordType.Tombstone);
                if (entry?.Sections is not { } held)
                {
                    // No record, or a record decoded whole: SaveSecrets' own rules on its plaintext.
                    var state = entry?.Decoded;
                    var next = write switch
                    {
                        ValueWrite v => NextRecord(state, recordId, write.Name, v.Value, v.Always, v.Restored, v.Created, v.ImportedBurnAt,
                            v.ImportedBurnReason, origin, NextStamp, v.Fields, v.Who, v.CheckFieldCaps, v.RestoredDiscarded),
                        FieldsWrite f when SetFieldsRecord(state!, f.Edits, f.Who, NextStamp) is var withFields
                            && !withFields.Extensions.SequenceEqual(state!.Extensions) => withFields,
                        BurnWrite b when state is { Type: not RecordType.Tombstone } =>
                            NextRecord(state, recordId, write.Name, state.Value, rotated: false, restored: false, default, DateTime.UnixEpoch,
                                b.Reason, origin, NextStamp),
                        DeleteWrite when state is { Type: not RecordType.Tombstone } live => Tombstone(live, NextStamp()),
                        LineageWrite l when state is not null => EditLineageRecord(state, LineageEditOf(l.Edit, NextStamp)),
                        _ => null,
                    };
                    if (next is null)
                        continue;
                    if (entry is not null && !CarriesNewerLineages(next.Extensions, entry.NewerLineages))
                        throw new TswapException(NewerLineageRefusal(fileName, write.Name));
                    records.Add(new RecordWrite(fileName, next, MainBytes: entry?.MainBytes, Copies: entry?.FoldedCopies, ForceV3: forceV3,
                        Cap: cap, Sets: write is ValueWrite ? EntrySets.FillMissing : EntrySets.Keep) { Refused = RefusedOf(write) });
                    continue;
                }

                var current = entry.Metadata;
                var isLive = current.Type != RecordType.Tombstone;
                RecordMetadata? metadata = null;
                IReadOnlyDictionary<Stamp, byte[]> sections = held;
                switch (write)
                {
                    case ValueWrite v:
                        var keys = fingerprintKeys ??= FingerprintKeys.Derive(key);
                        if (RecordWrites.Next(current, held, recordId, write.Name, () => SameValue(write.Name, entry, v.Value, keys), v.Always,
                                v.Restored, v.Created, v.ImportedBurnAt, v.ImportedBurnReason, origin, NextStamp,
                                version => (SecretRecordCodec.SealValue(recordId, version, v.Value, key), Fingerprinter.Compute(v.Value, keys)),
                                v.Fields, v.Who, v.CheckFieldCaps, classify: () => TswapCore.Totp.ValueKinds.Classify(v.Value), restoredDiscarded: v.RestoredDiscarded)
                            is { } next)
                            (metadata, sections) = next;
                        break;
                    case LineageWrite l:
                        metadata = RecordWrites.EditLineage(current, LineageEditOf(l.Edit, NextStamp));
                        break;
                    case FieldsWrite f:
                        var withFields = RecordWrites.SetFields(current, f.Edits, f.Who, NextStamp);
                        if (!withFields.Extensions.SequenceEqual(current.Extensions))
                            metadata = withFields;
                        break;
                    case BurnWrite b when isLive && current.Burns.All(burn => !burn.Version.Equals(current.Version)):
                        metadata = RecordWrites.Burn(current, NextStamp(), b.Reason);
                        break;
                    case DeleteWrite when isLive:
                        metadata = RecordWrites.Tombstone(current, NextStamp());
                        sections = new Dictionary<Stamp, byte[]>();
                        break;
                }
                if (metadata is null)
                    continue;
                if (!CarriesNewerLineages(metadata.Extensions, entry.NewerLineages))
                    throw new TswapException(NewerLineageRefusal(fileName, write.Name));
                fingerprintKeys ??= FingerprintKeys.Derive(key);
                metadata = WithMissingSets(write.Name, fileName, metadata, sections, key, fingerprintKeys, fillEntries: write is ValueWrite);
                records.Add(new RecordWrite(fileName, null, metadata, sections, entry.MainBytes, entry.FoldedCopies, forceV3, cap) { Refused = RefusedOf(write) });
            }
        }
        finally
        {
            fingerprintKeys?.Dispose();
            CryptographicOperations.ZeroMemory(namesKey);
        }

        var ok = false;
        try
        {
            if (records.Count == 0)
            {
                ok = true;
                return [];
            }
            if (!WritesV3)
                ProbeFormatThree(session);
            var result = WriteAll(records, key, reindex: false, written: null, session.Seen, checkAtSave: true,
                (write, rollback) => SeenFloor.Refusal(write.State?.Name ?? write.Metadata!.Name, rollback,
                    delete: write.Refused == RefusedWrite.Delete, atCap: AtCap(write.State?.Extensions ?? write.Metadata!.Extensions),
                    OperatingSystem.IsWindows()));
            ok = true;
            return result;
        }
        finally
        {
            EndSeen(session.Seen, inFlight: !ok);
        }
    }

    /// <summary>Brief T61: the kind of a staged write for the save-time refusal's lines (null: a burn, which is exempt).</summary>
    private static RefusedWrite? RefusedOf(PendingWrite write) => write switch
    {
        ValueWrite { Restored: true } or ValueWrite { RestoredDiscarded: not null } => RefusedWrite.Restore,
        ValueWrite => RefusedWrite.Value,
        FieldsWrite => RefusedWrite.Fields,
        DeleteWrite => RefusedWrite.Delete,
        LineageWrite => RefusedWrite.Lineage,
        _ => null,
    };

    /// <summary>
    /// Issue #311: a write that carries field edits is written in format 3 whatever the folder's format
    /// (format 2 stores no extensions), as the non-sudo <c>burn</c> converts a format 2 record.
    /// </summary>
    private static bool CarriesEdits(PendingWrite write) => write is FieldsWrite or ValueWrite { Fields.Count: > 0 };

    /// <summary>Brief T60 (#312): a <see cref="LineageWrite"/>'s edit; an acknowledgement takes its stamp now.</summary>
    private static Func<ValueLineage, ValueLineage> LineageEditOf(LineageEdit edit, Func<Stamp> nextStamp)
    {
        switch (edit)
        {
            case AckEdit ack:
                var stamp = nextStamp();
                return lineage => ValueLineageWrites.Acknowledge(lineage, ack.Entries, stamp, ack.By);
            case ClearEdit clear:
                return lineage => ValueLineageWrites.Clear(lineage, clear.Entries);
            default:
                throw new ArgumentOutOfRangeException(nameof(edit));
        }
    }

    /// <summary>
    /// <c>add</c>'s question, without the stored value where possible: the value is the same when the
    /// current version's set is current (<see cref="SecretVariants.IsCurrent"/>) and its base entries
    /// equal the new value's (sound for a record whose set describes its value: UTF-8 decoding of a .NET
    /// string's bytes is injective, and the plain variant's 128-bit HMAC decides; brief T54: form entries
    /// another machine's Unicode library computed differently don't count). Any other set, or
    /// none, can't answer it: that one current value is decrypted and compared (owner decision 6);
    /// when it can't be decrypted, the comparison can't be made and the write refuses (decision 8).
    /// </summary>
    private static bool SameValue(string name, SecretEntry entry, byte[] value, FingerprintKeys keys)
    {
        if (entry.Metadata.Fingerprints is { } stored && SecretVariants.IsCurrent(stored))
            return Fingerprinter.Compute(value, keys).SameBaseEntries(stored);
        byte[]? current;
        try
        {
            current = entry.DecryptValue(previous: false);
        }
        catch (UnreadableRecordException ex)
        {
            throw new TswapException(SecretsDb.UnreadableRecordText(name, ex.FileName));
        }
        try
        {
            return current is not null && current.AsSpan().SequenceEqual(value);
        }
        finally
        {
            if (current is not null)
                CryptographicOperations.ZeroMemory(current);
        }
    }

    /// <summary>
    /// A retained version written without a fingerprint set (only planted records lack one; v0.2+
    /// always writes one) is fingerprinted from its own section, as <see cref="PrepareV3"/> does from
    /// the full load. A section that can't be opened is carried forward without a set (owner
    /// decision 9), with one warning naming only the hashed file: the record stays "not
    /// fingerprinted", so its users keep failing closed as before.
    /// </summary>
    /// <param name="fillEntries">
    /// Brief T60 (#312), Task 3: a value write also fills its entries' missing sets (and, whole-feature review r1, refreshes
    /// an older variant set that isn't current), each from that entry's own section (burn, field, ack and clear writes
    /// carry entries as they are).
    /// </param>
    private RecordMetadata WithMissingSets(string name, string fileName, RecordMetadata metadata, IReadOnlyDictionary<Stamp, byte[]> sections,
        byte[] key, FingerprintKeys keys, bool fillEntries = false)
    {
        var warned = false;
        FingerprintSet? Fill(Stamp version, FingerprintSet? set, IReadOnlyDictionary<Stamp, byte[]>? from = null)
        {
            if (set is not null)
                return set;
            byte[] value;
            try
            {
                value = OpenValueSection(name, fileName, metadata, version, null, from ?? sections, key);
            }
            catch (UnreadableRecordException)
            {
                if (!warned)
                    _warnings?.WriteLine(
                        $"Warning: record {fileName} holds a value version that can't be decrypted, so it was kept as it is without " +
                        "fingerprints; restore the file from a backup or another copy.");
                warned = true;
                return null;
            }
            try
            {
                return Fingerprinter.Compute(value, keys);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(value);
            }
        }
        if (metadata.Type == RecordType.Tombstone)
            return metadata;
        var filled = metadata with
        {
            Fingerprints = Fill(metadata.Version, metadata.Fingerprints),
            PreviousFingerprints = metadata.PreviousVersion is { } previous ? Fill(previous, metadata.PreviousFingerprints) : null,
        };
        // Whole-feature review r1 (GLM Minor): an entry's older variant set that isn't current is stale too, like a missing one.
        static bool Stale(DiscardedValue e) =>
            e.Section.Length > 0 && (e.Fingerprints is null
                || (e.Fingerprints.VariantSetVersion < SecretVariants.CurrentSetVersion && !SecretVariants.IsCurrent(e.Fingerprints)));
        if (!fillEntries || ValueLineageCodec.Read(filled.Extensions).Lineage is not { } lineage || !lineage.Discarded.Any(Stale))
            return filled;
        var entries = lineage.Discarded.Select(e => !Stale(e)
            ? e
            : e with { Fingerprints = Fill(e.Version, null, new Dictionary<Stamp, byte[]> { [e.Version] = e.Section }) ?? e.Fingerprints }).ToList();
        return filled with { Extensions = ValueLineageCodec.With(filled.Extensions, lineage with { Discarded = entries }) };
    }

    /// <summary>
    /// Ruling 3 on a folder without the marker, when this write read no format 3 record of its own:
    /// the scan's files whose cleartext format byte is 3 (main files, then conflicted copies, each in
    /// ordinal order) until one metadata section authenticates, which selects format 3. Only metadata
    /// sections are decrypted (each attempt reported to <see cref="RecordDecrypted"/>); a file that
    /// fails selects nothing and is not warned about (it is not this command's record).
    /// </summary>
    private void ProbeFormatThree(WriteSession session)
    {
        if (session.Scan is not { } scan)
            return;
        var candidates = scan.ValidRecordFilenames.Order(StringComparer.Ordinal)
            .Concat(scan.Conflicts.Select(c => c.ConflictingFilename).Order(StringComparer.Ordinal));
        foreach (var file in candidates)
        {
            byte[] bytes;
            try
            {
                bytes = _owner.ReadAllBytes(Path.Combine(RecordsDir, file));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or TswapException)
            {
                continue;
            }
            if (SecretRecordCodec.FormatVersionOf(bytes) != KeyringFormat.RecordFormatVersion)
                continue;
            try
            {
                RecordDecrypted?.Invoke(file);
                if (SecretRecordCodec.DecodeMetadataAndSections(bytes, session.VaultKey) is not null)
                {
                    _sawV3 = true;
                    return;
                }
            }
            catch (Exception ex) when (ex is TswapException or CryptographicException)
            {
                // Not authenticated: it selects nothing.
            }
        }
    }

    /// <summary>
    /// Brief T16-S2, for <see cref="SecretEntry.DecryptValue"/>: decrypts the value section of
    /// <paramref name="version"/> (one of the store's two value-decryption sites, so it reports to
    /// <see cref="ValueDecrypted"/>) and checks the plaintext against its stored fingerprints, as a
    /// full load checks every copy (ruling 11, validation per input).
    /// </summary>
    internal byte[] OpenValueSection(string name, string fileName, RecordMetadata metadata, Stamp version,
        FingerprintSet? fingerprints, IReadOnlyDictionary<Stamp, byte[]> sections, byte[] vaultKey)
    {
        if (!sections.TryGetValue(version, out var section))
            throw new UnreadableRecordException(name, fileName, "a version is listed without its value section");
        ValueDecrypted?.Invoke(fileName, version);
        byte[] value;
        try
        {
            value = SecretRecordCodec.OpenSealed(metadata.RecordId, version, section, vaultKey);
        }
        catch (Exception ex) when (ex is TswapException or CryptographicException)
        {
            throw new UnreadableRecordException(name, fileName, ex is CryptographicException ? "a value section fails authentication" : ex.Message);
        }
        // T54 fix round 1 (M1): every set of a version this build knows has its base entries checked; a version it
        // doesn't know is taken as is (T16-S1).
        if (fingerprints is { } stored && SecretVariants.IsKnownVersion(stored))
        {
            using var fingerprintKeys = FingerprintKeys.Derive(vaultKey);
            if (!Fingerprinter.Compute(value, fingerprintKeys).SameBaseEntries(stored))
            {
                CryptographicOperations.ZeroMemory(value);
                throw new UnreadableRecordException(name, fileName, "its fingerprints don't match its value");
            }
        }
        return value;
    }

    private static void ZeroValues(IEnumerable<SecretRecord> records)
    {
        foreach (var record in records)
        {
            CryptographicOperations.ZeroMemory(record.Value);
            if (record.Previous is { } p)
                CryptographicOperations.ZeroMemory(p.Value);
        }
    }

    /// <summary>
    /// Brief T16-S2: the metadata of a record decoded whole (format 2), carrying no fingerprints, so
    /// such a record still counts as not fingerprinted wherever it is listed.
    /// </summary>
    internal static RecordMetadata MetadataOf(SecretRecord state) =>
        new(state.RecordId, state.Write, state.Type, state.Version, state.Name, state.CreatedMs, state.Burns,
            Fingerprints: null, state.Previous?.Version, PreviousFingerprints: null, state.Extensions);

    /// <summary>
    /// A record's secret for <see cref="SecretsDb"/>, built on <see cref="SecretInfo.From"/>. Issue #311: with its
    /// live fields (no history, no delete markers; null for none), which <c>export</c> carries.
    /// </summary>
    /// <exception cref="RecordConflictException">The Fields extension can't be decoded (the record is unreadable).</exception>
    internal static Secret ToSecret(SecretRecord state)
    {
        var info = SecretInfo.From(MetadataOf(state))
            ?? throw new InvalidOperationException("A tombstone is no secret.");
        Dictionary<string, string>? fields;
        try
        {
            fields = FieldsCodec.TryGet(state.Extensions)?.Live.ToDictionary(e => e.Name, e => e.Value!, StringComparer.Ordinal);
        }
        catch (TswapException ex) when (ex is not RecordConflictException)
        {
            throw new RecordConflictException($"its fields extension can't be read ({ex.Message})");
        }
        return new Secret(Encoding.UTF8.GetString(state.Value), info.Created, info.Modified, info.BurnedAt, info.BurnReason)
        {
            History = info.History.Count == 0 ? null : info.History,
            Fields = fields is { Count: > 0 } ? fields : null,
            PreviousValue = state.Previous is null ? null : Encoding.UTF8.GetString(state.Previous.Value),
            PreviousBurned = info.PreviousBurned,
        };
    }

    private Dictionary<string, LoadedRecord> LoadRecords(byte[] key, TextWriter? warnings, SeenSession? seen = null)
    {
        _highestSeen = Hlc.TryParse(MachineConfig.LastHlc) ?? Hlc.Zero;
        _sawV3 = false;
        ReadMarker(warnings);
        Dictionary<string, LoadedRecord> loaded = [with(StringComparer.Ordinal)];
        var recordsDir = RecordsDir;
        if (!_owner.AsOwner(recordsDir, () => Directory.Exists(recordsDir)))
        {
            // Brief T61 (I-5): an empty scan: every floored record is R2.
            foreach (var floored in seen?.Floors.Keys ?? [])
                ObserveMissing(seen, floored);
            _loaded = loaded;
            return loaded;
        }

        // Do NOT order by filesystem mtime anywhere here: sync tools rewrite it freely. The only
        // ordering authority is the (HLC, origin) stamp inside each record.
        var scan = _owner.AsOwner(recordsDir, () => RecordDirectoryScanner.Scan(recordsDir));
        var mains = scan.ValidRecordFilenames.ToHashSet(StringComparer.Ordinal);
        var copiesByRecord = scan.Conflicts.GroupBy(c => c.RecordFilename, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.OrderBy(c => c.ConflictingFilename, StringComparer.Ordinal).ToList(), StringComparer.Ordinal);
        using (var fingerprintKeys = FingerprintKeys.Derive(key))
        {
            foreach (var fileName in mains.Concat(copiesByRecord.Keys).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal))
            {
                var main = mains.Contains(fileName) ? ReadRecord(fileName, key) : null;
                loaded[fileName] = FoldConflictCopies(fileName, copiesByRecord.GetValueOrDefault(fileName) ?? [], main, key, fingerprintKeys, warnings);
            }
        }

        foreach (var record in loaded.Values.Where(r => r.UnreadableReason is not null))
        {
            if (record.FormatTwoHolding)
                WarnFormatTwoHolding(record, warnings);
            else
                warnings?.WriteLine(UnreadableText(record.FileName, record.UnreadableReason!));
        }
        var unreadableCount = loaded.Values.Count(r => r.UnreadableReason is not null);
        if (unreadableCount > 0)
            warnings?.WriteLine($"Warning: {unreadableCount} unreadable record(s) in {recordsDir}.");

        // Decision 3, absurd stamps: accepted (merge needs a total order) but reported.
        var yearAhead = YearAhead();
        foreach (var record in loaded.Values.Where(r => r.State is not null && MaxPhysical(r.State) > yearAhead))
            warnings?.WriteLine(YearAheadText(record.FileName));

        // Brief T61: every merged record checked; an unreadable one (R3) raises nothing; a floored name with no file, or
        // with no main file and only unusable copies (R-5's exception), is R2.
        if (seen is not null)
        {
            foreach (var record in loaded.Values)
            {
                if (record.UnreadableReason is not null)
                    continue;
                if (record.State is not null)
                    ObserveLoaded(seen, record);
                else
                    ObserveMissing(seen, record.FileName);
            }
            foreach (var floored in seen.Floors.Keys.Where(f => !loaded.ContainsKey(f)))
                ObserveMissing(seen, floored);
        }
        _loaded = loaded;
        return loaded;
    }

    private static long MaxPhysical(SecretRecord state) =>
        state.Burns.Select(b => b.Burn.Hlc.PhysicalMs).Append(state.Write.Hlc.PhysicalMs).Append(state.Version.Hlc.PhysicalMs).Max();

    private static long MaxPhysical(RecordMetadata metadata) =>
        metadata.Burns.Select(b => b.Burn.Hlc.PhysicalMs).Append(metadata.Write.Hlc.PhysicalMs).Append(metadata.Version.Hlc.PhysicalMs).Max();

    private long YearAhead()
    {
        var nowMs = _time.GetUtcNow().ToUnixTimeMilliseconds();
        const long year = 365L * 24 * 60 * 60 * 1000;
        return nowMs > long.MaxValue - year ? long.MaxValue : nowMs + year;
    }

    // The load-time diagnostics, one text each for the full load and the metadata path (brief T16-S2).

    private static string UnreadableText(string fileName, string reason) =>
        $"Warning: record {fileName} can't be read ({reason}). Its secret is kept as " +
        "present but unknown: commands that need it stop, and nothing overwrites or deletes it. Restore the file " +
        "from a backup or another copy, or wait for the sync to finish.";

    /// <summary>
    /// Ruling R27's load line for a record that R2's false conflict makes unreadable, or null when this command printed
    /// it already (it adds nothing to the set: see <see cref="WarnFormatTwoHolding"/>).
    /// </summary>
    private string? FormatTwoHoldingLine(LoadedRecord record)
    {
        if (_formatTwoWarned.Contains(record.FileName))
            return null;
        var name = Validation.Printable(record.HoldingName ?? "");
        return $"Warning: record {record.FileName} ('{name}') can't be read: {record.UnreadableReason}. This is not damage, and nothing was " +
            $"changed. Upgrade tswap on every machine that shares this folder, then move {string.Join(", ", record.FormatTwoFiles)} out of " +
            "the records folder; keep it until you know it holds nothing you need (it may hold the only copy of a value: to read one, swap " +
            "it back in for the record's other file for a while and change nothing until you swap back, since tswap reads a record whose " +
            $"only file is a conflicted copy). Until then commands that need '{name}' stop.";
    }

    /// <summary>
    /// Ruling R27: writes <see cref="FormatTwoHoldingLine"/> once per record per command; the file goes into the set only
    /// when the line is written to a writer that is neither null nor <see cref="TextWriter.Null"/> (GLM r17 M8).
    /// </summary>
    private void WarnFormatTwoHolding(LoadedRecord record, TextWriter? writer)
    {
        if (FormatTwoHoldingLine(record) is not { } line || writer is null || ReferenceEquals(writer, TextWriter.Null))
            return;
        writer.WriteLine(line);
        _formatTwoWarned.Add(record.FileName);
    }

    private static string YearAheadText(string fileName) =>
        $"Warning: record {fileName} carries a time stamp more than a year ahead of this machine's clock " +
        "(a machine with a wrong clock wrote it). It still orders correctly; check that machine's clock.";

    private static string UnusableCopyText(string copyName, SyncConflictTool tool, string fileName, string reason) =>
        $"Warning: {copyName} ({ToolName(tool)} conflicted copy of record {fileName}) can't be used ({reason}). " +
        "It is kept as it is and never chosen; remove it once you no longer need it.";

    /// <summary>Brief T60 (#312), Task 4: the note now names the record's secret (through <see cref="Validation.Printable"/>, R24).</summary>
    private static string CopyNote(string fileName, string name, SyncConflictTool tool, string copyName, Stamp copyVersion, Stamp? mainVersion) =>
        $"Note: record {fileName} ('{Validation.Printable(name)}') has a {ToolName(tool)} conflicted copy ({copyName}): version {copyVersion} " +
        $"vs {(mainVersion is null ? "no main file" : $"version {mainVersion}")}. Combined by the merge rules; the copy is " +
        "removed the next time this record is written.";

    /// <summary>
    /// Brief T60 (#312), Task 4: the stamps of the merged list's entries that no input held as an entry (a merge that
    /// set a value aside). A list whose lineage can't be read (or is a newer format) adds nothing.
    /// </summary>
    private static HashSet<Stamp> CreatedEntries(IEnumerable<IReadOnlyList<RecordExtension>> inputs, IReadOnlyList<RecordExtension> merged)
    {
        static IEnumerable<Stamp> Entries(IReadOnlyList<RecordExtension> list)
        {
            try
            {
                return ValueLineageCodec.Read(list).Lineage?.Discarded.Select(e => e.Version) ?? [];
            }
            catch (TswapException)
            {
                return [];
            }
        }
        var held = inputs.SelectMany(Entries).ToHashSet();
        return [.. Entries(merged).Where(v => !held.Contains(v))];
    }

    /// <summary>
    /// Brief T60 (#312), Task 4, ruling R8: the load warning for a record one of whose inputs carries a newer-format
    /// lineage, once per record per command (a file goes into the set only when the line is written to a writer that is
    /// neither null nor <see cref="TextWriter.Null"/>, as R27's line, so a line nobody saw silences nothing).
    /// </summary>
    private void WarnNewerLineage(string fileName, TextWriter? writer)
    {
        if (_newerLineageWarned.Contains(fileName) || writer is null || ReferenceEquals(writer, TextWriter.Null))
            return;
        writer.WriteLine(NewerLineageWarning(fileName));
        _newerLineageWarned.Add(fileName);
    }

    private static string NewerLineageWarning(string fileName) =>
        $"Warning: record {fileName} carries value lineage written by a newer tswap; this one keeps it as it is but can't keep, list, " +
        "use or mask the values a merge set aside for that secret ('tswap conflicts' can't show them and redact and run don't mask " +
        "them). Upgrade tswap.";

    /// <summary>Brief T60 (#312), Task 4: a decoded record's metadata with its fingerprint sets, for the display rules.</summary>
    internal static RecordMetadata MetadataWithSets(SecretRecord state) =>
        MetadataOf(state) with { Fingerprints = state.Fingerprints, PreviousFingerprints = state.Previous?.Fingerprints };

    /// <summary>
    /// Decision 4: folds a record's sync-conflict copies into its main file by the merge rules. A
    /// copy that can't be decrypted or authenticated is a warning and is never chosen or deleted. A
    /// main file that can't be read stays unreadable (fail closed): its copies are not used, since
    /// the main file may hold the newest version.
    /// <para>
    /// Brief T16-S1 (ruling 11): every decoded copy (the main file first) is validated
    /// (<see cref="RecordMerge.ValidateFingerprints"/>) and all of them are merged in one
    /// <see cref="RecordMerge.MergeAll"/> call. A conflict there makes the <b>record</b> unreadable
    /// (warned, never merged or overwritten; the main file's bytes are kept for the stale-write
    /// guard). It is deliberately handled apart from the per-copy decode failures below, which only
    /// mean "this copy can't be used" and leave the record readable.
    /// </para>
    /// </summary>
    private LoadedRecord FoldConflictCopies(
        string fileName, List<ConflictWarning> copies, LoadedRecord? main, byte[] key, FingerprintKeys fingerprintKeys, TextWriter? warnings)
    {
        main ??= new LoadedRecord(fileName, null, null, null);
        List<SecretRecord> inputs = main.State is null ? [] : [main.State];
        // Ruling R27: the inputs read from format 2 files, by file name.
        List<string> formatTwoFiles = main.State is not null && main.MainBytes is { } mainBytes
            && SecretRecordCodec.FormatVersionOf(mainBytes) == KeyringFormat.RecordFormatVersionV2 ? [fileName] : [];
        List<(string Path, byte[] Bytes)> folded = [];
        // Brief T60 (#312), Task 4: the copies' notes, printed after the merge (a copy whose current version became a new
        // entry gets the conflict warning instead).
        List<(ConflictWarning Copy, Stamp Version)> notes = [];
        List<(string Name, byte[] Bytes)> skipped = [];
        foreach (var copy in copies)
        {
            var path = Path.Combine(RecordsDir, copy.ConflictingFilename);
            byte[]? bytes = null;
            SecretRecord copyState;
            try
            {
                bytes = _owner.ReadAllBytes(path);
                copyState = DecodeFull(copy.ConflictingFilename, bytes, key);
                if (FilenameHasher.ToFilename(copyState.RecordId) != fileName)
                    throw new TswapException("its record id belongs to another record");
            }
            catch (Exception ex) when (ex is TswapException or CryptographicException or IOException or UnauthorizedAccessException)
            {
                var reason = ex is CryptographicException ? "it can't be decrypted or authenticated" : ex.Message;
                warnings?.WriteLine(UnusableCopyText(copy.ConflictingFilename, copy.Tool, fileName, reason));
                if (bytes is not null)
                    skipped.Add((copy.ConflictingFilename, bytes));
                continue;
            }
            ObserveAll(copyState);
            if (main.UnreadableReason is not null)
                continue;
            notes.Add((copy, copyState.Version));
            inputs.Add(copyState);
            folded.Add((path, bytes));
            if (SecretRecordCodec.FormatVersionOf(bytes) == KeyringFormat.RecordFormatVersionV2)
                formatTwoFiles.Add(copy.ConflictingFilename);
        }
        if (main.UnreadableReason is not null || inputs.Count == 0)
            return main with { FoldedCopies = folded, SkippedCopies = skipped };
        var newer = NewerLineagesOf(inputs.Select(i => i.Extensions));
        var name = inputs[0].Name;

        // Outside the per-copy catch above: a conflict is about the record, not one copy.
        SecretRecord merged;
        try
        {
            foreach (var input in inputs)
                RecordMerge.ValidateFingerprints(input, fingerprintKeys);
            merged = RecordMerge.MergeAll(inputs);
        }
        catch (RecordConflictException ex)
        {
            // Every usable copy's note, before the record's unreadable text (it says which copies were found); no hook.
            foreach (var (copy, version) in notes)
                warnings?.WriteLine(CopyNote(fileName, name, copy.Tool, copy.ConflictingFilename, version, main.State?.Version));
            if (newer.Count > 0)
                WarnNewerLineage(fileName, warnings);
            var result = main with
            {
                State = null,
                // Ruling R27: R2's false conflict is no damage, so its reason is the message alone.
                UnreadableReason = ex.FormatTwoHolding ? ex.Message : $"its copies can't be merged: {ex.Message}; remove the damaged conflicted copy",
                FoldedCopies = null,
                MainState = main.State,
                Inputs = null,
                NewerLineages = newer,
                FormatTwoHolding = ex.FormatTwoHolding,
                FormatTwoFiles = [.. formatTwoFiles.Order(StringComparer.Ordinal)],
                HoldingName = inputs[0].Name,
            };
            // Brief T60, R27 (GLM r17 M5): no caller zeroes a conflicted fold's decoded plaintexts, so zero them here
            // (R1's unsealed plaintexts are the same arrays). Only MainState's sections are read after a conflict.
            ZeroValues(inputs);
            return result;
        }
        // Brief T60 (#312), Task 4: per record, the notes, the R8 warning, then the hook.
        var created = CreatedEntries(inputs.Select(i => i.Extensions), merged.Extensions);
        foreach (var (copy, version) in notes.Where(n => !created.Contains(n.Version)))
            warnings?.WriteLine(CopyNote(fileName, name, copy.Tool, copy.ConflictingFilename, version, main.State?.Version));
        if (newer.Count > 0)
            WarnNewerLineage(fileName, warnings);
        if (created.Count > 0)
        {
            FoldedInMemory(fileName, created);
            ConflictCreated?.Invoke(MetadataWithSets(merged));
        }
        return main with { State = merged, FoldedCopies = folded, MainState = main.State, Inputs = inputs, NewerLineages = newer, SkippedCopies = skipped };
    }

    private LoadedRecord ReadRecord(string fileName, byte[] key)
    {
        var path = Path.Combine(RecordsDir, fileName);
        byte[] bytes;
        try
        {
            bytes = _owner.ReadAllBytes(path);
        }
        catch (Exception ex) when (ex is TswapException or IOException or UnauthorizedAccessException)
        {
            return new LoadedRecord(fileName, null, null, ex.Message);
        }
        // Fix round 1 (A1): stamps move this machine's clock only once the record authenticates
        // (ObserveAll below); a planted header could otherwise push LastHlc anywhere.
        try
        {
            var state = DecodeFull(fileName, bytes, key);
            if (FilenameHasher.ToFilename(state.RecordId) != fileName)
                return new LoadedRecord(fileName, bytes, null, "its record id does not match its file name");
            ObserveAll(state);
            return new LoadedRecord(fileName, bytes, state, null, MainState: state);
        }
        catch (Exception ex) when (ex is TswapException or CryptographicException)
        {
            return new LoadedRecord(fileName, bytes, null, ex is CryptographicException ? "it fails authentication" : ex.Message);
        }
    }

    /// <summary>
    /// Decodes a whole record file (every value it holds), noting a format 3 file for
    /// <see cref="WritesV3"/> and reporting the decryptions to the test seams.
    /// </summary>
    private SecretRecord DecodeFull(string file, byte[] bytes, byte[] key)
    {
        RecordDecrypted?.Invoke(file);
        var state = SecretRecordCodec.Decode(bytes, key);
        // Ruling 3 ("has read any v3 record"): only a format 3 record that decoded counts (fix round 1);
        // a damaged file carrying a format 3 byte selects nothing.
        if (SecretRecordCodec.FormatVersionOf(bytes) == KeyringFormat.RecordFormatVersion)
            _sawV3 = true;
        if (ValueDecrypted is { } seam)
        {
            if (state.Type != RecordType.Tombstone)
                seam(file, state.Version);
            if (state.Previous is { } previous)
                seam(file, previous.Version);
        }
        return state;
    }

    /// <summary>
    /// Ruling 3: reads the vault folder's <see cref="RecordFormatMarkerFileName"/> (a UTF-8 BOM and
    /// surrounding whitespace, CR/LF included, are ignored). A number of 3 or more is kept; anything
    /// else is a warning with a repair hint and counts as absent.
    /// </summary>
    private void ReadMarker(TextWriter? warnings)
    {
        _markerFormat = null;
        _markerText = null;
        var path = RecordFormatMarkerFile;
        if (!_owner.FileExists(path))
            return;
        string text;
        try
        {
            ReadOnlySpan<byte> bytes = _owner.ReadAllBytes(path);
            if (bytes.StartsWith((ReadOnlySpan<byte>)[0xEF, 0xBB, 0xBF]))
                bytes = bytes[3..];
            text = Encoding.UTF8.GetString(bytes).Trim();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or TswapException)
        {
            warnings?.WriteLine($"Warning: the vault folder's {RecordFormatMarkerFileName} marker can't be read ({ex.Message}); it is ignored.");
            return;
        }
        // Digits only: a number of 3 or more is a format; one too large for an int is still a number
        // above 3 (fix round 1), so it refuses writes like any other newer format.
        if (text.Length > 0 && text.All(char.IsAsciiDigit))
        {
            var fits = int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var format);
            if (!fits || format >= KeyringFormat.RecordFormatVersion)
            {
                _markerFormat = fits ? format : int.MaxValue;
                _markerText = text;
                return;
            }
        }
        warnings?.WriteLine(
            $"Warning: the vault folder's {RecordFormatMarkerFileName} marker ({path}) doesn't hold a record format this tswap " +
            "understands, so it is ignored (records are written in format 2 unless a format 3 record is read). If this vault " +
            "was reindexed, write 3 into it; otherwise delete it.");
    }

    /// <summary>
    /// Ruling 3: the record format the vault folder's marker names (3, or a newer one), or null when
    /// it is absent or not understood (warned about on <paramref name="warnings"/>). Reads only.
    /// </summary>
    public int? ReadFormatMarker(TextWriter? warnings = null)
    {
        ReadMarker(warnings ?? _warnings);
        return _markerFormat;
    }

    /// <summary>
    /// Ruling 3: writes the vault folder's marker (<c>3</c>) through the file layer (as the folder's
    /// owner, mode 0600, atomically and durably). From then on every machine sharing the folder
    /// writes format 3. <c>vault reindex</c> writes it after every record succeeded; <c>init</c> and
    /// <c>migrate --to-records</c> create new vaults with it; <c>vault merge</c> copies it from a
    /// reindexed copy.
    /// </summary>
    public void WriteFormatMarker()
    {
        TightenModes();
        _owner.CreateDirectory(VaultDir);
        _owner.WriteDurable(RecordFormatMarkerFile, Encoding.UTF8.GetBytes($"{KeyringFormat.RecordFormatVersion}\n"));
        _markerFormat = KeyringFormat.RecordFormatVersion;
    }

    /// <summary>
    /// Brief T16-S1 (<c>sudo tswap vault reindex</c>): rewrites every record that isn't already
    /// current as format 3 with fingerprints, each with a new write stamp, so it merges like any other
    /// write; tombstones become format 3 metadata-only records. A record is current (ruling 9) when its
    /// main file is format 3, it has no conflicted copies, its retained values carry fingerprint sets of
    /// this build's variant-set version (or newer), and its merged state and sections equal the main
    /// file's: anything else is rewritten, which also folds a lingering format 2 copy and converges two
    /// machines' sections. Value sections are copied where they exist; a value read from format 2 is
    /// sealed now. Refuses before writing anything when a record can't be read. The marker is written
    /// last, so "marker present" means a reindex finished once; a run interrupted midway is finished by
    /// running it again (the records already rewritten are current by then).
    /// </summary>
    public ReindexResult Reindex(byte[] vaultKey) => WithSeen(_warnings, seen => Reindex(vaultKey, seen));

    private ReindexResult Reindex(byte[] vaultKey, SeenSession? seen)
    {
        var loaded = LoadRecords(vaultKey, _warnings, seen);
        ReportAll(seen, _warnings);
        if (_markerFormat > KeyringFormat.RecordFormatVersion)
            throw NewerFormatMarker();
        var unreadable = loaded.Values.Where(r => r.UnreadableReason is not null).Select(r => r.FileName).Order(StringComparer.Ordinal).ToList();
        if (unreadable.Count > 0)
            throw new TswapException(
                $"Refusing to reindex: {unreadable.Count} record(s) can't be read ({string.Join(", ", unreadable)}). Restore each from a " +
                "backup or another copy, wait for the sync to finish, or delete it, then run the reindex again. Nothing was written.");
        // Brief T61: R1 records refuse the reindex (an R2 one gets no file written).
        var older = seen?.Records.Values.Where(o => o.Check.Rollback == Rollback.Older).Select(o => o.FileName).Order(StringComparer.Ordinal).ToList() ?? [];
        if (older.Count > 0)
            throw new TswapException(SeenFloor.ReindexRefusal(older, OperatingSystem.IsWindows()));

        List<(string FileName, SecretRecord State)> writes = [];
        int alreadyCurrent = 0, tombstones = 0;
        foreach (var record in loaded.Values.OrderBy(r => r.FileName, StringComparer.Ordinal))
        {
            if (record.State is not { } state)
                continue; // no main file and no usable copy: nothing to rewrite
            if (state.Type == RecordType.Tombstone)
                tombstones++;
            if (IsCurrent(record, vaultKey))
            {
                alreadyCurrent++;
                continue;
            }
            CheckNewerLineages(record.FileName, state, record.NewerLineages);
            writes.Add((record.FileName, state));
        }
        WriteRecords(writes, vaultKey, loaded, reindex: true, seen: seen, checkAtSave: true,
            refusal: (write, _) => SeenFloor.ReindexRefusal([write.FileName], OperatingSystem.IsWindows()));
        if (_markerFormat != KeyringFormat.RecordFormatVersion)
            WriteFormatMarker();
        return new ReindexResult(writes.Count, alreadyCurrent, tombstones);
    }

    /// <summary>Ruling 9: a record <see cref="Reindex"/> leaves as it is.</summary>
    private static bool IsCurrent(LoadedRecord record, byte[] vaultKey)
    {
        if (record.FoldedCopies is { Count: > 0 } || record.MainBytes is null || record.MainState is not { } main || record.State is not { } state)
            return false;
        if (SecretRecordCodec.FormatVersionOf(record.MainBytes) != KeyringFormat.RecordFormatVersion)
            return false;
        if (!state.SameState(main) || !SameSections(state.Sealed, main.Sealed))
            return false;
        // Brief T60 (#312), Task 3: an entry without a set, unsealed, or with a set that isn't current by metadata alone
        // (no plaintext for LacksFormsOf), tombstones included.
        if (ValueLineageCodec.Read(state.Extensions).Lineage is { } lineage
            && lineage.Discarded.Any(e => e.Section.Length == 0 || e.Fingerprints is not { } set
                || (set.VariantSetVersion < SecretVariants.CurrentSetVersion && !SecretVariants.IsCurrent(set))))
            return false;
        if (state.Type == RecordType.Tombstone)
            return true;
        // Brief T58: a ValueKinds extension that disagrees with a retained value's kind is rewritten (marked).
        if (!ReferenceEquals(ValueKindsFromValues(state), state.Extensions))
            return false;
        using var keys = FingerprintKeys.Derive(vaultKey);
        return CurrentSet(state.Fingerprints, state.Value) && (state.Previous is null || CurrentSet(state.Previous.Fingerprints, state.Previous.Value));

        // T54 fix round 1 (GLM Minor 1): with the value known, a set missing form kinds this machine computes (written
        // where normalising is a no-op) is not current either.
        bool CurrentSet(FingerprintSet? set, byte[] value) =>
            set is not null && (set.VariantSetVersion >= SecretVariants.CurrentSetVersion || SecretVariants.IsCurrent(set))
            && !SecretVariants.LacksFormsOf(set, value, keys);
    }

    private TswapException NewerFormatMarker() => new(
        $"This vault folder was written by a newer tswap: its {RecordFormatMarkerFileName} marker says record format " +
        $"{_markerText ?? _markerFormat?.ToString(CultureInfo.InvariantCulture)}, and this build writes formats {KeyringFormat.RecordFormatVersionV2} and {KeyringFormat.RecordFormatVersion} " +
        "only. Upgrade tswap before changing this vault; nothing was written.");

    private void Observe(Hlc hlc) => _highestSeen = Hlc.Max(_highestSeen, hlc);

    private void ObserveAll(SecretRecord state)
    {
        Observe(state.Write.Hlc);
        Observe(state.Version.Hlc);
        foreach (var burn in state.Burns)
            Observe(burn.Burn.Hlc);
    }

    public void SaveSecrets(SecretsDb db, byte[] key)
    {
        var loaded = _loaded ?? LoadRecords(key, _warnings);
        // Fix round 2: a secret missing from the database passed in becomes a tombstone. One per save
        // is a 'delete'; more looks like an empty or partial database being saved by mistake, which
        // would delete the shared vault, so it is refused before anything is written.
        var missing = loaded.Values.Count(r => r.State is { Type: not RecordType.Tombstone } s && !db.Secrets.ContainsKey(s.Name));
        if (missing > 1)
            throw new TswapException(
                $"Refusing to save: this would delete {missing} secrets at once, which looks like an empty or partial database " +
                "being saved, not a deliberate delete. Nothing was written. Delete secrets one at a time with 'sudo tswap delete <name>'.");

        var origin = OriginId();
        var namesKey = RecordKeyDerivation.DeriveNamesKey(key);
        List<(string FileName, SecretRecord State)> writes = [];
        HashSet<string> newLives = new(StringComparer.Ordinal);

        Stamp NextStamp()
        {
            var hlc = Hlc.Next(_highestSeen, _time.GetUtcNow().ToUnixTimeMilliseconds());
            _highestSeen = hlc;
            return new Stamp(hlc, origin);
        }

        foreach (var (name, secret) in db.Secrets.OrderBy(kv => kv.Key, StringComparer.Ordinal))
        {
            var fileName = FilenameHasher.ComputeFilename(namesKey, name);
            loaded.TryGetValue(fileName, out var current);
            if (current?.UnreadableReason is not null)
                throw Unreadable(name, fileName);
            var next = NextRecord(current?.State, FilenameHasher.ComputeRecordId(namesKey, name), name, Encoding.UTF8.GetBytes(secret.Value),
                secret.Rotated, secret.Restored, secret.Created, secret.BurnedAt, secret.BurnReason, origin, NextStamp);
            if (next is null)
                continue;
            // Ruling R8 (fail closed): a value write is refused on a newer build's lineage; a burn keeps its bytes or is refused.
            if (current is { NewerLineages.Count: > 0 }
                && (!next.Version.Equals(current.State?.Version) || !CarriesNewerLineages(next.Extensions, current.NewerLineages)))
                throw new TswapException(NewerLineageRefusal(fileName, name));
            writes.Add((fileName, next));
            // Brief T60 (#312), C-1 (owner ruling 2026-12-01): a new life is always format 3, as CommitWrites writes it, so
            // its Fields keeps Since (R14).
            if (current?.State is { Type: RecordType.Tombstone })
                newLives.Add(fileName);
        }

        foreach (var current in loaded.Values)
        {
            if (current.State is not { Type: not RecordType.Tombstone } state || db.Secrets.ContainsKey(state.Name))
                continue;
            if (current.NewerLineages.Count > 0)
                throw new TswapException(NewerLineageRefusal(current.FileName, state.Name));
            writes.Add((current.FileName, Tombstone(state, NextStamp())));
        }

        WriteRecords(writes, key, loaded, forceV3: newLives);
    }

    /// <summary>
    /// The record one secret's save writes, or null when nothing changed: <see cref="SaveSecrets"/>'s
    /// per-secret rules, shared with the per-record write path (brief T16-S2b). A new value version
    /// is written when there is no live record, when <paramref name="rotated"/> (rotate, restore),
    /// or when <paramref name="value"/> differs; otherwise a burn is added when
    /// <paramref name="burnedAt"/> is set and the current version has none. Stamps come from
    /// <paramref name="nextStamp"/> only when something is written; the write stamp is left zero.
    /// </summary>
    /// <param name="state">The merged record as loaded (null: no record).</param>
    /// <param name="restored"><c>restore</c>: the previous value's burns become outstanding again on the new version.</param>
    /// <param name="created">The creation time of a secret that has no live record (its record's own is kept otherwise).</param>
    /// <param name="burnedAt">A burn to add: on the current version (burn), or on the new version with this time (import).</param>
    /// <param name="edits">
    /// Issue #311: field edits written with the value (stamped after the new version), or, when the value
    /// is the same, as a metadata-only field write (<see cref="SetFieldsRecord"/>).
    /// </param>
    internal static SecretRecord? NextRecord(SecretRecord? state, byte[] recordId, string name, byte[] value, bool rotated, bool restored,
        DateTime created, DateTime? burnedAt, string? burnReason, byte[] origin, Func<Stamp> nextStamp,
        IReadOnlyList<FieldEdit>? edits = null, FieldWho? who = null, bool checkFieldCaps = true, Stamp? restoredDiscarded = null)
    {
        SecretRecord? next = null;
        if (state is null || state.Type == RecordType.Tombstone || rotated || !state.Value.AsSpan().SequenceEqual(value))
        {
            // A new value version (create, add, rotate, import): it supersedes the old version,
            // so an outstanding burn of that version becomes history.
            var version = nextStamp();
            var burns = (state?.Burns ?? []).ToList();
            // Fix round 1, B: the value this version replaces is kept (one level).
            var live = state is { Type: not RecordType.Tombstone };
            // Brief T16-S1: the replaced value keeps its fingerprints and its sealed section
            // (copied, never encrypted again).
            var previous = live ? new PreviousValue(state!.Version, state.Value, state.Fingerprints) : null;
            IReadOnlyDictionary<Stamp, byte[]>? sealedPrevious = live && state!.Sealed is { } sealedSections
                && sealedSections.TryGetValue(state.Version, out var previousSection)
                    ? new Dictionary<Stamp, byte[]> { [state.Version] = previousSection }
                    : null;
            // restore: the previous value comes back with its burn outstanding again (it is
            // still compromised), keeping the original burn's time and reason.
            if (restored && live && state!.Previous is { } restoredFrom)
                foreach (var burn in state.Burns.Where(b => b.Version.Equals(restoredFrom.Version)).ToList())
                    burns.Add(new BurnEntry(version, burn.Burn, burn.Reason));
            // Brief T60 (#312): restore --discarded issues the entry's own burn again, not the previous value's.
            var oldLineage = state is null ? null : ValueLineageCodec.Read(state.Extensions).Lineage;
            if (restoredDiscarded is { } restoredEntry
                && oldLineage?.Discarded.FirstOrDefault(e => e.Version.Equals(restoredEntry))?.Burn is { } entryBurn)
                burns.Add(new BurnEntry(version, entryBurn.Stamp, entryBurn.Reason));
            // An imported burned secret keeps its original burn time (fix round 1, C).
            if (burnedAt is { } at)
                burns.Add(new BurnEntry(version, new Stamp(new Hlc(UnixMs(at), 0), origin), burnReason));
            var createdMs = state is { Type: not RecordType.Tombstone }
                ? state.CreatedMs
                : new DateTimeOffset(DateTime.SpecifyKind(created, DateTimeKind.Utc)).ToUnixTimeMilliseconds();
            next = new SecretRecord(recordId, Stamp.Zero, RecordType.Value, version, name, createdMs, value, burns, previous)
            {
                // Ruling 6: unknown extensions survive every rewrite. Issue #311: a new life gets a fresh
                // Fields anchor (Since = this version), then the edits, stamped after the version.
                // Brief T60 (#312), Task 3: then the value lineage per the write table.
                Extensions = ValueLineageCodec.With(TswapCore.Totp.ValueKinds.ForNewVersion(
                    FieldEdits.ForWrite(state?.Extensions ?? [], live ? null : version, edits, who, nextStamp, name, checkFieldCaps),
                    version, TswapCore.Totp.ValueKinds.Classify(value), live ? state!.Version : null),
                    ValueLineageWrites.ForNewVersion(oldLineage, state?.Version, live ? state!.Previous?.Version : null,
                        state is { Type: RecordType.Tombstone }, version, restoredDiscarded)),
                Sealed = sealedPrevious,
            };
            next = next with { UnsealedDiscards = CarryUnsealed(state?.UnsealedDiscards, next.Extensions) };
        }
        else
        {
            // The same value: a burn when it has none, then the field edits as a metadata-only write.
            var same = state;
            if (burnedAt is not null && state.OutstandingBurn is null)
                same = state with { Burns = [.. state.Burns, new BurnEntry(state.Version, nextStamp(), burnReason)] };
            if (edits is { Count: > 0 })
                same = SetFieldsRecord(same, edits, who ?? throw new ArgumentNullException(nameof(who)), nextStamp, checkFieldCaps);
            if (!ReferenceEquals(same, state) && !(same.Burns.SequenceEqual(state.Burns) && same.Extensions.SequenceEqual(state.Extensions)))
                next = same with { UnsealedDiscards = CarryUnsealed(state.UnsealedDiscards, same.Extensions) };
        }
        return next is null ? null : RecordMerge.Normalize(next);
    }

    /// <summary>
    /// Issue #311: <see cref="RecordWrites.SetFields"/> on a record held as plaintext (decoded whole: a
    /// format 2 record, or copies only plaintext can merge): the edits applied to its <c>Fields</c>
    /// extension, everything else kept; the write stamp is the commit's.
    /// </summary>
    /// <exception cref="TswapException"><paramref name="state"/> is a tombstone (<c>No secret 'NAME'.</c>), or a refusal of <see cref="FieldEdits.Apply"/>.</exception>
    internal static SecretRecord SetFieldsRecord(SecretRecord state, IReadOnlyList<FieldEdit> edits, FieldWho who, Func<Stamp> nextStamp,
        bool checkCaps = true)
    {
        if (state.Type == RecordType.Tombstone)
            throw new TswapException($"No secret '{state.Name}'.");
        var extensions = FieldEdits.ForWrite(state.Extensions, null, edits, who, nextStamp, state.Name, checkCaps);
        return state with { Extensions = extensions, UnsealedDiscards = CarryUnsealed(state.UnsealedDiscards, extensions) };
    }

    /// <summary>
    /// Brief T60 (#312), ruling R1: the unsealed plaintexts a write carries from <paramref name="unsealed"/> (its state's
    /// <see cref="SecretRecord.UnsealedDiscards"/>): those of the unsealed entries the written lineage
    /// (<paramref name="extensions"/>) still holds, by reference; null when none.
    /// </summary>
    internal static IReadOnlyDictionary<Stamp, byte[]>? CarryUnsealed(IReadOnlyDictionary<Stamp, byte[]>? unsealed,
        IReadOnlyList<RecordExtension> extensions)
    {
        if (unsealed is not { Count: > 0 } || ValueLineageCodec.Read(extensions).Lineage is not { } lineage)
            return null;
        Dictionary<Stamp, byte[]> kept = [];
        foreach (var entry in lineage.Discarded)
        {
            if (entry.Section.Length == 0 && unsealed.TryGetValue(entry.Version, out var plaintext))
                kept[entry.Version] = plaintext;
        }
        return kept.Count == 0 ? null : kept;
    }

    /// <summary>
    /// Brief T60 (#312), Task 3: <see cref="RecordWrites.EditLineage"/> on a record held as plaintext (live or a
    /// tombstone): the lineage replaced by <paramref name="edit"/>'s, everything else kept, the unsealed plaintexts of
    /// the entries it still holds carried; null when the encoded list doesn't change.
    /// </summary>
    internal static SecretRecord? EditLineageRecord(SecretRecord state, Func<ValueLineage, ValueLineage> edit)
    {
        var extensions = ValueLineageCodec.With(state.Extensions, edit(ValueLineageCodec.Read(state.Extensions).Lineage ?? ValueLineage.None));
        return extensions.SequenceEqual(state.Extensions)
            ? null
            : state with { Extensions = extensions, UnsealedDiscards = CarryUnsealed(state.UnsealedDiscards, extensions) };
    }

    /// <summary>
    /// The tombstone a delete writes over the live record <paramref name="state"/> (burns kept as
    /// history; no <c>Fields</c> extension, issue #311, and no <c>ValueKinds</c> one, brief T58; every other
    /// extension kept).
    /// </summary>
    internal static SecretRecord Tombstone(SecretRecord state, Stamp version)
    {
        // Brief T60 (#312), Task 3: every entry retired, current and previous superseded.
        var extensions = ValueLineageCodec.With(FieldEdits.ForTombstone(state.Extensions),
            ValueLineageWrites.ForTombstone(ValueLineageCodec.Read(state.Extensions).Lineage, state.Version, state.Previous?.Version, version));
        return RecordMerge.Normalize(state with
        {
            Type = RecordType.Tombstone, Version = version, Value = [], Previous = null, Fingerprints = null, Sealed = null,
            Extensions = extensions, UnsealedDiscards = CarryUnsealed(state.UnsealedDiscards, extensions),
        });
    }

    /// <summary>
    /// Brief T6 decision 8: writes every secret of <paramref name="db"/> as a record into an empty
    /// records folder, keeping its times: the version stamp's physical part is the secret's
    /// <see cref="Secret.Modified"/>, a burn's is its <see cref="Secret.BurnedAt"/>, with this
    /// machine's origin id. Returns the highest HLC written (the new config's <c>LastHlc</c>).
    /// </summary>
    public Hlc WriteSnapshot(SecretsDb db, byte[] key)
    {
        var loaded = LoadRecords(key, _warnings);
        if (loaded.Count > 0)
            throw new InvalidOperationException("WriteSnapshot needs an empty records folder.");
        var origin = OriginId();
        var namesKey = RecordKeyDerivation.DeriveNamesKey(key);
        List<(string FileName, SecretRecord State)> writes = [];
        foreach (var (name, secret) in db.Secrets.OrderBy(kv => kv.Key, StringComparer.Ordinal))
        {
            var version = new Stamp(new Hlc(UnixMs(secret.Modified), 0), origin);
            Observe(version.Hlc);
            List<BurnEntry> burns = [];
            if (secret.BurnedAt is { } burnedAt)
            {
                var burn = new Stamp(new Hlc(UnixMs(burnedAt), 0), origin);
                Observe(burn.Hlc);
                burns.Add(new BurnEntry(version, burn, secret.BurnReason));
            }
            var recordId = FilenameHasher.ComputeRecordId(namesKey, name);
            var value = Encoding.UTF8.GetBytes(secret.Value);
            // Issue #311: the lineage anchor every created record carries (its target is always format 3). Brief T58: a new
            // version sealed from its plaintext, so it gets its ValueKinds entry.
            writes.Add((FilenameHasher.ToFilename(recordId), RecordMerge.Normalize(new SecretRecord(
                recordId, Stamp.Zero, RecordType.Value, version, name, UnixMs(secret.Created), value, burns)
            {
                // Brief T60 (#312), Task 3: a new version with no record (exact from Stamp.Zero).
                Extensions = ValueLineageCodec.With(TswapCore.Totp.ValueKinds.ForNewVersion(FieldsCodec.With([], new FieldSet(version, [])), version,
                    TswapCore.Totp.ValueKinds.Classify(value), replaced: null),
                    ValueLineageWrites.ForNewVersion(null, null, null, false, version, null)),
            })));
        }
        // Ruling R8, the shared check (MiMo r4 I-1): an empty folder has no input, so it never refuses here.
        foreach (var (fileName, state) in writes)
            CheckNewerLineages(fileName, state, loaded.GetValueOrDefault(fileName)?.NewerLineages ?? []);
        WriteRecords(writes, key, loaded);
        return _highestSeen;
    }

    private static long UnixMs(DateTime time) =>
        new DateTimeOffset(time.Kind == DateTimeKind.Unspecified ? DateTime.SpecifyKind(time, DateTimeKind.Utc) : time.ToUniversalTime())
            .ToUnixTimeMilliseconds();

    /// <summary>
    /// Brief T16-S1: every record's metadata, decrypting metadata sections only and no value section
    /// (<see cref="SecretRecordCodec.DecodeMetadata"/>). Conflicted copies fold in all at once by
    /// <see cref="RecordMerge.MergeAllMetadata"/> (the value sections are read from the framing,
    /// still encrypted, and compared by bytes and fingerprints). A record whose main file or any
    /// conflicted copy is format 2 counts as not fingerprinted; with <see cref="FormatTwoRecords.Skip"/>
    /// that file is not decrypted (ruling 12: its version stamp is inside its payload, so this path
    /// can't tell whether it is the newer version) and the record isn't listed. A record that can't
    /// be read, or whose copies can't be merged here, is listed in <see cref="VaultMetadata.Unreadable"/>
    /// and warned about. Reads only.
    /// <para>
    /// Brief T16-S2: with <see cref="FormatTwoRecords.Decode"/> (owner decision 1, for <c>names</c>,
    /// <c>list</c> and <c>burned</c>) exactly the records with a format 2 file are decoded whole, as the
    /// full load does (<see cref="ReadRecord"/>, <see cref="FoldConflictCopies"/>), listed without
    /// fingerprints and counted in <see cref="VaultMetadata.FormatTwoDecoded"/>; their values are
    /// zeroed at once. The warnings are the full load's texts (unreadable records, conflicted copies
    /// with the sync tool's name, stamps more than a year ahead), in its order.
    /// </para>
    /// </summary>
    /// <param name="reportRollbacks">
    /// Brief T61 (Task 2 implementation ruling, Stop 2): false for <c>run</c>'s lookup load, which checks and raises
    /// silently; only an open of a named secret reports its R1/R2 text.
    /// </param>
    public VaultMetadata LoadMetadata(byte[] vaultKey, TextWriter? warnings = null, FormatTwoRecords formatTwo = FormatTwoRecords.Skip,
        bool reportRollbacks = true)
    {
        warnings ??= _warnings;
        return WithSeen(warnings, seen =>
        {
            var metadata = LoadMetadata(vaultKey, warnings, formatTwo, seen);
            if (reportRollbacks)
                ReportAll(seen, warnings);
            return metadata;
        });
    }

    /// <summary><see cref="LoadMetadata(byte[], TextWriter?, FormatTwoRecords)"/> inside an operation's session (Task 2's checks, nothing printed).</summary>
    private VaultMetadata LoadMetadata(byte[] vaultKey, TextWriter? warnings, FormatTwoRecords formatTwo, SeenSession? seen)
    {
        List<RecordMetadata> records = [];
        List<(string FileName, string? Text)> unreadable = [];
        Dictionary<string, IReadOnlyDictionary<Stamp, byte[]>> chosenSections = new(StringComparer.Ordinal);
        int notFingerprinted = 0, olderVariantSet = 0, formatTwoDecoded = 0;
        // Brief T60 (#312), Task 4 (Interfaces): records whose merge had a newer-format lineage among its inputs.
        HashSet<string> newerLineageFiles = new(StringComparer.Ordinal);
        // Brief T60 (#312), Task 5: SkipCountingEntries' names of skipped records whose format 3 files hold entries.
        SortedSet<string> skippedWithEntries = new(StringComparer.Ordinal);
        var recordsDir = RecordsDir;
        if (!_owner.AsOwner(recordsDir, () => Directory.Exists(recordsDir)))
        {
            // Brief T61 (I-5): an empty scan: every floored record is R2.
            foreach (var floored in seen?.Floors.Keys ?? [])
                ObserveMissing(seen, floored);
            MetadataSections = chosenSections;
            return new VaultMetadata(records, 0, 0, []);
        }

        var scan = _owner.AsOwner(recordsDir, () => RecordDirectoryScanner.Scan(recordsDir));
        var mains = scan.ValidRecordFilenames.ToHashSet(StringComparer.Ordinal);
        var copiesByRecord = scan.Conflicts.GroupBy(c => c.RecordFilename, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.OrderBy(c => c.ConflictingFilename, StringComparer.Ordinal).ToList(), StringComparer.Ordinal);
        FingerprintKeys? fingerprintKeys = null;
        try
        {
            foreach (var fileName in mains.Concat(copiesByRecord.Keys).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal))
            {
                var copies = copiesByRecord.GetValueOrDefault(fileName) ?? [];
                byte[]? mainBytes = null;
                string? mainProblem = null;
                if (mains.Contains(fileName))
                {
                    try
                    {
                        mainBytes = _owner.ReadAllBytes(Path.Combine(recordsDir, fileName));
                    }
                    catch (Exception ex) when (ex is TswapException or IOException or UnauthorizedAccessException)
                    {
                        mainProblem = ex.Message;
                    }
                }
                if (mainBytes is not null && SecretRecordCodec.FormatVersionOf(mainBytes) == KeyringFormat.RecordFormatVersionV2)
                {
                    notFingerprinted++;
                    if (formatTwo == FormatTwoRecords.Decode)
                        DecodeFormatTwo(fileName, copies);
                    else if (formatTwo == FormatTwoRecords.SkipCountingEntries)
                    {
                        // The copies aren't read yet on this path: read each here, as the loop below does.
                        // Name and bytes paired as read, so a copy that can't be read shifts nothing (code review t5r1).
                        List<(string Name, byte[] Bytes)> formatThree = [];
                        foreach (var copy in copies)
                        {
                            try
                            {
                                formatThree.Add((copy.ConflictingFilename, _owner.ReadAllBytes(Path.Combine(recordsDir, copy.ConflictingFilename))));
                            }
                            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or TswapException)
                            {
                                WarnUnusableCopy(copy.ConflictingFilename, copy.Tool, fileName, ex.Message);
                            }
                        }
                        CountEntries(fileName, null, formatThree);
                    }
                    continue;
                }

                List<(string Name, SyncConflictTool Tool, byte[] Bytes)> copyBytes = [];
                foreach (var copy in copies)
                {
                    try
                    {
                        copyBytes.Add((copy.ConflictingFilename, copy.Tool, _owner.ReadAllBytes(Path.Combine(recordsDir, copy.ConflictingFilename))));
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or TswapException)
                    {
                        WarnUnusableCopy(copy.ConflictingFilename, copy.Tool, fileName, ex.Message);
                    }
                }
                // Ruling 12: a format 2 copy is never decrypted with Skip; the record is not fingerprinted.
                if (copyBytes.Any(c => SecretRecordCodec.FormatVersionOf(c.Bytes) == KeyringFormat.RecordFormatVersionV2))
                {
                    notFingerprinted++;
                    if (formatTwo == FormatTwoRecords.Decode)
                        DecodeFormatTwo(fileName, copies);
                    else if (formatTwo == FormatTwoRecords.SkipCountingEntries)
                        CountEntries(fileName, mainBytes, [.. copyBytes.Select(c => (c.Name, c.Bytes))]);
                    continue;
                }

                List<(RecordMetadata, IReadOnlyDictionary<Stamp, byte[]>)> inputs = [];
                RecordMetadata? main = null;
                if (mainBytes is not null)
                {
                    mainProblem = ReadMainMetadata(fileName, mainBytes, vaultKey, out var decoded);
                    if (decoded is { } d)
                    {
                        inputs.Add(d);
                        main = d.Metadata;
                    }
                }
                // Brief T60 (#312), Task 4: the copies' notes, printed after the merge.
                List<(string Name, SyncConflictTool Tool, Stamp Version)> notes = [];
                foreach (var (copyName, tool, bytes) in copyBytes)
                {
                    RecordMetadata copyMetadata;
                    try
                    {
                        RecordDecrypted?.Invoke(copyName);
                        var decoded = SecretRecordCodec.DecodeMetadataAndSections(bytes, vaultKey)
                            ?? throw new TswapException("it is not a format 3 record");
                        if (FilenameHasher.ToFilename(decoded.Metadata.RecordId) != fileName)
                            throw new TswapException("its record id belongs to another record");
                        copyMetadata = decoded.Metadata;
                        if (mainProblem is null)
                            inputs.Add(decoded);
                    }
                    catch (Exception ex) when (ex is TswapException or CryptographicException)
                    {
                        WarnUnusableCopy(copyName, tool, fileName, ex is CryptographicException ? "it can't be decrypted or authenticated" : ex.Message);
                        continue;
                    }
                    if (mainProblem is null)
                        notes.Add((copyName, tool, copyMetadata.Version));
                }
                if (mainProblem is not null)
                {
                    unreadable.Add((fileName, UnreadableText(fileName, mainProblem)));
                    continue;
                }
                if (inputs.Count == 0)
                {
                    // Brief T61 (R-5's exception, GLM r3 M-12): no main file and only unusable copies: R2 when floored.
                    ObserveMissing(seen, fileName);
                    continue;
                }

                var recordName = inputs[0].Item1.Name;
                var newer = NewerLineagesOf(inputs.Select(i => i.Item1.Extensions));
                if (newer.Count > 0)
                    newerLineageFiles.Add(fileName);
                (RecordMetadata Metadata, IReadOnlyDictionary<Stamp, byte[]> Sealed) merged;
                try
                {
                    merged = RecordMerge.MergeAllMetadata(inputs);
                }
                catch (RecordConflictException ex)
                {
                    foreach (var (copyName, tool, version) in notes)
                        warnings?.WriteLine(CopyNote(fileName, recordName, tool, copyName, version, main?.Version));
                    if (newer.Count > 0)
                        WarnNewerLineage(fileName, warnings);
                    unreadable.Add((fileName,
                        $"Warning: record {fileName} can't be read: its copies can't be merged ({ex.Message}). Remove the damaged " +
                        "conflicted copy; a full load (any command that writes this record) may still be able to merge them."));
                    continue;
                }
                // Brief T60 (#312), Task 4: per record, the notes, the R8 warning, then the hook.
                var created = CreatedEntries(inputs.Select(i => i.Item1.Extensions), merged.Metadata.Extensions);
                foreach (var (copyName, tool, version) in notes.Where(n => !created.Contains(n.Version)))
                    warnings?.WriteLine(CopyNote(fileName, recordName, tool, copyName, version, main?.Version));
                if (newer.Count > 0)
                    WarnNewerLineage(fileName, warnings);
                if (created.Count > 0)
                {
                    FoldedInMemory(fileName, created);
                    ConflictCreated?.Invoke(merged.Metadata);
                }
                records.Add(merged.Metadata);
                chosenSections[fileName] = merged.Sealed;
                ObserveRecord(seen, fileName, SeenFloor.Observe(merged.Metadata) with { LineageUnknown = newer.Count > 0 },
                    PersistedLineage.Of(inputs.Select(i => i.Item1)));
                var retained = merged.Metadata.RetainedVersions().ToList();
                // Brief T60 (#312), Task 4: an entry without a fingerprint set can't be found by a scan either, so its
                // record (tombstones included) is not fingerprinted: redact and tocomment refuse, the others warn.
                if (retained.Any(v => v.Fingerprints is null) || HasSetLessEntry(merged.Metadata.Extensions))
                    notFingerprinted++;
                if (retained.Any(v => v.Fingerprints is { } set && set.VariantSetVersion < SecretVariants.CurrentSetVersion && !SecretVariants.IsCurrent(set)))
                    olderVariantSet++;
            }
        }
        finally
        {
            fingerprintKeys?.Dispose();
        }
        // Brief T61: a floored name with no file in the scan is R2 (format 2 names skipped by R-6 are in the scan).
        if (seen is not null)
        {
            var present = mains.Concat(copiesByRecord.Keys).ToHashSet(StringComparer.Ordinal);
            foreach (var floored in seen.Floors.Keys.Where(f => !present.Contains(f)))
                ObserveMissing(seen, floored);
        }

        foreach (var (_, text) in unreadable)
        {
            if (text is not null)
                warnings?.WriteLine(text);
        }
        if (unreadable.Count > 0)
            warnings?.WriteLine($"Warning: {unreadable.Count} unreadable record(s) in {recordsDir}.");
        var yearAhead = YearAhead();
        foreach (var record in records.Where(r => MaxPhysical(r) > yearAhead))
            warnings?.WriteLine(YearAheadText(FilenameHasher.ToFilename(record.RecordId)));
        MetadataSections = chosenSections;
        return new VaultMetadata(records, notFingerprinted, olderVariantSet, [.. unreadable.Select(u => u.FileName).Order(StringComparer.Ordinal)])
        {
            FormatTwoDecoded = formatTwoDecoded,
            NewerLineageFiles = newerLineageFiles,
            SkippedWithEntries = [.. skippedWithEntries],
        };

        // Brief T60 (#312), Task 5 (SkipCountingEntries): a skipped record is named when its format 3 main file or any
        // format 3 copy that decodes holds a value a merge set aside (metadata only, no value decrypted). A file that
        // can't be read adds nothing (the record stays not fingerprinted, as with Skip).
        void CountEntries(string fileName, byte[]? main, IReadOnlyList<(string Name, byte[] Bytes)> copyFiles)
        {
            List<RecordMetadata> read = [];
            if (main is not null && SecretRecordCodec.FormatVersionOf(main) != KeyringFormat.RecordFormatVersionV2
                && ReadMainMetadata(fileName, main, vaultKey, out var decoded) is null && decoded is { } d)
                read.Add(d.Metadata);
            foreach (var (copyName, bytes) in copyFiles)
            {
                if (SecretRecordCodec.FormatVersionOf(bytes) == KeyringFormat.RecordFormatVersionV2)
                    continue;
                try
                {
                    RecordDecrypted?.Invoke(copyName);
                    if (SecretRecordCodec.DecodeMetadataAndSections(bytes, vaultKey) is { } copy
                        && FilenameHasher.ToFilename(copy.Metadata.RecordId) == fileName)
                        read.Add(copy.Metadata);
                }
                catch (Exception ex) when (ex is TswapException or CryptographicException)
                {
                    // Can't be read: adds nothing.
                }
            }
            foreach (var metadata in read)
            {
                try
                {
                    if (ValueLineageCodec.Read(metadata.Extensions).Lineage is { Discarded.Count: > 0 })
                    {
                        // By name only (SkippedWithEntries is a list of names): whether the merged record is deleted depends on
                        // its format 2 file too, which may hold the winning version and which this path never decrypts.
                        skippedWithEntries.Add(metadata.Name);
                        return;
                    }
                }
                catch (TswapException)
                {
                    // A malformed lineage adds nothing here; the record stays not fingerprinted. Unreachable for export, whose
                    // full load refuses such a record before this view is read.
                }
            }
        }

        void WarnUnusableCopy(string copyName, SyncConflictTool tool, string fileName, string reason) =>
            warnings?.WriteLine(UnusableCopyText(copyName, tool, fileName, reason));

        // A record with a format 2 file, decoded whole as the full load does; its values zeroed at once.
        void DecodeFormatTwo(string fileName, List<ConflictWarning> copies)
        {
            fingerprintKeys ??= FingerprintKeys.Derive(vaultKey);
            var main = mains.Contains(fileName) ? ReadRecord(fileName, vaultKey) : null;
            var folded = FoldConflictCopies(fileName, copies, main, vaultKey, fingerprintKeys, warnings);
            // Interfaces (GLM r16 I-2): a newer-format input beside a format 2 file, whether the fold merged or refused.
            if (folded.NewerLineages.Count > 0)
                newerLineageFiles.Add(fileName);
            try
            {
                if (folded.FormatTwoHolding)
                {
                    // Ruling R27: the load line, printed by the loop below (null: printed already in this command).
                    var line = FormatTwoHoldingLine(folded);
                    unreadable.Add((fileName, line));
                    if (line is not null && warnings is not null && !ReferenceEquals(warnings, TextWriter.Null))
                        _formatTwoWarned.Add(fileName);
                }
                else if (folded.UnreadableReason is { } reason)
                    unreadable.Add((fileName, UnreadableText(fileName, reason)));
                else if (folded.State is { } state)
                {
                    // Code review (GLM B-2): counted only when it was decrypted whole, not when it failed.
                    formatTwoDecoded++;
                    records.Add(MetadataOf(state));
                    ObserveLoaded(seen, folded);
                }
                else
                    ObserveMissing(seen, fileName);
            }
            finally
            {
                ZeroValues((folded.Inputs ?? []).Concat(folded.State is null ? [] : [folded.State]));
            }
        }
    }

    /// <summary>Brief T60 (#312), Task 4: whether the list's lineage holds an entry without a fingerprint set (a newer format: no).</summary>
    private static bool HasSetLessEntry(IReadOnlyList<RecordExtension> extensions)
    {
        try
        {
            return ValueLineageCodec.Read(extensions).Lineage?.Discarded.Any(e => e.Fingerprints is null) == true;
        }
        catch (TswapException)
        {
            return false;
        }
    }

    /// <summary>
    /// <see cref="LoadMetadata"/>'s format 3 main file: its metadata and sections, or why it can't be read.
    /// </summary>
    private string? ReadMainMetadata(string fileName, byte[] bytes, byte[] vaultKey,
        out (RecordMetadata Metadata, IReadOnlyDictionary<Stamp, byte[]> Sealed)? decoded)
    {
        decoded = null;
        try
        {
            RecordDecrypted?.Invoke(fileName);
            var read = SecretRecordCodec.DecodeMetadataAndSections(bytes, vaultKey)
                ?? throw new TswapException("it is not a format 3 record");
            if (FilenameHasher.ToFilename(read.Metadata.RecordId) != fileName)
                return "its record id does not match its file name";
            decoded = read;
            return null;
        }
        catch (Exception ex) when (ex is TswapException or CryptographicException)
        {
            return ex is CryptographicException ? "it fails authentication" : ex.Message;
        }
    }

    /// <summary>
    /// Brief T6 decision 5 (<c>vault merge</c>): every readable record of this vault folder as its
    /// merged state (conflicted copies folded in), by hashed file name, plus the file names of
    /// records that can't be read. Reads only.
    /// </summary>
    public (IReadOnlyDictionary<string, SecretRecord> States, IReadOnlyList<string> Unreadable) LoadRecordStates(byte[] key, TextWriter? warnings = null)
    {
        var loaded = WithSeen(warnings, seen =>
        {
            var records = LoadRecords(key, warnings, seen);
            ReportAll(seen, warnings);
            return records;
        });
        return (
            loaded.Values.Where(r => r.State is not null).ToDictionary(r => r.FileName, r => r.State!, StringComparer.Ordinal),
            loaded.Values.Where(r => r.UnreadableReason is not null).Select(r => r.FileName).Order(StringComparer.Ordinal).ToList());
    }

    /// <summary>
    /// Brief T6 decision 5 (<c>vault merge</c>): merges <paramref name="incoming"/> states (another
    /// copy of this vault) into this folder by <see cref="RecordMerge"/>, writing only records whose
    /// state or sections change, whose conflicted copies were folded, or (owner decision 2026-11-02)
    /// whose main file isn't format 3 while this folder writes format 3 (a new write stamp; version
    /// and burn stamps are kept, so merging in either direction gives the same states). A record that can't be read here is never overwritten
    /// (a warning). Call after <see cref="LoadSecrets"/> or <see cref="LoadRecordStates"/>; the
    /// stale-write guard applies. Returns how many records were written.
    /// </summary>
    /// <param name="beforeWrite">
    /// Fix round 1 (C): runs after every record's stale-write guard passed and before any record is
    /// written (vault merge saves the keyring there), so a refusal really writes nothing.
    /// </param>
    /// <param name="incomingReadFormat3">
    /// Brief T16-S1 (ruling 3, fix round 1): the other copy's load read a format 3 record
    /// (<see cref="ReadFormat3"/>), so this merge writes format 3: its sections, fingerprints and
    /// extensions aren't dropped (and the next merge doesn't rewrite them again). Decided by the
    /// source format, not by whether a state carries sections (a format 3 tombstone has none).
    /// </param>
    public int MergeRecords(IReadOnlyDictionary<string, SecretRecord> incoming, byte[] key, bool incomingReadFormat3, Action? beforeWrite = null) =>
        WithSeen(_warnings, seen => MergeRecords(incoming, key, incomingReadFormat3, beforeWrite, seen));

    private int MergeRecords(IReadOnlyDictionary<string, SecretRecord> incoming, byte[] key, bool incomingReadFormat3, Action? beforeWrite,
        SeenSession? seen)
    {
        Dictionary<string, LoadedRecord> loaded;
        if (_loaded is { } earlier)
        {
            loaded = earlier;
            // Brief T61: the states as loaded, for the cap lookup only (they were checked and raised by that load).
            if (seen is not null)
                foreach (var record in loaded.Values.Where(r => r.State is not null && r.UnreadableReason is null))
                    seen.AsLoaded[record.FileName] = SeenFloor.Observe(record.State!) with { LineageUnknown = record.NewerLineages.Count > 0 };
        }
        else
        {
            loaded = LoadRecords(key, _warnings, seen);
            ReportAll(seen, _warnings);
        }
        if (incomingReadFormat3)
            _sawV3 = true;
        List<(string FileName, SecretRecord State)> writes = [];
        List<SecretRecord> created = [];
        foreach (var (fileName, state) in incoming.OrderBy(kv => kv.Key, StringComparer.Ordinal))
        {
            ObserveAll(state);
            loaded.TryGetValue(fileName, out var current);
            if (current?.UnreadableReason is not null)
            {
                _warnings?.WriteLine($"Warning: record {fileName} can't be read here, so the other copy's version was not merged into it.");
                continue;
            }
            // Ruling 11: the main file, its conflicted copies and the incoming state, all at once.
            SecretRecord merged;
            try
            {
                merged = RecordMerge.MergeAll([.. current?.Inputs ?? [], state]);
                // Brief T60 (#312), Task 4: an entry this merge created; the hook is raised once the merge is written
                // (code review t4r1 GLM M2, t4r2 GLM Minor 3: a refused or failed merge kept nothing).
                if (CreatedEntries([.. (current?.Inputs ?? []).Select(i => i.Extensions), state.Extensions], merged.Extensions).Count > 0)
                    created.Add(merged);
            }
            catch (RecordConflictException ex)
            {
                _warnings?.WriteLine(ex.FormatTwoHolding
                    // Ruling R27: R2's false conflict is no damage; the way out is a reindex in both folders.
                    ? $"Warning: record {fileName} can't be merged with the other copy's version ({ex.Message}); it was skipped and left as " +
                      "it is. This is not damage: upgrade tswap on every machine that uses either folder, then run " +
                      $"{ConflictDisplay.Elevated("vault reindex", OperatingSystem.IsWindows())} with this release or later in both folders " +
                      "(it rewrites a format 2 record in format 3 and fills missing fingerprint sets, so the merge can compare the two; after " +
                      "it the folder writes only format 3, which tswap 0.1 can't read), then merge again. Until then every merge skips this record."
                    : $"Warning: record {fileName} can't be merged with the other copy's version ({ex.Message}); it was skipped and " +
                      "left as it is. Find the damaged copy (here or in the other folder) and remove it, then merge again.");
                continue;
            }
            // Write when the state differs, when the sections differ from the main file's (so both
            // folders converge on one section), to remove the conflicted copies folded in, or (owner
            // decision 2026-11-02, a fourth trigger) when this folder writes format 3 and the main
            // file isn't format 3, so equal format 2 records (tombstones included) don't keep the
            // folder "not fully fingerprinted" until a reindex.
            if (current?.State is not null && merged.SameState(current.State)
                && SameSections(merged.Sealed, current.MainState?.Sealed) && current.FoldedCopies is not { Count: > 0 }
                && !(WritesV3 && SecretRecordCodec.FormatVersionOf(current.MainBytes ?? []) != KeyringFormat.RecordFormatVersion))
                continue;
            writes.Add((fileName, merged));
        }
        // #458: WriteAll refuses a newer marker too, but only after beforeWrite has saved the keyring.
        if (writes.Count > 0 && _markerFormat > KeyringFormat.RecordFormatVersion)
            throw NewerFormatMarker();
        CheckUnchanged(writes, loaded);
        // Brief T60 (#312), Task 3, before beforeWrite (the keyring save), so a refusal writes nothing at all: ruling R8
        // from this folder's inputs and the incoming record's own list; then the entries sealed as they will be written
        // (Keep: no section opened) and the entry cap measured on them (GLM r14 I-1).
        foreach (var (fileName, merged) in writes)
        {
            var newer = (loaded.GetValueOrDefault(fileName)?.NewerLineages ?? []).Concat(NewerLineagesOf([incoming[fileName].Extensions])).ToList();
            if (!CarriesNewerLineages(merged.Extensions, newer))
                throw new TswapException(NewerLineageRefusal(fileName, merged.Name));
        }
        using (var keys = writes.Any(w => WritesFormatThree(w.State.Extensions, false, false)) ? FingerprintKeys.Derive(key) : null)
        {
            writes = [.. writes.Select(w => WritesFormatThree(w.State.Extensions, false, false)
                ? (w.FileName, PrepareDiscarded(w.State, key, keys!, EntrySets.Keep))
                : w)];
        }
        CheckEntryCaps(writes.Select(w => (w.FileName, w.State.Name, w.State.Extensions, CapExemption.None)), merge: true, seen);
        // Code review t4r2 (GLM Minor 3): the hook only once the merge is written; a refusal by the keyring save or the
        // write's own guard kept nothing. The metadata is taken before the write.
        var kept = created.Select(MetadataWithSets).ToList();
        beforeWrite?.Invoke();
        WriteRecords(writes, key, loaded, seen: seen);
        foreach (var record in kept)
            ConflictCreated?.Invoke(record);
        return writes.Count;
    }

    private static bool SameSections(IReadOnlyDictionary<Stamp, byte[]>? a, IReadOnlyDictionary<Stamp, byte[]>? b)
    {
        if ((a?.Count ?? 0) != (b?.Count ?? 0))
            return false;
        return a is null || b is null || a.All(kv => b.TryGetValue(kv.Key, out var other) && other.AsSpan().SequenceEqual(kv.Value));
    }

    private static TswapException Unreadable(string name, string fileName) => new(
        $"The record holding '{Validation.Printable(name)}' ({fileName}) can't be read: it is damaged, truncated, or still being synced. " +
        "Restore that file from a backup or another copy, or wait for the sync to finish; nothing was changed.");

    /// <summary>
    /// Writes <paramref name="writes"/>: every file is re-read and compared with what this command
    /// loaded first, and any change refuses the whole save before anything is written (decision 6).
    /// Each record gets its own write stamp; <c>LastHlc</c> is saved afterwards.
    /// </summary>
    /// <param name="reindex">
    /// <c>vault reindex</c>: format 3 regardless of the marker, and fingerprint sets of an older
    /// variant-set version are recomputed.
    /// </param>
    /// <param name="forceV3">The records written in format 3 whatever the folder's format (<see cref="SaveSecrets"/>' new lives, C-1).</param>
    private void WriteRecords(List<(string FileName, SecretRecord State)> writes, byte[] key, Dictionary<string, LoadedRecord> loaded, bool reindex = false,
        IReadOnlySet<string>? forceV3 = null, SeenSession? seen = null, bool checkAtSave = false, Func<RecordWrite, Rollback, string>? refusal = null) =>
        WriteAll(
            [.. writes.Select(w => new RecordWrite(w.FileName, w.State, MainBytes: loaded.GetValueOrDefault(w.FileName)?.MainBytes,
                Copies: loaded.GetValueOrDefault(w.FileName)?.FoldedCopies, ForceV3: forceV3?.Contains(w.FileName) == true,
                Sets: reindex ? EntrySets.Recompute : EntrySets.Keep) { CheckAlways = checkAtSave })],
            key, reindex,
            (fileName, bytes, written) => loaded[fileName] = new LoadedRecord(fileName, bytes, written, null, MainState: written, Inputs: [written]),
            seen, checkAtSave, refusal);

    /// <summary>
    /// One record a write writes: a merged state with plaintext (<paramref name="State"/>), or
    /// (brief T16-S2b) format 3 metadata with one held section per retained version; the main file's
    /// bytes it was read as (the guard's reference) and the conflicted copies folded into it.
    /// </summary>
    /// <param name="Cap">Brief T60 (#312), Task 3: which of the entry caps this write is exempt from.</param>
    /// <param name="Sets">Brief T60 (#312), Task 3: which entry sets the plaintext branch's sealing fills (<see cref="PrepareDiscarded"/>).</param>
    private sealed record RecordWrite(string FileName, SecretRecord? State, RecordMetadata? Metadata = null,
        IReadOnlyDictionary<Stamp, byte[]>? Sections = null, byte[]? MainBytes = null, IReadOnlyList<(string Path, byte[] Bytes)>? Copies = null,
        bool ForceV3 = false, CapExemption Cap = CapExemption.None, EntrySets Sets = EntrySets.Keep)
    {
        /// <summary>Brief T61: the staged write's kind for the save-time refusal (null: a burn, exempt, or not a staged write).</summary>
        public RefusedWrite? Refused { get; init; }

        /// <summary>Brief T61: checked at save whatever its kind (<see cref="Reindex"/>'s writes).</summary>
        public bool CheckAlways { get; init; }
    }

    /// <summary>
    /// Brief T60 (#312), Task 3: whether a record is written in format 3: the folder writes it, a reindex, a forced write
    /// (field edits, a new life), or a lineage holding entries or retirements (design §1.4 rule 4).
    /// </summary>
    private bool WritesFormatThree(IReadOnlyList<RecordExtension> extensions, bool reindex, bool forceV3) =>
        WritesV3 || reindex || forceV3 || ValueLineageCodec.ForcesFormatThree(extensions);

    /// <summary>
    /// Brief T60 (#312), Task 3, design §1.4 "Bounds": refuses (nothing written) a record whose lineage holds more than
    /// <see cref="ValueLineageCodec.MaxEntries"/> entries (unless exempt) or whose entries' encoded bytes, summed over the
    /// record (<see cref="ValueLineageCodec.EncodedEntryLength"/>, the lineage header not counted), exceed
    /// <see cref="ValueLineageCodec.MaxEntryBytes"/> (unless <see cref="CapExemption.All"/>). The records are measured
    /// as they will be written: prepared, so never with an unsealed entry. <paramref name="merge"/> picks
    /// <c>vault merge</c>'s text.
    /// </summary>
    internal void CheckEntryCaps(IEnumerable<(string FileName, string Name, IReadOnlyList<RecordExtension> Extensions, CapExemption Cap)> records,
        bool merge, SeenSession? seen = null)
    {
        foreach (var (fileName, name, extensions, cap) in records)
        {
            if (cap == CapExemption.All || ValueLineageCodec.Read(extensions).Lineage is not { } lineage)
                continue;
            if (lineage.Discarded.Any(e => e.Section.Length == 0))
                throw new InvalidOperationException("The entry cap measured a value a merge set aside that isn't sealed yet.");
            var bytes = lineage.Discarded.Sum(e => (long)ValueLineageCodec.EncodedEntryLength(e));
            if ((cap == CapExemption.None && lineage.Discarded.Count > ValueLineageCodec.MaxEntries) || bytes > ValueLineageCodec.MaxEntryBytes)
            {
                // Brief T61 (round 13, ruling c): the rollback variants, decided here for both callers.
                var rolledBack = RolledBackAsLoaded(seen, fileName);
                throw new TswapException(merge ? MergeCapRefusal(name, rolledBack) : CapRefusal(name, rolledBack));
            }
        }
    }

    /// <summary>Task 3's cap text (ruling R11), for every write but <c>vault merge</c>.</summary>
    internal static string CapRefusal(string name, bool rolledBack = false)
    {
        var shown = Validation.Printable(name);
        var windows = OperatingSystem.IsWindows();
        return $"Refused: '{shown}' holds more values a merge set aside than a record can store (64, or 256 KiB). Drop some first with " +
            $"{ConflictDisplay.Elevated($"conflicts --clear {shown}", windows)}{(rolledBack ? RolledBackParenthetical : "")}. " +
            $"{(rolledBack ? SeenFloor.CapOrderSentence(name, windows) + " " : "")}Nothing was written.";
    }

    /// <summary>Brief T61: the rollback variants' parenthetical, straight after the quoted <c>conflicts --clear</c> command.</summary>
    private const string RolledBackParenthetical = " (on a rolled-back record, accept it first)";

    /// <summary><c>vault merge</c>'s cap text (GLM r11 Minor 13): the entries may be only in the other folder, or only appear in the merge.</summary>
    internal static string MergeCapRefusal(string name, bool rolledBack = false)
    {
        var shown = Validation.Printable(name);
        var windows = OperatingSystem.IsWindows();
        return $"Refused: after this merge '{shown}' would hold more values a merge set aside than a record can store (64, or 256 KiB). " +
            $"Drop some first with {ConflictDisplay.Elevated($"conflicts --clear {shown}", windows)}{(rolledBack ? RolledBackParenthetical : "")} on the machine whose " +
            $"folder holds them (this one, or the one the other folder came from), or remove the stale conflicted copies of '{shown}' that " +
            "hold them (the only way when no machine holds them: a backup, or values only this merge would set aside), then merge again. " +
            $"{(rolledBack ? SeenFloor.CapOrderSentence(name, windows) + " " : "")}Nothing was written.";
    }

    /// <summary>
    /// Brief T60 (#312), Task 3: <paramref name="record"/>'s entries ready to encode. Every unsealed entry is sealed from
    /// <see cref="SecretRecord.UnsealedDiscards"/> under its own stamp and fingerprinted from that plaintext (no section
    /// opened); with <see cref="EntrySets.FillMissing"/> (a value write) or <see cref="EntrySets.Recompute"/> (reindex) a
    /// sealed entry's missing set, or an older variant set that isn't current, is filled by opening its section (the plaintext zeroed at once). A section
    /// that won't open keeps its entry without a set, warned once per record as <see cref="WithMissingSets"/> does. The
    /// result has <see cref="SecretRecord.UnsealedDiscards"/> null (GLM r9 M-5); a newer-format lineage is left alone.
    /// </summary>
    private SecretRecord PrepareDiscarded(SecretRecord record, byte[] vaultKey, FingerprintKeys keys, EntrySets sets)
    {
        if (ValueLineageCodec.Read(record.Extensions).Lineage is not { Discarded.Count: > 0 } lineage)
            return record.UnsealedDiscards is null ? record : record with { UnsealedDiscards = null };
        var fileName = FilenameHasher.ToFilename(record.RecordId);
        var warned = false;
        var entries = new List<DiscardedValue>(lineage.Discarded.Count);
        foreach (var entry in lineage.Discarded)
        {
            if (entry.Section.Length == 0)
            {
                var plaintext = record.UnsealedDiscards?.GetValueOrDefault(entry.Version)
                    ?? throw new InvalidOperationException("A value a merge set aside has neither a section nor its plaintext.");
                entries.Add(entry with
                {
                    Section = SecretRecordCodec.SealValue(record.RecordId, entry.Version, plaintext, vaultKey),
                    Fingerprints = SetFor(entry.Fingerprints, plaintext),
                });
                continue;
            }
            // Whole-feature review r1 (GLM Minor): an older variant set is stale on a value write too, like a missing one.
            var stale = entry.Fingerprints is null
                || (sets != EntrySets.Keep && entry.Fingerprints.VariantSetVersion < SecretVariants.CurrentSetVersion
                    && !SecretVariants.IsCurrent(entry.Fingerprints));
            if (sets == EntrySets.Keep || !stale)
            {
                entries.Add(entry);
                continue;
            }
            byte[] value;
            try
            {
                ValueDecrypted?.Invoke(fileName, entry.Version);
                value = SecretRecordCodec.OpenSealed(record.RecordId, entry.Version, entry.Section, vaultKey);
            }
            catch (Exception ex) when (ex is TswapException or CryptographicException)
            {
                if (!warned)
                    _warnings?.WriteLine(
                        $"Warning: record {fileName} holds a value version that can't be decrypted, so it was kept as it is without " +
                        "fingerprints; restore the file from a backup or another copy.");
                warned = true;
                entries.Add(entry);
                continue;
            }
            try
            {
                entries.Add(entry with { Fingerprints = Fingerprinter.Compute(value, keys) });
            }
            finally
            {
                CryptographicOperations.ZeroMemory(value);
            }
        }
        return record with
        {
            Extensions = ValueLineageCodec.With(record.Extensions, lineage with { Discarded = entries }),
            UnsealedDiscards = null,
        };

        // As PrepareV3's For: a set kept unless missing, older on a value write or reindex, or missing forms this plaintext gives.
        FingerprintSet SetFor(FingerprintSet? stored, byte[] plaintext) =>
            stored is not null
            && !(sets != EntrySets.Keep && stored.VariantSetVersion < SecretVariants.CurrentSetVersion && !SecretVariants.IsCurrent(stored))
            && !SecretVariants.LacksFormsOf(stored, plaintext, keys)
                ? stored
                : Fingerprinter.Compute(plaintext, keys);
    }

    /// <summary>Brief T60 (#312), Task 3: an encoded record never holds an empty (unsealed) entry section.</summary>
    private static void AssertSealed(IReadOnlyList<RecordExtension> extensions)
    {
        if (ValueLineageCodec.Read(extensions).Lineage is { } lineage && lineage.Discarded.Any(e => e.Section.Length == 0))
            throw new InvalidOperationException("A record would be written with a value a merge set aside that isn't sealed.");
    }

    /// <summary>
    /// <see cref="WriteRecords"/>' body for either form of record, shared by every write: the newer-marker
    /// refusal, the guard over every record before the first write, the modes, one write stamp each,
    /// the copy removal, <c>LastHlc</c> saved after the writes. Returns what was written, as metadata.
    /// </summary>
    private List<RecordMetadata> WriteAll(IReadOnlyList<RecordWrite> writes, byte[] key, bool reindex, Action<string, byte[], SecretRecord>? written,
        SeenSession? seen = null, bool checkAtSave = false, Func<RecordWrite, Rollback, string>? refusal = null)
    {
        if (writes.Count == 0)
            return [];
        // Ruling 3: a vault folder marked by a newer tswap is never written by this one.
        if (_markerFormat > KeyringFormat.RecordFormatVersion)
            throw NewerFormatMarker();
        var recordsDir = RecordsDir;
        // Brief T61: the one-shot seam before step 1 of the save-time check.
        if (seen is not null && checkAtSave && _beforeSaveCheck is { } beforeSaveCheck)
        {
            _beforeSaveCheck = null;
            beforeSaveCheck();
        }
        CheckUnchanged(writes.Select(w => (w.FileName, w.MainBytes)));
        // Brief T61, steps 2-3: R1 again at save, before T60's sealing and cap (round 13).
        if (seen is not null && checkAtSave && refusal is not null)
            CheckAtSave(seen, writes, key, refusal);

        // Brief T60 (#312), Task 3, before any mode or folder changes: the keys, then the plaintext branch's entries
        // sealed (and their sets filled) for every format 3 write, then the entry cap on those prepared records.
        using var fingerprintKeys = writes.Any(w => WritesFormatThree(w.State?.Extensions ?? w.Metadata?.Extensions ?? [], reindex, w.ForceV3))
            ? FingerprintKeys.Derive(key)
            : null;
        writes = [.. writes.Select(w => w.State is { } state && WritesFormatThree(state.Extensions, reindex, w.ForceV3)
            ? w with { State = PrepareDiscarded(state, key, fingerprintKeys!, w.Sets) }
            : w)];
        CheckEntryCaps(writes.Select(w => (w.FileName, w.State?.Name ?? w.Metadata!.Name, w.State?.Extensions ?? w.Metadata!.Extensions, w.Cap)),
            merge: false, seen);

        TightenModes();
        _owner.CreateDirectory(VaultDir);
        _owner.CreateDirectory(recordsDir);
        var origin = OriginId();
        List<RecordMetadata> result = [];
        foreach (var write in writes)
        {
            var hlc = Hlc.Next(_highestSeen, _time.GetUtcNow().ToUnixTimeMilliseconds());
            _highestSeen = hlc;
            var stamp = new Stamp(hlc, origin);
            byte[] bytes;
            SecretRecord? next = null;
            if (write.Metadata is { } metadata)
            {
                // Held only for a format 3 target, which selected format 3 when it was opened.
                if (!WritesV3)
                    throw new InvalidOperationException("A format 3 record's metadata can only be written in format 3.");
                var stamped = metadata with { Write = stamp };
                AssertSealed(stamped.Extensions);
                bytes = SecretRecordCodec.EncodeV3(stamped, write.Sections!, key);
                result.Add(stamped);
            }
            else
            {
                next = write.State! with { Write = stamp };
                if (WritesFormatThree(next.Extensions, reindex, write.ForceV3))
                {
                    next = PrepareV3(next, fingerprintKeys!, recomputeOlderSets: reindex);
                    AssertSealed(next.Extensions);
                    bytes = SecretRecordCodec.Encode(next, key, KeyringFormat.RecordFormatVersion);
                    next = next with { Sealed = next.Type == RecordType.Tombstone ? null : SecretRecordCodec.SectionsOf(bytes, next) };
                }
                else
                {
                    bytes = SecretRecordCodec.Encode(next, key, KeyringFormat.RecordFormatVersionV2);
                    // What format 2 holds: no fingerprints, extensions or sections.
                    next = next with
                    {
                        Fingerprints = null, Previous = next.Previous is { } p ? p with { Fingerprints = null } : null, Extensions = [], Sealed = null,
                    };
                }
                result.Add(new RecordMetadata(next.RecordId, next.Write, next.Type, next.Version, next.Name, next.CreatedMs, next.Burns,
                    next.Fingerprints, next.Previous?.Version, next.Previous?.Fingerprints, next.Extensions));
            }
            _owner.WriteDurable(Path.Combine(recordsDir, write.FileName), bytes);
            _foldedInMemory.Remove(write.FileName); // the merge, its entries included, is in the main file now
            // Decision 4: the copies merged into what was just written are redundant now.
            if (write.Copies is { Count: > 0 } copies)
                RemoveRedundantCopies(copies);
            if (next is not null)
                written?.Invoke(write.FileName, bytes, next);
            AfterRecordWritten?.Invoke();
        }

        // Brief T61: what was written is authenticated (its lineage persisted); and the vault id with LastHlc (R-8).
        if (seen is not null)
            foreach (var metadata in result)
                seen.Raises.Add((FilenameHasher.ToFilename(metadata.RecordId), SeenFloor.Observe(metadata), PersistedLineage.Of([metadata])));
        var machine = MachineConfig with { LastHlc = _highestSeen.ToString() };
        if (seen is not null)
            machine = WithVaultId(machine, seen.VaultId);
        _machineConfig = machine;
        WriteMachineConfig(machine);
        return result;
    }

    /// <summary>
    /// Brief T16-S1: a record ready for format 3. A retained value without a fingerprint set gets one
    /// computed now from its plaintext (known from the load); with <paramref name="recomputeOlderSets"/>
    /// (<c>vault reindex</c>) so does one with an older variant set. A version that already has a
    /// sealed section keeps it (copied, never encrypted again); one without (new, or read from
    /// format 2) is sealed by the codec. Sections of versions no longer retained are dropped.
    /// </summary>
    internal static SecretRecord PrepareV3(SecretRecord record, FingerprintKeys keys, bool recomputeOlderSets)
    {
        if (record.Type == RecordType.Tombstone)
            return record with { Fingerprints = null, Previous = null, Sealed = null };
        // T54 fix round 1 (GLM Minor 1): with the value known, a set missing form kinds this machine computes is
        // recomputed too, by any write that writes the record from its plaintext.
        FingerprintSet For(byte[] value, FingerprintSet? stored) =>
            stored is not null
            && !(recomputeOlderSets && stored.VariantSetVersion < SecretVariants.CurrentSetVersion && !SecretVariants.IsCurrent(stored))
            && !SecretVariants.LacksFormsOf(stored, value, keys)
                ? stored
                : Fingerprinter.Compute(value, keys);
        var previous = record.Previous is { } p ? p with { Fingerprints = For(p.Value, p.Fingerprints) } : null;
        Dictionary<Stamp, byte[]> sealedSections = [];
        if (record.Sealed is { } existing)
        {
            if (existing.TryGetValue(record.Version, out var current))
                sealedSections[record.Version] = current;
            if (previous is not null && existing.TryGetValue(previous.Version, out var old))
                sealedSections[previous.Version] = old;
        }
        return record with
        {
            Fingerprints = For(record.Value, record.Fingerprints),
            Previous = previous,
            Sealed = sealedSections.Count == 0 ? null : sealedSections,
            // Brief T58: only a reindex (which holds every value) fills in ValueKinds entries for carried versions; any other
            // write leaves the extension as it made it.
            Extensions = recomputeOlderSets ? ValueKindsFromValues(record) : record.Extensions,
        };
    }

    /// <summary>Brief T58: <paramref name="record"/>'s extensions with a <c>ValueKinds</c> entry for each retained value, from the value.</summary>
    private static IReadOnlyList<RecordExtension> ValueKindsFromValues(SecretRecord record) =>
        TswapCore.Totp.ValueKinds.FromValues(record.Extensions, (record.Version, record.Value),
            record.Previous is { } p ? (p.Version, p.Value) : null);

    /// <summary>
    /// Brief T36 (#347): the notice when narrowing changed something; <paramref name="paths"/> are what it changed.
    /// </summary>
    internal static string TightenedNotice(IEnumerable<string> paths) =>
        "Notice: tightened permissions (folders 0700, files 0600; they were readable by others) on: " +
        string.Join(", ", paths) + ". A sync tool may have loosened them (see 'Sync transports' in docs/multi-machine.md).";

    /// <summary>Brief T36: the warning for a vault-folder path another user owns, left as it is.</summary>
    internal static string OwnedByAnotherWarning(string path) => LooseModeTexts.OwnedByAnother(path);

    /// <summary>
    /// Brief T36 (#347): the vault folder part of the narrowing: <see cref="VaultDir"/>, its top-level files
    /// (<c>keyring</c>, <c>record-format</c>, <c>vault-password</c>, anything else there), <see cref="RecordsDir"/> and
    /// every file in it (records and conflicted copies). Never <see cref="ConfigFile"/> or <see cref="ConfigDir"/>,
    /// even when the vault folder is the config folder: they are machine-local and wait for the first write.
    /// </summary>
    private List<string> VaultFolderPaths()
    {
        var vaultDir = VaultDir;
        var recordsDir = RecordsDir;
        List<string> paths = [vaultDir];
        paths.AddRange(_owner.AsOwner(vaultDir, () => Directory.Exists(vaultDir) ? Directory.GetFiles(vaultDir) : []));
        paths.Add(recordsDir);
        paths.AddRange(_owner.AsOwner(recordsDir, () => Directory.Exists(recordsDir) ? Directory.GetFiles(recordsDir) : []));
        // Round-2 review (MiMo Minor-6): macOS and Windows file systems ignore case by default, so two spellings of the
        // config folder must not let config.json into the open-time list.
        var comparison = OperatingSystem.IsLinux() ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;
        string[] configPair = [Path.TrimEndingDirectorySeparator(Path.GetFullPath(ConfigDir)), Path.GetFullPath(ConfigFile)];
        return paths.Where(p => !configPair.Any(c => string.Equals(Path.TrimEndingDirectorySeparator(Path.GetFullPath(p)), c, comparison)))
            .ToList();
    }

    /// <summary>
    /// Narrows each of <paramref name="paths"/> (<see cref="DirectoryOwnerMatcher.Tighten"/>) and writes at most the
    /// notice (when something changed), then one warning per path that another user owns, whose mode the file system
    /// kept, or whose change threw.
    /// </summary>
    private void Narrow(IEnumerable<string> paths)
    {
        List<string> changed = [];
        List<string> warnings = [];
        foreach (var path in paths)
        {
            try
            {
                var result = _owner.Tighten(path);
                if (result == TightenResult.Tightened)
                    changed.Add(path);
                else if (LooseModeTexts.For(result, path, _owner.Modes) is { } warning)
                    warnings.Add(warning);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                warnings.Add(LooseModeTexts.Failed(path, ex));
            }
        }
        if (changed.Count > 0)
            _warnings?.WriteLine(TightenedNotice(changed));
        foreach (var warning in warnings)
            _warnings?.WriteLine(warning);
    }

    /// <summary>
    /// Brief T36 (#347): when a command opens this vault (<see cref="LoadConfig"/>, before the keyring is read), narrows
    /// the vault folder part (<see cref="VaultFolderPaths"/>), reads included: a sync tool may loosen the files at any
    /// time, and on a sync peer most commands are reads. A chmod changes metadata only (no byte, no mtime), so the
    /// stale-write guard, the HLC order and the merge see nothing. Once per store; never for a detached store (a copy
    /// tswap only reads), on Windows, or when privileged (under sudo the first write narrows, as the folder's owner).
    /// </summary>
    private void TightenVaultFolderOnOpen()
    {
        if (_openModesChecked || _detached || OperatingSystem.IsWindows() || _owner.Ownership.IsPrivileged)
            return;
        _openModesChecked = true;
        Narrow(VaultFolderPaths());
    }

    /// <summary>
    /// Decision 10 (#194): before this command's first write, narrows the config dir and config.json, and the vault
    /// folder part (<see cref="VaultFolderPaths"/>) to 0700 / 0600 where they are wider, with one notice naming what
    /// changed. Paths already narrowed when the vault was opened are unchanged now, so this notice typically names only
    /// the config folder. Never through a symlink; Windows: no change.
    /// </summary>
    private void TightenModes()
    {
        if (_modesChecked || _detached || OperatingSystem.IsWindows())
            return;
        _modesChecked = true;
        List<string> candidates = [ConfigDir, ConfigFile];
        if (_machineConfig?.VaultDir is not null)
            candidates.AddRange(VaultFolderPaths());
        Narrow(candidates);
    }

    /// <summary>Decision 6: every record about to be written is unchanged since this command loaded it.</summary>
    private void CheckUnchanged(List<(string FileName, SecretRecord State)> writes, Dictionary<string, LoadedRecord> loaded) =>
        CheckUnchanged(writes.Select(w => (w.FileName, loaded.GetValueOrDefault(w.FileName)?.MainBytes)));

    private void CheckUnchanged(IEnumerable<(string FileName, byte[]? MainBytes)> records)
    {
        foreach (var (fileName, mainBytes) in records)
        {
            var path = Path.Combine(RecordsDir, fileName);
            var onDisk = _owner.FileExists(path) ? TryRead(path) : null;
            GenerationGuard.CheckUnchanged(fileName, mainBytes, onDisk);
        }
    }

    private byte[]? TryRead(string path)
    {
        try
        {
            return _owner.ReadAllBytes(path);
        }
        catch (FileNotFoundException)
        {
            return null;
        }
    }

    /// <summary>
    /// This machine's origin id in the short form <see cref="Stamp.ToString"/> shows (its first 8 hex digits), read from
    /// the machine config alone (no keyring), for the who-record of a field change.
    /// </summary>
    public string ShortOriginId() => ShortId.Of(OriginId());

    /// <summary>Brief T60 (#312), Task 4: this machine's origin id (16 bytes), for the writer's-machine rule of <see cref="ConflictDisplay.Of"/>.</summary>
    public byte[] OwnOriginId() => OriginId();

    private byte[] OriginId()
    {
        try
        {
            var origin = Convert.FromBase64String(MachineConfig.OriginId
                ?? throw new TswapException("Config is corrupted: a record store needs OriginId. Restore config.json from backup."));
            if (origin.Length != KeyringFormat.OriginIdSize)
                throw new FormatException();
            return origin;
        }
        catch (FormatException)
        {
            throw new TswapException("Config is corrupted: OriginId is not 16 bytes of base64. Restore config.json from backup.");
        }
    }

    /// <summary>A new random origin id (base64) for a machine config (decision 1).</summary>
    public static string NewOriginId() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(KeyringFormat.OriginIdSize));
}

/// <summary>
/// Brief T16-S1: what <see cref="RecordVaultStore.Reindex"/> did. <paramref name="Rewritten"/> and
/// <paramref name="AlreadyCurrent"/> together count every record that has a state: one whose main
/// file is absent and whose conflicted copies all can't be used has nothing to rewrite and is
/// counted in neither (its copies are warned about and kept). <paramref name="Tombstones"/> says how
/// many of the counted records are deletes (in either group).
/// </summary>
public sealed record ReindexResult(int Rewritten, int AlreadyCurrent, int Tombstones);

/// <summary>Brief T60 (#312), Task 3: which entry caps a write is exempt from (design §1.4 "Bounds").</summary>
internal enum CapExemption { None, EntryCount, All }

/// <summary>Brief T60 (#312), Task 3: which entry fingerprint sets a write fills when it seals its entries.</summary>
internal enum EntrySets { Keep, FillMissing, Recompute }
