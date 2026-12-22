using System.Security.Cryptography;
using System.Text;
using TswapCore.Fields;
using TswapCore.Fingerprints;
using TswapCore.Keyring;

namespace TswapCore;

/// <summary>
/// Brief T16-S2: the vault as the reading commands see it, decrypting no value they don't use.
/// Lookups come from metadata: <see cref="LoadAll"/> (every record's metadata), or one record at a
/// time through <see cref="RecordVaultStore.OpenSecret(string, byte[])"/> when nothing is loaded or
/// the record wasn't (a format 2 record under <see cref="FormatTwoRecords.Skip"/>). Only
/// <see cref="ResolveToken"/> decrypts, one value version per distinct token, once. The answers and
/// exception texts are <see cref="SecretsDb"/>'s (<see cref="ISecretLookup"/>); an unreadable record
/// names its hashed file (<see cref="SecretsDb.UnreadableRecordText"/>).
/// <para>
/// The view holds a reference to <paramref name="vaultKey"/> (no copy): it works only while the
/// caller keeps the key. <see cref="Dispose"/> zeroes the opened entries (a format 2 record's
/// decoded values) and the names key. Resolved values are strings and can't be zeroed, as before.
/// </para>
/// </summary>
/// <param name="warnings">Where <see cref="LoadAll"/>'s load-time findings go (stderr in the CLI).</param>
public sealed class VaultView(RecordVaultStore store, byte[] vaultKey, TextWriter? warnings) : ISecretLookup, IDisposable
{
    /// <summary>One opened record: its entry (null: no record), or the hashed file of a record that can't be read.</summary>
    private sealed record Opened(SecretEntry? Entry, string? UnreadableFile);

    private readonly Dictionary<string, Opened> _opened = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> _resolved = new(StringComparer.Ordinal);
    private readonly HashSet<string> _formatTwoFiles = new(StringComparer.Ordinal);
    private byte[]? _namesKey;
    private bool _scanned;
    private DirectoryScanResult? _scan;
    private VaultMetadata? _metadata;
    private FormatTwoRecords _loadedWith;
    private Dictionary<string, RecordMetadata>? _byName;
    private HashSet<string>? _unreadable;
    private bool _disposed;

    /// <summary>
    /// Every record's metadata (<see cref="RecordVaultStore.LoadMetadata"/>), loaded once per policy:
    /// with <see cref="FormatTwoRecords.Skip"/> no value is decrypted; with
    /// <see cref="FormatTwoRecords.Decode"/> only the records that have a format 2 file are decoded whole.
    /// </summary>
    /// <param name="quietRollbacks">Brief T61 (Stop 2 ruling): <c>run</c>'s lookup load checks and raises silently.</param>
    public VaultMetadata LoadAll(FormatTwoRecords formatTwo, bool quietRollbacks = false)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_metadata is not null && _loadedWith == formatTwo)
            return _metadata;
        var metadata = store.LoadMetadata(vaultKey, warnings, formatTwo, reportRollbacks: !quietRollbacks);
        _metadata = metadata;
        _loadedWith = formatTwo;
        // Names are unique: every format binds a record's name to its record id, and the id to its file.
        _byName = metadata.Records.ToDictionary(r => r.Name, StringComparer.Ordinal);
        _unreadable = metadata.Unreadable.ToHashSet(StringComparer.Ordinal);
        return metadata;
    }

    /// <summary>
    /// The secret <paramref name="name"/>, or null when there is none (no record, a tombstone, or a
    /// record that can't be read: <see cref="ThrowIfUnreadable"/> tells those apart). From
    /// <see cref="LoadAll"/>'s metadata when it holds the record, otherwise from that one record.
    /// Decrypts no value, except a format 2 record's, which can only be read whole.
    /// </summary>
    public SecretInfo? Find(string name)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_byName is not null)
        {
            if (_byName.TryGetValue(name, out var metadata))
                return SecretInfo.From(metadata);
            // Decode loaded every readable record; Skip left out only records with a format 2 file.
            if (_loadedWith == FormatTwoRecords.Decode || _unreadable!.Contains(FileOf(name)))
                return null;
        }
        return Open(name).Entry?.Info;
    }

    /// <summary>
    /// Brief T60 (#312), Task 4: <paramref name="name"/>'s record as merged metadata, tombstones included: from
    /// <see cref="LoadAll"/>'s records when loaded, else from that one record (a record decoded whole with its sets);
    /// null for no record or an unreadable one. Decrypts no value, except a format 2 record's, as <see cref="Find"/>.
    /// </summary>
    public RecordMetadata? Record(string name)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_byName is not null)
        {
            if (_byName.TryGetValue(name, out var metadata))
                return metadata;
            if (_loadedWith == FormatTwoRecords.Decode || _unreadable!.Contains(FileOf(name)))
                return null;
        }
        return Open(name).Entry is { } entry
            ? entry.Decoded is { } decoded ? RecordVaultStore.MetadataWithSets(decoded) : entry.Metadata
            : null;
    }

    /// <summary>
    /// Issue #311: <paramref name="name"/>'s fields (delete markers included), or null when there is no
    /// live secret (no record, a tombstone, or a record that can't be read). From metadata, as
    /// <see cref="Find"/>; decrypts no value. A record written before fields existed has none: an empty
    /// set with <c>Since</c> = <see cref="Stamp.Zero"/>.
    /// </summary>
    public FieldSet? Fields(string name)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_byName is not null)
        {
            if (_byName.TryGetValue(name, out var metadata))
                return metadata.Type == RecordType.Tombstone ? null : VaultWriter.FieldsOf(metadata);
            if (_loadedWith == FormatTwoRecords.Decode || _unreadable!.Contains(FileOf(name)))
                return null;
        }
        return Open(name).Entry is { Info: not null } entry ? VaultWriter.FieldsOf(entry.Metadata) : null;
    }

    /// <summary>
    /// <see cref="SecretsDb.ThrowIfAnyUnreadable"/>'s check over <see cref="LoadAll"/>'s metadata
    /// (loaded with <see cref="FormatTwoRecords.Skip"/> when nothing is loaded yet).
    /// </summary>
    public void ThrowIfAnyUnreadable(string command)
    {
        var metadata = _metadata ?? LoadAll(FormatTwoRecords.Skip);
        if (metadata.Unreadable.Count > 0)
            throw new TswapException(SecretsDb.AnyUnreadableText(command, metadata.Unreadable));
    }

    /// <summary>
    /// The fingerprints <c>redact</c> and <c>tocomment</c> match with: every retained value version
    /// (current as <c>name</c>, previous as <c>name:previous</c>) of every record that still holds
    /// value sections, i.e. every non-tombstone record, burned ones included (burned values stay
    /// masked). Versions without a fingerprint set are left out; the commands refuse before that
    /// (<see cref="VaultMetadata.NotFingerprinted"/>). From <see cref="LoadAll"/>'s metadata
    /// (loaded with <see cref="FormatTwoRecords.Skip"/> when nothing is loaded yet); decrypts nothing.
    /// The index refers to <paramref name="keys"/>, which the caller keeps undisposed while it is used.
    /// Issue #311: <paramref name="except"/> leaves that one secret's versions out (<c>field adopt</c>, whose
    /// source secret is deleted in the same commit). Brief T60 (#312), Task 4: also every value a merge set aside that has
    /// a set, as <c>name:discarded</c>, tombstones included (<see cref="IndexSets"/>).
    /// </summary>
    public FingerprintIndex BuildIndex(FingerprintKeys keys, string? except = null) =>
        BuildIndex(keys, except is null ? new HashSet<string>() : new HashSet<string>([except], StringComparer.Ordinal));

    /// <summary>
    /// <see cref="BuildIndex(FingerprintKeys, string?)"/> without every secret named in <paramref name="except"/>
    /// (compared ordinally): brief T56 (#395), <c>field adopt</c> with several groups, whose source secrets are all
    /// deleted in the same commit.
    /// </summary>
    public FingerprintIndex BuildIndex(FingerprintKeys keys, IReadOnlySet<string> except)
    {
        ArgumentNullException.ThrowIfNull(except);
        // A copy with the ordinal comparer, whatever comparer the caller's set uses.
        var excluded = new HashSet<string>(except, StringComparer.Ordinal);
        var metadata = LoadedMetadata();
        return FingerprintIndex.Build(
            from record in metadata.Records
            where !excluded.Contains(record.Name)
            from set in IndexSets(record)
            select set,
            keys);
    }

    /// <summary>
    /// The fingerprint sets a record contributes to the masking index: each retained value version that has one (current
    /// as <c>name</c>, previous as <c>name:previous</c>), and, brief T60 (#312) Task 4, each value a merge set aside that
    /// has one, as <c>name:discarded</c> with <c>IsPrevious</c> false, tombstones included. A newer-format lineage
    /// adds nothing (its entries can't be read; ruling R8).
    /// </summary>
    public static IEnumerable<(string Name, bool IsPrevious, FingerprintSet Set)> IndexSets(RecordMetadata record)
    {
        ArgumentNullException.ThrowIfNull(record);
        foreach (var version in record.RetainedVersions())
        {
            if (version.Fingerprints is not null)
                yield return (record.Name, version.IsPrevious, version.Fingerprints);
        }
        ValueLineage? lineage;
        try
        {
            lineage = ValueLineageCodec.Read(record.Extensions).Lineage;
        }
        catch (TswapException)
        {
            yield break; // a merge refuses such a list: no entry to add (the retained versions were yielded above)
        }
        foreach (var entry in lineage?.Discarded ?? [])
        {
            if (entry.Fingerprints is not null)
                yield return (record.Name + SecretsDb.DiscardedSuffix, false, entry.Fingerprints);
        }
    }

    /// <summary>
    /// The metadata <see cref="LoadAll"/> already loaded, under whichever policy the caller chose, or
    /// (when nothing is loaded yet) a load with <see cref="FormatTwoRecords.Skip"/>: a reader that
    /// needs every record's metadata but no particular policy uses this, so it never replaces a
    /// caller's <see cref="FormatTwoRecords.Decode"/> load.
    /// </summary>
    internal VaultMetadata LoadedMetadata() => _metadata ?? LoadAll(FormatTwoRecords.Skip);

    /// <summary>True when <paramref name="name"/>'s current value has an outstanding burn (from metadata).</summary>
    public bool IsBurned(string name) => Find(name)?.BurnedAt is not null;

    /// <summary>
    /// Records decoded whole because they have a format 2 file, so far: the count the format 2
    /// warning reports. After <see cref="LoadAll"/> with <see cref="FormatTwoRecords.Decode"/>, that
    /// load's count (every later read of such a record is one of them); otherwise the distinct
    /// format 2 records opened one at a time. Still readable after <see cref="Dispose"/> (<c>run</c> disposes the
    /// view before its child starts and reports the count after it).
    /// </summary>
    public int FormatTwoDecoded =>
        _metadata is not null && _loadedWith == FormatTwoRecords.Decode ? _metadata.FormatTwoDecoded : _formatTwoFiles.Count;

    /// <inheritdoc/>
    public bool Contains(string name) => Find(name) is not null;

    /// <inheritdoc/>
    public bool HasPreviousValue(string name) => Find(name)?.HasPrevious ?? false;

    /// <inheritdoc/>
    /// <remarks>Brief T60 (#312): <c>name:discarded</c> is burned when the record holds exactly one such value and it is burned.</remarks>
    public bool IsBurnedToken(string token)
    {
        var (name, kind) = Split(token);
        if (kind == Suffix.Discarded)
            // Whole-feature review r1 (GLM Minor): the entry's own burn, or one of a version holding the same value.
            // Brief T61 (R-9): also when this machine's floor saw that entry burned (its burn rolled back).
            return !LineageNewerFormat(name) && Record(name) is { } record
                && ConflictDisplay.Of(record, []) is [var only]
                && (ConflictDisplay.EffectiveBurn(record, only) is not null || store.FloorSawBurned(FileOf(name), only.Entry.Version));
        return Find(name) is { } info && (kind == Suffix.Previous ? info.PreviousBurned : info.BurnedAt.HasValue);
    }

    /// <inheritdoc/>
    /// <remarks>Brief T73 (D9): live entries only, from metadata (<see cref="Fields"/>); decrypts no value.</remarks>
    public string? FieldValue(string name, string field) =>
        Fields(name)?.Get(field) is { Deleted: false, Value: { } value } ? value : null;

    /// <inheritdoc/>
    /// <remarks>Brief T60 (#312): from metadata; a tombstone, or a record with a newer-format lineage, gives false.</remarks>
    public bool HasDiscardedValue(string name)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return Record(name) is { } record && record.Type != RecordType.Tombstone && !LineageNewerFormat(name) && Discarded(name).Count > 0;
    }

    /// <summary>
    /// Brief T60 (#312): for a <c>name:discarded</c> token already resolved whose value a merge set aside has no fingerprint
    /// set, the set computed from the decrypted value with <paramref name="keys"/> (the keys <c>run</c> builds its index with),
    /// so <c>run</c> masks it; null otherwise. Nothing is written.
    /// </summary>
    public FingerprintSet? ComputedSet(string token, FingerprintKeys keys)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(keys);
        var (name, kind) = Split(token);
        if (kind != Suffix.Discarded || !_resolved.TryGetValue(token, out var value) || Discarded(name) is not [{ Fingerprints: null }])
            return null;
        var bytes = Encoding.UTF8.GetBytes(value);
        try
        {
            return Fingerprinter.Compute(bytes, keys);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <summary>The values a merge set aside of <paramref name="name"/>'s record, from its metadata ([] for none or no record).</summary>
    private IReadOnlyList<DiscardedValue> Discarded(string name) =>
        Record(name) is { } record ? ValueLineageCodec.Read(record.Extensions).Lineage?.Discarded ?? [] : [];

    /// <summary>
    /// Brief T60 (#312), ruling R8: true when <paramref name="name"/>'s record had an input with a newer-format lineage (its file in
    /// <see cref="VaultMetadata.NewerLineageFiles"/> when <see cref="LoadAll"/> listed it, else the opened entry's), or its
    /// own merged lineage is one.
    /// </summary>
    public bool LineageNewerFormat(string name)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (Record(name) is { } record && ValueLineageCodec.Read(record.Extensions).NewerFormat)
            return true;
        if (_byName is not null && _byName.ContainsKey(name))
            return _metadata!.NewerLineageFiles.Contains(FileOf(name));
        return Open(name).Entry?.LineageNewerFormat == true;
    }

    /// <inheritdoc/>
    /// <remarks>
    /// Existence and <c>:previous</c> come from metadata (so the errors are the same, in the same
    /// order, without a decryption); the value is then decrypted once for this token (one value
    /// section on format 3), kept as a string, and its bytes zeroed.
    /// </remarks>
    public string ResolveToken(string token, string? where = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var (name, kind) = Split(token);
        if (kind == Suffix.Discarded)
            return ResolveDiscarded(token, name, where);
        var previous = kind == Suffix.Previous;
        if (Find(name) is not { } info)
        {
            ThrowIfUnreadable(name);
            throw new TswapException($"Secret '{name}' not found{where}");
        }
        if (previous && !info.HasPrevious)
            throw new TswapException(
                $"'{token}': secret '{name}' has no previous value (it has not been rotated since it was created).");
        if (_resolved.TryGetValue(token, out var cached))
            return cached;

        var opened = Open(name);
        if (opened.UnreadableFile is { } file)
            throw new TswapException(SecretsDb.UnreadableRecordText(name, file));
        byte[]? bytes;
        try
        {
            bytes = opened.Entry?.DecryptValue(previous);
        }
        catch (UnreadableRecordException ex)
        {
            throw new TswapException(SecretsDb.UnreadableRecordText(name, ex.FileName));
        }
        if (bytes is null) // the record changed since its metadata was read
            throw new TswapException($"Secret '{name}' not found{where}");
        try
        {
            var value = Encoding.UTF8.GetString(bytes);
            _resolved[token] = value;
            return value;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <summary>
    /// Brief T60 (#312): <c>name:discarded</c>, the one value a merge set aside of a live record, decrypted once (its
    /// section only) and cached; every other case refuses, in the brief's order (no record, a newer-format lineage, a
    /// tombstone, none, several, an earlier-life entry, a section that can't be decrypted).
    /// </summary>
    private string ResolveDiscarded(string token, string name, string? where)
    {
        var shown = where is null ? $"'{{{{{Validation.Printable(token)}}}}}'" : $"'# tswap: {Validation.Printable(token)}'{where}";
        var printable = Validation.Printable(name);
        if (Record(name) is not { } record)
        {
            ThrowIfUnreadable(name);
            throw new TswapException($"Secret '{printable}' not found{where}");
        }
        if (LineageNewerFormat(name))
            throw new TswapException(
                $"{shown}: the record of '{printable}' carries value lineage written by a newer tswap, so this one can't read the values a " +
                "merge set aside for it. Upgrade tswap.");
        var views = ConflictDisplay.Of(record, []);
        if (record.Type == RecordType.Tombstone)
        {
            if (views.Count == 0)
                throw new TswapException($"Secret '{printable}' not found{where}");
            throw new TswapException($"{shown}: '{printable}' was deleted; it has {views.Count} kept value(s): see 'tswap conflicts {printable}'.");
        }
        switch (views.Count)
        {
            case 0:
                throw new TswapException($"{shown}: secret '{printable}' has no value a merge set aside.");
            case > 1:
                throw new TswapException(
                    $"{shown}: secret '{printable}' has {views.Count} values a merge set aside, so the token can't tell which. The user can put one " +
                    $"back with {ConflictDisplay.Elevated($"restore {printable} --discarded --stamp <stamp>", OperatingSystem.IsWindows())} " +
                    $"(stamps: 'tswap conflicts {printable}').");
        }
        if (views[0].EarlierLife)
            throw new TswapException(
                $"{shown}: the value of '{printable}' kept from what may be before it was deleted or created again elsewhere can only be put " +
                $"back by the user: {ConflictDisplay.Elevated($"restore {printable} --discarded", OperatingSystem.IsWindows())}.");
        if (_resolved.TryGetValue(token, out var cached))
            return cached;

        var opened = Open(name);
        if (opened.UnreadableFile is { } file)
            throw new TswapException(SecretsDb.UnreadableRecordText(name, file));
        if (opened.Entry is not { } entry)
            throw new TswapException($"Secret '{printable}' not found{where}");
        byte[] bytes;
        try
        {
            bytes = entry.DecryptDiscarded(views[0].Entry.Version);
        }
        catch (UnreadableRecordException ex)
        {
            throw new TswapException(SecretsDb.UnreadableRecordText(name, ex.FileName));
        }
        try
        {
            var value = Encoding.UTF8.GetString(bytes);
            _resolved[token] = value;
            return value;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <inheritdoc/>
    public void ThrowIfUnreadable(string name)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var file = FileOf(name);
        if (_unreadable?.Contains(file) == true)
            throw new TswapException(SecretsDb.UnreadableRecordText(name, file));
        if (_byName is not null && (_byName.ContainsKey(name) || _loadedWith == FormatTwoRecords.Decode))
            return;
        if (Open(name).UnreadableFile is { } unreadable)
            throw new TswapException(SecretsDb.UnreadableRecordText(name, unreadable));
    }

    /// <summary>Zeroes every opened entry and the names key.</summary>
    public void Dispose()
    {
        if (_disposed)
            return;
        _disposed = true;
        foreach (var opened in _opened.Values)
            opened.Entry?.Dispose();
        if (_namesKey is not null)
            CryptographicOperations.ZeroMemory(_namesKey);
    }

    /// <summary>One record, read once per view (one folder scan per view).</summary>
    private Opened Open(string name)
    {
        if (_opened.TryGetValue(name, out var opened))
            return opened;
        if (!_scanned)
        {
            _scan = store.ScanRecords();
            _scanned = true;
        }
        try
        {
            var entry = store.OpenSecret(name, vaultKey, _scan);
            if (entry is { IsFormatTwo: true })
                _formatTwoFiles.Add(entry.FileName);
            opened = new Opened(entry, null);
        }
        catch (UnreadableRecordException ex)
        {
            opened = new Opened(null, ex.FileName);
        }
        _opened[name] = opened;
        return opened;
    }

    private string FileOf(string name)
    {
        _namesKey ??= RecordKeyDerivation.DeriveNamesKey(vaultKey);
        return FilenameHasher.ComputeFilename(_namesKey, name);
    }

    private enum Suffix { None, Previous, Discarded }

    private static (string Name, Suffix Kind) Split(string token) =>
        token.EndsWith(SecretsDb.PreviousSuffix, StringComparison.Ordinal) ? (token[..^SecretsDb.PreviousSuffix.Length], Suffix.Previous)
        : token.EndsWith(SecretsDb.DiscardedSuffix, StringComparison.Ordinal) ? (token[..^SecretsDb.DiscardedSuffix.Length], Suffix.Discarded)
        : (token, Suffix.None);
}
