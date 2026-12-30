using System.Text.Json.Serialization;
using TswapCore.Keyring;

namespace TswapCore;

/// <summary>
/// Entropy source for generated secrets. Serialised as lowercase strings
/// ("system"/"yubikey") for compatibility with existing config.json files;
/// a null <see cref="Config.RngMode"/> means not yet configured (pre-migration).
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter<RngMode>))]
public enum RngMode
{
    [JsonStringEnumMemberName("system")]
    System,
    [JsonStringEnumMemberName("yubikey")]
    YubiKey,
}

public static class RngModeExtensions
{
    extension(RngMode mode)
    {
        /// <summary>The lowercase name used in config files and CLI output.</summary>
        public string DisplayName => mode == RngMode.YubiKey ? "yubikey" : "system";
    }
}

/// <summary>
/// The hardware root of trust that protects a vault. Serialised as lowercase strings
/// ("yubikey"/"tpm"/"secure-enclave"). A null <see cref="Config.Backend"/> means YubiKey
/// — the only backend that existed before this field — so pre-existing vaults keep
/// working and their <c>config.json</c> is left unchanged (the field is omitted when null).
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter<HardwareBackend>))]
public enum HardwareBackend
{
    [JsonStringEnumMemberName("yubikey")]
    YubiKey,
    [JsonStringEnumMemberName("tpm")]
    Tpm,
    [JsonStringEnumMemberName("secure-enclave")]
    SecureEnclave,
}

public static class HardwareBackendExtensions
{
    extension(HardwareBackend backend)
    {
        /// <summary>The lowercase name used in config files and error messages.</summary>
        public string DisplayName => backend switch
        {
            HardwareBackend.Tpm => "tpm",
            HardwareBackend.SecureEnclave => "secure-enclave",
            _ => "yubikey",
        };
    }
}

public record Config(List<int> YubiKeySerials,
    // Fix round 1 (C): null (omitted) for a vault with no XOR share, e.g. after migrate --to-records
    // converted a plain XOR vault; every other writer keeps "" as before.
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? RedundancyXor, DateTime Created, bool? RequiresTouch = null, RngMode? RngMode = null, string? UnlockChallenge = null,
    // Null means YubiKey (every vault created before hardware backends existed). Omitted
    // from config.json when null so existing YubiKey vaults serialise byte-for-byte as before.
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] HardwareBackend? Backend = null,
    // LEGACY, Secure Enclave single-slot vaults only (made before keyring vaults): base64 ECIES
    // wrap of the vault master key against this machine's Secure Enclave key pair (see
    // SecureEnclaveHardwareService). Not written any more: 'tswap init --secure-enclave' makes a
    // keyring vault whose machine slot carries the blob as its hwBlob, versioned by the keyring's
    // AEAD-bound format version (issue #154). This field's own byte layout (see
    // AppleSecureEnclaveInterop.Wrap) has no version tag; it is still read so existing vaults keep
    // unlocking, and they are not migrated (re-create and re-add secrets). Omitted when null.
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? SecureEnclaveWrappedKey = null,
    // LEGACY, TPM single-slot vaults only (Windows/Linux, made before keyring vaults): base64 blob
    // of the vault master key wrapped/sealed to this machine's TPM (see
    // WindowsTpmHardwareService/PlatformCryptoProviderInterop on Windows,
    // LinuxTpmHardwareService/Tpm2ToolsInterop on Linux). Not written any more: 'tswap init --tpm'
    // makes a keyring vault whose machine slot carries the blob as its hwBlob, versioned by the
    // keyring (issue #154). Unversioned itself; still read so existing vaults keep unlocking, not
    // migrated. Omitted when null.
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? TpmSealedKey = null,
    // Base64-encoded PBKDF2 salt for master-key derivation (see Crypto.DeriveKey). Null means
    // "use the legacy hardcoded Crypto.MasterKeySalt constant" — every vault created before
    // this field existed has no MasterKeySalt in its config.json and must keep deriving the
    // exact same master key, so null here is not "unset" but a deliberate, permanent fallback.
    // Set for vaults that opt into a random per-vault salt (currently: every vault created by
    // a fresh 'tswap init' of the default YubiKey backend). Additive/backward-compatible,
    // following the same pattern as SecureEnclaveWrappedKey/TpmSealedKey above.
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? MasterKeySalt = null,
    // Phase 6 keyring vault only (issue #119, then 'tswap init --keyring', now 'tswap init --yubikey'; since brief T2 also
    // 'tswap init --tpm'/'--secure-enclave', whose machine slot carries the TPM/Secure Enclave
    // blob as its hwBlob, issue #154): base64 of a versioned (2 or 3)
    // Keyring.KeyringCodec-encoded Keyring holding a random K_v wrapped by this machine's slot,
    // instead of K_v being derived directly from k1/k2 (see Crypto.DeriveKey). Backend-agnostic
    // and purely additive on top of the fields above. A legacy pair keyring vault (made before
    // brief T4) still populates YubiKeySerials/RedundancyXor/UnlockChallenge/MasterKeySalt like
    // a classic YubiKey vault, and VaultUnlocker recovers its KEK_slot via the unmodified
    // YubiKeyHardwareService challenge/XOR/PBKDF2 dance. Since brief T4 a YubiKey keyring slot is
    // one key whose parameters are in its slot's hwBlob (YubiKeySlotBlob), and such a vault has
    // YubiKeySerials = [], RedundancyXor = "" and no UnlockChallenge/MasterKeySalt. Either way the
    // mere presence of this field is what tells VaultUnlocker to treat the recovered 32 bytes as
    // KEK_slot and unwrap K_v from the keyring, rather than use them as the master key directly
    // (see VaultUnlocker.Unlock). Null (omitted from config.json) for every vault that predates this
    // field or never opts in — those are completely unaffected.
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Keyring = null,
    // Phase 6 hand-carried enrolment only (issue #121, 'tswap slot request'/'slot accept'): set
    // on the NEW, not-yet-enrolled machine between 'slot request' (which enrols this machine's
    // own hardware immediately — one YubiKey since brief T4, see PendingSlotHwBlob — but
    // has no K_v yet to build a real Keyring above from) and 'slot accept' (which recovers K_v
    // from another machine's 'slot approve' file and finalises Keyring, clearing the pending
    // fields back to null). PendingSlotId/PendingSlotPublicKey are this slot's identity, chosen
    // at request time and carried unchanged into the finalised Machine slot 'slot accept'
    // eventually writes (see MachineSlotWrap). Since brief T74 the slot's private key is kept
    // sealed under its own KEK_slot (PendingSlotSealedKey, below), never in the clear.
    // VaultUnlocker.Unlock refuses ordinary use of a vault with Keyring == null and
    // PendingSlotId != null (see that type's pending-enrolment guard), so an incomplete
    // enrolment can never be silently mistaken for a working, derived-key vault. Omitted from
    // config.json when null — every vault that predates this flow, or completes it, or never
    // uses it, is completely unaffected.
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? PendingSlotId = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? PendingSlotPublicKey = null,
    // Always null since brief T74 (#498): tswap 0.3.3 and older kept the pending slot's private key here in the clear.
    // JsonIgnore(Always): it is never read from a config.json and never written, by any writer now or later; the
    // legacy-key sweep (LegacyKeySweeper) removes it from the files that still hold it.
    [property: JsonIgnore(Condition = JsonIgnoreCondition.Always)] string? PendingSlotPrivateKey = null,
    // Brief T4 decision 6: base64 of the pending slot's YubiKeySlotBlob (serial, challenge, salt,
    // touch policy), saved by 'slot request' next to the three fields above, so 'slot accept' can
    // check the approve file's copy against it and re-derive KEK_slot from the same key. Cleared
    // by 'slot accept' with the others. Omitted when null (every config without a pending
    // one-key request, including pending pair requests made by an older tswap).
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? PendingSlotHwBlob = null,
    // Issue #121: base64 of this machine's own slot id within Config.Keyring. #119/#120 never
    // needed this — a keyring held at most one Machine-kind slot (plus an optional Recovery
    // slot), so VaultUnlocker.UnlockKeyring could safely assume "the first Machine-kind slot" was
    // this machine's own. Once 'slot accept' can append a second machine's Machine-kind slot to
    // the same keyring, that assumption breaks: an accepting machine's local keyring copy holds
    // *both* machines' slots, and "first Machine slot" would silently pick whichever one happens
    // to sort first, unwrapping with the wrong slot's AAD and failing (or, worse in a
    // differently-shaped future format, succeeding against the wrong slot). Every keyring vault
    // created from here on (init's first slot, or slot accept's finalised slot) sets
    // this to its own slot id; VaultUnlocker looks it up by id when present and falls back to the
    // old "first Machine slot" heuristic only when null — i.e. only for a keyring predating this
    // field, which is guaranteed single-machine-slot anyway, so the fallback is exact, not a
    // guess. Omitted from config.json when null.
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? KeyringSlotId = null,
    // Brief T5 decision 1 (issue #190): the slots this machine approved with 'slot approve' and
    // has not merged yet. 'slot merge' adds such a slot without asking (the slot id, public key and
    // hardware-blob hash must all match), then removes its entry; every other new slot needs a fingerprint
    // confirmation or --yes. Not secret (ids and public keys). Never taken from another copy's
    // config.json during a merge. Omitted when null (no approval pending).
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] List<ApprovedSlot>? ApprovedSlots = null,
    // Brief T6 decision 1: which store holds this vault's secrets. Null (omitted) is the classic
    // single file (secrets.json.enc next to config.json); "records" (RecordVaultStore.StoreName)
    // is the per-secret record store in VaultDir. Decided by this field only, never by files present.
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Store = null,
    // Brief T6 decision 1: the record store's vault folder (absolute): the shareable part, holding
    // 'keyring' and 'records/'. This config.json stays per machine and is never synced. A record
    // store's config.json holds no Keyring of its own: LoadConfig composes it from VaultDir/keyring.
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? VaultDir = null,
    // Brief T6 decision 3: this machine's random 16-byte origin id (base64), created once per
    // machine config (so per vault): the tiebreak of the record store's (HLC, origin) order.
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? OriginId = null,
    // Brief T6 decision 3: the highest HLC this machine has written or seen ("<ms>.<logical>", see
    // Hlc.ToString), saved with every record write, so a clock set back between two commands still
    // orders the second write after the first.
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? LastHlc = null,
    // Brief T7 item 5 (#185), a machine field: for each YubiKey slot (base64 slot id; "vault" for a
    // classic XOR vault), the touch posture ("touch", "no-touch" or "unknown") last explained or
    // acknowledged on this machine. Written by init, slot add, slot request and migrate when they
    // explain the posture, and by 'tswap slots --ack'; everyday commands print a one-line notice only
    // for a posture that differs from it. Omitted when null (nothing acknowledged yet).
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Dictionary<string, string>? AcknowledgedTouch = null,
    // Brief T17 ruling 16, a machine field: base64 of the vault-password file that 'slot request --password'
    // read (and, for a TPM or Secure Enclave request, sealed against). 'slot accept' requires the approve
    // file's copy and the target folder's file (if any) to be byte-identical to it, then clears it with
    // the other pending fields. Omitted when null (every request without --password).
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? PendingVaultPassword = null,
    // Brief T61 (#197), a machine field: base64 of the vault keyring's 16-byte vault id, so this machine knows which
    // vault its seen files (seen-records-<16 hex>.json, seen-keyring-<16 hex>) belong to, and a config written before
    // this release (LastHlc and no VaultId) gets the upgrade notice once. A value that isn't base64 of 16 bytes is
    // treated as absent everywhere. Omitted when null.
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? VaultId = null,
    // Brief T74 D4, a machine field of a pending 'slot request': base64 of the pending slot's private key sealed under
    // its own KEK_slot (PendingSlotKeySeal, 60 bytes), so it is as protected as the finished slot will be. Cleared by
    // 'slot accept' with the other pending fields; omitted when null.
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? PendingSlotSealedKey = null,
    // Brief T74 D1/D4, machine fields of a pending 'slot request': the same CreatedAt (Unix seconds, UTC) and
    // ValidForSeconds the request file carries. 'slot accept' checks the window from these, not from any file, so an
    // edited request file can't stretch it. Cleared by accept with the other pending fields; omitted when null.
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] long? PendingRequestCreatedAt = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] long? PendingRequestValidForSeconds = null)
{
    /// <summary>Brief T61: <see cref="VaultId"/> decoded, or null when it is absent or not base64 of 16 bytes.</summary>
    [JsonIgnore]
    public byte[]? VaultIdBytes
    {
        get
        {
            if (VaultId is null)
                return null;
            Span<byte> buffer = stackalloc byte[24];
            return Convert.TryFromBase64String(VaultId, buffer, out var written) && written == TswapCore.Keyring.KeyringFormat.VaultIdSize
                ? buffer[..written].ToArray()
                : null;
        }
    }

    /// <summary>
    /// Brief T61 (R-11): the vault folder and this machine's seen copy of its keyring, filled by a record store's
    /// <c>LoadConfig</c> (never serialised); null for a classic vault or a detached store.
    /// </summary>
    [JsonIgnore]
    public KeyringFolderFacts? KeyringFolder { get; init; }
}

/// <summary>Brief T61 (R-11): what the unlock needs to name a lost or differing own slot.</summary>
public sealed record KeyringFolderFacts(string VaultDir, string SeenKeyringFile, Keyring.Keyring? Seen);

/// <summary>
/// A slot this machine approved with <c>slot approve</c> (brief T5 decision 1): the requester's
/// slot id and public key (base64, as in the request file), when it was approved (UTC), and the
/// SHA-256 (hex) of the request's hardware blob (security review: the approval binds the slot's
/// device, so a receipt with a swapped blob is not merged silently). An entry without a hash
/// approves nothing.
/// </summary>
public record ApprovedSlot(string SlotId, string PublicKey, DateTime Approved, string? HwBlobSha256 = null);

public record Secret(string Value, DateTime Created, DateTime Modified, DateTime? BurnedAt = null, string? BurnReason = null)
{
    /// <summary>
    /// Brief T6 decision 4 (record store only): past burns of this secret, i.e. burns of a value
    /// version a newer value superseded (a rotation). Never serialised: the classic file and the
    /// export format carry the current value and burn state only (decision 9), and since export
    /// format 3 the live <see cref="Fields"/>.
    /// </summary>
    [JsonIgnore]
    public IReadOnlyList<PastBurn>? History { get; init; }

    /// <summary>
    /// Issue #311 (record store only): the secret's live fields, name to value (no history, no delete
    /// markers), or null for none. Set for <c>export</c> (format <see cref="ExportFile.V3"/>), read by
    /// <c>import</c>. Not written when null, so a secret without fields serialises as before, in an
    /// export and in the classic vault file alike.
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyDictionary<string, string>? Fields { get; init; }

    /// <summary>
    /// Fix round 1 (A7): set by <c>rotate</c> / <c>ingest --rotate</c>, so the record store writes a
    /// new version even when the new value equals the old one. Never serialised.
    /// </summary>
    [JsonIgnore]
    public bool Rotated { get; init; }

    /// <summary>
    /// Fix round 1, B (record store only): the value the last rotation replaced, or null. Used by
    /// <c>{{name:previous}}</c>; never displayed, never serialised (an export carries no history).
    /// </summary>
    [JsonIgnore]
    public string? PreviousValue { get; init; }

    /// <summary>Fix round 3: true when the previous value's version was burned. Never serialised.</summary>
    [JsonIgnore]
    public bool PreviousBurned { get; init; }

    /// <summary>
    /// Fix round 1, B: set by <c>restore</c>: this write puts the previous value back, so the record
    /// store makes its burn (if it had one) outstanding again. Never serialised.
    /// </summary>
    [JsonIgnore]
    public bool Restored { get; init; }
}

/// <summary>A superseded burn (brief T6 decision 4): when it was burned and why.</summary>
public sealed record PastBurn(DateTime BurnedAt, string? Reason);

public record SecretsDb(Dictionary<string, Secret> Secrets) : ISecretLookup
{
    /// <summary>Brief T73 (D9): a live field of a secret, from <see cref="Secret.Fields"/>.</summary>
    public string? FieldValue(string name, string field) =>
        Secrets.TryGetValue(name, out var secret) && secret.Fields is { } fields && fields.TryGetValue(field, out var value) ? value : null;

    /// <summary>
    /// Brief T6 decision 4 (record store only): for a name whose record file can't be read
    /// (truncated mid-sync, fails authentication), that file's hashed name; else null. Such a
    /// secret is present-but-unknown: never treated as absent. Never serialised.
    /// </summary>
    [JsonIgnore]
    public Func<string, string?>? UnreadableRecord { get; init; }

    /// <summary>
    /// Fix round 1 (A3, record store only): the hashed file names of records that can't be read.
    /// Never serialised.
    /// </summary>
    [JsonIgnore]
    public IReadOnlyList<string>? UnreadableFiles { get; init; }

    /// <summary>Fix round 1, B: true for a store that keeps previous values (the record store).</summary>
    [JsonIgnore]
    public bool KeepsPreviousValues { get; init; }

    /// <summary>The suffix of a token or marker that names a secret's previous value.</summary>
    public const string PreviousSuffix = ":previous";

    /// <summary>Brief T58 (#374): the suffix of a token or marker that asks for the current code of a TOTP seed.</summary>
    public const string TotpSuffix = ":totp";

    /// <summary>Brief T60 (#312): the suffix of a value a merge set aside (an entry), <c>name:discarded</c>.</summary>
    public const string DiscardedSuffix = ":discarded";

    /// <inheritdoc/>
    public bool Contains(string name) => Secrets.ContainsKey(name);

    /// <inheritdoc/>
    public bool HasPreviousValue(string name) => Secrets.TryGetValue(name, out var secret) && secret.PreviousValue is not null;

    /// <summary>
    /// Fix round 3: true when <paramref name="token"/> (a name or <c>name:previous</c>) refers to a
    /// burned value: the current value's outstanding burn, or a burn of the previous value's version.
    /// </summary>
    public bool IsBurnedToken(string token)
    {
        // Brief T60 (#312): a value a merge set aside is never resolved here (ResolveToken refuses it).
        if (token.EndsWith(DiscardedSuffix, StringComparison.Ordinal))
            return false;
        var previous = token.EndsWith(PreviousSuffix, StringComparison.Ordinal);
        var name = previous ? token[..^PreviousSuffix.Length] : token;
        return Secrets.TryGetValue(name, out var secret) && (previous ? secret.PreviousBurned : secret.BurnedAt.HasValue);
    }

    /// <summary>
    /// Fix round 1, B: the value a <c>run</c> token or an <c>apply</c> marker names: <c>name</c>,
    /// or <c>name:previous</c> for the value the last rotation replaced. Secret names can't contain
    /// ':' (<see cref="Validation.ValidateName"/>), so the suffix never collides with a name. Throws
    /// for a missing (or unreadable) secret, and for <c>:previous</c> without a previous value.
    /// </summary>
    public string ResolveToken(string token, string? where = null)
    {
        // Brief T60 (#312): checked before the name lookup and with no 'where', as the ':previous' refusals below.
        if (token.EndsWith(DiscardedSuffix, StringComparison.Ordinal))
            throw new TswapException($"'{{{{{token}}}}}': values a merge set aside are read through 'tswap run' on a record vault only.");
        var previous = token.EndsWith(PreviousSuffix, StringComparison.Ordinal);
        var name = previous ? token[..^PreviousSuffix.Length] : token;
        if (!Secrets.TryGetValue(name, out var secret))
        {
            ThrowIfUnreadable(name);
            throw new TswapException($"Secret '{name}' not found{where}");
        }
        if (!previous)
            return secret.Value;
        if (!KeepsPreviousValues)
            throw new TswapException(
                $"'{token}': this vault uses the classic single-file store, which keeps no previous values. Convert it with " +
                "'sudo tswap migrate --to-records'; rotations after that keep the value they replace.");
        return secret.PreviousValue ?? throw new TswapException(
            $"'{token}': secret '{name}' has no previous value (it has not been rotated since it was created).");
    }

    /// <summary>
    /// Throws when any record can't be read (fix round 1, A3): for commands that cover the whole
    /// vault (<c>export</c>, <c>list</c>), which must never silently leave a secret out.
    /// </summary>
    public void ThrowIfAnyUnreadable(string command)
    {
        if (UnreadableFiles is { Count: > 0 } files)
            throw new TswapException(AnyUnreadableText(command, files));
    }

    /// <summary>Brief T16-S2: <see cref="ThrowIfAnyUnreadable"/>'s text, shared with <see cref="VaultView"/>.</summary>
    public static string AnyUnreadableText(string command, IReadOnlyList<string> files) =>
        $"'{command}' covers every secret, but {files.Count} record(s) can't be read: {string.Join(", ", files)}. " +
        "Restore them from a backup or another copy, or wait for the sync to finish; nothing was written.";

    /// <summary>
    /// Throws when <paramref name="name"/> is in a record that can't be read, naming the file (fail
    /// closed; decision 4). Commands call this where they would otherwise report "not found".
    /// </summary>
    public void ThrowIfUnreadable(string name)
    {
        if (UnreadableRecord?.Invoke(name) is { } file)
            throw new TswapException(UnreadableRecordText(name, file));
    }

    /// <summary>
    /// Brief T16-S2: <see cref="ThrowIfUnreadable"/>'s text for the record <paramref name="file"/>
    /// (hashed name), shared with <see cref="VaultView"/>, so every command names the file alike.
    /// </summary>
    public static string UnreadableRecordText(string name, string file) =>
        $"The record holding '{Validation.Printable(name)}' ({file}) can't be read: it is damaged, truncated, or still being synced. " +
        "Restore that file from a backup or another copy, or wait for the sync to finish; nothing was changed.";
}

/// <summary>
/// KDF algorithm identifiers for an export file's passphrase-derived key (#30). Serialised as
/// lowercase hyphenated strings so the raw JSON is self-describing without a lookup table.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter<KdfAlgorithm>))]
public enum KdfAlgorithm
{
    [JsonStringEnumMemberName("pbkdf2-sha256")]
    Pbkdf2Sha256,
    [JsonStringEnumMemberName("argon2id")]
    Argon2id,
}

/// <summary>
/// Explicit KDF parameters for an export file's passphrase-derived key (#30). One record covers
/// both algorithms — fields not used by <see cref="Algorithm"/> are left null — rather than a
/// polymorphic hierarchy, so this stays trivially source-gen JSON serializable for NativeAOT.
/// Only present on "tswap-export-v2"+ files; v1 files have no <c>Kdf</c> at all (see
/// <see cref="ExportFile.V1"/>) because their KDF is implied/hardcoded, not stored.
/// </summary>
public record KdfParams(
    KdfAlgorithm Algorithm,
    // PBKDF2 only.
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] int? Iterations = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? HashAlgorithm = null,
    // Argon2id only.
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] int? MemoryKiB = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] int? TimeCost = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] int? Parallelism = null);

public record ExportFile(string Version, DateTime Created, string Salt, string Ciphertext,
    // Explicit KDF parameters (#30). Omitted for v1 files (KDF is implied: PBKDF2-SHA256 at
    // Crypto.Pbkdf2Iterations, see Crypto.DeriveKeyFromPassphrase) and always present on v2+
    // files, describing exactly how Salt should be turned into the export key — see
    // ExportCrypto.DeriveKey for the version dispatch that reads this back.
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] KdfParams? Kdf = null)
{
    /// <summary>
    /// Original export format: salt + ciphertext only, no explicit KDF parameters. The KDF is
    /// implied to be PBKDF2-SHA256 at Crypto.Pbkdf2Iterations iterations. This string and its
    /// derivation must never change — every export file ever produced with this version tag
    /// must keep importing bit-for-bit as before (#108).
    /// </summary>
    public const string V1 = "tswap-export-v1";

    /// <summary>
    /// Export format 2 (#30 + #108): adds explicit <see cref="Kdf"/> parameters and moves the
    /// passphrase KDF to Argon2id. See ExportCrypto for the parameter choices/rationale.
    /// </summary>
    public const string V2 = "tswap-export-v2";

    /// <summary>
    /// Current export format (issue #311): <see cref="V2"/>'s key derivation, and each exported
    /// secret carries its live fields (<see cref="Secret.Fields"/>). An older tswap refuses it with
    /// its unknown-version error; a <see cref="V1"/> or <see cref="V2"/> file imports without fields.
    /// </summary>
    public const string V3 = "tswap-export-v3";

    /// <summary>The version <c>export</c> now produces. Import accepts this and all older versions.</summary>
    public const string CurrentVersion = V3;
}

[JsonSerializable(typeof(Config))]
[JsonSerializable(typeof(SecretsDb))]
[JsonSerializable(typeof(ExportFile))]
[JsonSerializable(typeof(KdfParams))]
[JsonSerializable(typeof(SlotReceiptFile))]
[JsonSerializable(typeof(Vault.RememberedYubiKeySlotsFile))]
[JsonSerializable(typeof(Vault.TpmPrimaryPinsFile))]
[JsonSourceGenerationOptions(WriteIndented = true)]
public partial class TswapJsonContext : JsonSerializerContext { }

