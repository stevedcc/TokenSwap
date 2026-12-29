using System.Text.Json;
using System.Text.Json.Serialization;

namespace TswapCore.Keyring;

/// <summary>
/// Wire format for <c>tswap slot request</c>'s output file (issue #121). Hand-carried by the
/// user (scp/USB/paste) to an already-enrolled machine, which reads it in <c>tswap slot
/// approve</c>.
///
/// <para><b>Encoding: JSON, not fixed-binary — a deliberate departure from
/// <see cref="KeyringCodec"/>/<see cref="SlotPayloadWrap"/>'s AAD, and worth explaining.</b> Those
/// formats are fixed-binary because their own bytes directly feed an AEAD's associated data or
/// are stored indefinitely on disk, where an incidental JSON reordering could silently corrupt
/// every derived computation with no diagnosable cause (see <see cref="KeyringFormat"/>'s doc
/// comment). This file is neither: it is a small, transient, one-shot, human-handled artifact
/// (the user looks at it, moves it, and discards it) that never itself feeds an AAD computation —
/// its *fields*, once parsed into plain byte arrays, are what feed <see cref="SlotPayloadWrap"/>'s
/// AAD, identically regardless of whether they arrived via JSON or a bespoke binary layout. JSON
/// keeps this format easy to inspect, debug, and hand-edit if something goes wrong mid-enrolment,
/// at zero cost to the actual cryptographic binding. <see cref="SlotEnrolmentFileCodec"/> still
/// version-checks this format explicitly (see <see cref="CurrentFormatVersion"/>) — the "add a
/// version-compatibility check for any new persisted wire format" bar applies regardless of
/// encoding choice.</para>
///
/// <para><b>Fields:</b> <see cref="SlotId"/> (base64, <see cref="KeyringFormat.SlotIdSize"/>
/// bytes) is chosen here, at request time, by the new machine — not by the approving machine —
/// specifically so it can be persisted locally (see <c>Config.PendingSlotId</c>) and carried
/// through unchanged into the finalised <see cref="SlotKind.Machine"/> slot that <c>slot
/// accept</c> eventually writes. <see cref="PublicKey"/> (base64, <see cref="SlotKeyPair.KeySize"/>
/// bytes) is that same slot's long-lived X25519 public key (<see cref="SlotKeyPair.Generate"/>) —
/// the private half never leaves the requesting machine in this file.</para>
///
/// <para><b>Version 2 (brief T4 decision 6):</b> <see cref="HwBlob"/> is the requested slot's
/// <see cref="YubiKeySlotBlob"/> (base64): <c>slot request</c> enrols one YubiKey, <c>slot
/// approve</c> copies the blob into the approve file and <c>slot accept</c> writes it into the
/// new machine slot. A version 1 request (an older tswap's YubiKey pair enrolment, no blob) is
/// refused with a message saying to run <c>slot request</c> again; it is never treated as a pair
/// slot. <c>slot approve</c> refuses a version 2 request without a blob.</para>
///
/// <para><b><see cref="Backend"/> (brief T5 decision 2, issue #152):</b> null (omitted) for the
/// one-YubiKey request, whose <see cref="HwBlob"/> is a <see cref="YubiKeySlotBlob"/>;
/// <c>"tpm"</c> or <c>"secure-enclave"</c> for <c>slot request --tpm</c>/<c>--secure-enclave</c>,
/// whose <see cref="HwBlob"/> is that backend's opaque sealed/wrapped <c>KEK_slot</c>. An optional
/// field rather than a format version bump: a YubiKey request is byte-for-byte what version 2
/// always was, and an older tswap reading a TPM request fails safely on the blob (wrong YubiKey
/// magic). The name is informational for the approver; accept checks the blob byte for byte
/// against its own pending copy.</para>
///
/// <para><b>Version 3 (brief T74, #499):</b> <see cref="CreatedAt"/> and <see cref="ValidForSeconds"/>, the request's
/// window (<see cref="EnrolmentValidity"/>); <c>slot approve</c> refuses a request outside it. Version 2 is refused with
/// <see cref="SlotEnrolmentFileCodec.LegacyRequestFileText"/>. <b>A new member needs a format version bump</b>: readers
/// skip members they don't know, so an older tswap would read a file with a new member as if it weren't there (for
/// these two, without its expiry); the version check is what refuses it.</para>
///
/// <para><b><see cref="VaultId"/> (#504):</b> the id (base64) of the vault a password request is for: the one whose
/// <c>vault-password</c> file it read, so no other vault can accept the slot. Omitted from any other request, which may
/// still be accepted into a folder chosen then. <c>slot approve</c> refuses a request for another vault than its own. No
/// version bump: an older tswap that skips it approves as before, and <c>slot accept</c> refuses such an approve file.</para>
/// </summary>
public sealed record SlotRequestFile(int FormatVersion, string SlotId, string PublicKey,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? HwBlob = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] HardwareBackend? Backend = null,
    // Brief T74 D2 (version 3): when the request was made (Unix seconds, UTC) and for how long it can be approved.
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] long? CreatedAt = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] long? ValidForSeconds = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? VaultId = null)
{
    /// <summary>
    /// Current format version this build writes and requires on read: 3 since brief T74, which added
    /// <see cref="CreatedAt"/> and <see cref="ValidForSeconds"/>. A new member needs a version bump, because readers skip
    /// members they don't know (an older tswap would read the file without its expiry).
    /// </summary>
    public const int CurrentFormatVersion = 3;

    /// <summary>Brief T74: the version before the expiry (0.3.3 and older), refused with its own text.</summary>
    public const int NoExpiryFormatVersion = 2;

    /// <summary>Brief T74 D2: the request's validity window; only on a record the codec returned (it checked it).</summary>
    [JsonIgnore]
    public EnrolmentTimes Times => SlotEnrolmentFileCodec.TimesOf(CreatedAt, ValidForSeconds);

    /// <summary>The pair-enrolment request format made by tswap before brief T4.</summary>
    public const int PairFormatVersion = 1;
}

/// <summary>
/// One existing keyring slot, verbatim, as carried inside a <see cref="SlotApproveFile"/> (design
/// decision: the approve file propagates the *entire* current slot list, not just the new slot's
/// material — see this issue's PR body). Every field here is the base64/raw form of the
/// corresponding <see cref="Slot"/> field; <see cref="SlotEnrolmentFileCodec"/> round-trips
/// these back into real <see cref="Slot"/> instances at <c>slot accept</c> time.
///
/// <para><see cref="HwBlob"/> (issue #154): the slot's <see cref="Slot.HwBlob"/>, base64, so a
/// TPM/Secure Enclave machine slot is copied whole into the accepting machine's keyring. Omitted
/// from the JSON when null (YubiKey and recovery slots, and every approve file written before
/// this field), which older readers ignore.</para>
/// </summary>
public sealed record SlotDto(string SlotId, string PublicKey, string Wrapped, SlotKind Kind,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? HwBlob = null);

/// <summary>
/// Wire format for <c>tswap slot approve</c>'s output file (issue #121). Hand-carried back to the
/// requesting machine, which reads it in <c>tswap slot accept</c>.
///
/// <para>Carries everything <see cref="SlotPayloadWrap.BuildAad"/> needs to be reconstructed
/// identically on the accepting machine (<see cref="KeyringFormatVersion"/>,
/// <see cref="VaultId"/>, <see cref="K"/>, <see cref="NewSlotId"/> — the last echoed straight from
/// the <see cref="SlotRequestFile"/> this approve file answers), plus:</para>
/// <list type="bullet">
/// <item><see cref="ExistingSlots"/> — the approving machine's <em>entire</em> current slot list
/// (design decision, this issue's PR body §3: keeps every machine's local keyring a reasonably
/// accurate, if manually-propagated, picture of the fleet — "no merge engine, no revocation/sync
/// in v0" is an accepted limitation, not a data-loss risk, since nothing here is ever destructive
/// to the approving machine's own copy).</item>
/// <item><see cref="NewSlotPublicKey"/> — the requester's long-term public key, echoed back so
/// <c>slot accept</c> can cross-check it against what this machine itself generated at <c>slot
/// request</c> time (<c>Config.PendingSlotPublicKey</c>), catching a mismatched/wrong-pair file
/// before any cryptography is attempted.</item>
/// <item><see cref="NewSlotEphemeralPublicKey"/>/<see cref="NewSlotWrapped"/> — the output of
/// <see cref="RecoverySlotWrap.Wrap"/>, called with the requester's long-term public key as the
/// "recovery" recipient. This is the same ephemeral-ECDH-then-AEAD construction issue #120 already
/// built and tests, reused wholesale rather than re-implemented (see this issue's PR body for why
/// a second, near-identical construction would not be justified here).</item>
/// <item><see cref="NewSlotHwBlob"/> (version 2, brief T4 decision 6) — the request's
/// <see cref="YubiKeySlotBlob"/>, echoed so <c>slot accept</c> writes it into the new slot after
/// checking it against its own pending copy. <c>slot accept</c> refuses an approve file without
/// it.</item>
/// <item><see cref="CreatedAt"/>/<see cref="ValidForSeconds"/> (version 3, brief T74) — the approve file's own window
/// (the approver's clock), appended to the K_v wrap's AAD (<see cref="EnrolmentValidity.AadSuffix"/>), so an edit fails
/// the unwrap. A new member needs a format version bump, as for the request file.</item>
/// </list>
/// </summary>
public sealed record SlotApproveFile(
    int FormatVersion,
    byte KeyringFormatVersion,
    string VaultId,
    byte K,
    List<SlotDto> ExistingSlots,
    string NewSlotId,
    string NewSlotPublicKey,
    string NewSlotEphemeralPublicKey,
    string NewSlotWrapped,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? NewSlotHwBlob = null,
    // Brief T5 decision 2: the request's Backend, passed on (null for a YubiKey slot).
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] HardwareBackend? NewSlotBackend = null,
    // Brief T17 ruling 16: base64 of the approver's vault-password file, when its vault folder has one. Optional (it
    // was added without a version bump, read by 0.1.x as an unknown member); the format is version 3 since brief T74.
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? VaultPassword = null,
    // Brief T74 D2 (version 3): when the approve file was made (Unix seconds, UTC, the approver's clock) and for how
    // long it can be accepted. Bound into the K_v wrap's AAD (D3).
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] long? CreatedAt = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] long? ValidForSeconds = null)
{
    /// <summary>
    /// Current format version this build writes and requires on read: 2 since brief T4 (which added
    /// <see cref="NewSlotHwBlob"/>), 3 since brief T74 (<see cref="CreatedAt"/> and <see cref="ValidForSeconds"/>). A new
    /// member needs a version bump, because readers skip members they don't know (an older tswap would read the file
    /// without its expiry).
    /// </summary>
    public const int CurrentFormatVersion = 3;

    /// <summary>Brief T74: the version before the expiry (0.3.3 and older), refused with its own text.</summary>
    public const int NoExpiryFormatVersion = 2;

    /// <summary>Brief T74 D2: the approve file's validity window; only on a record the codec returned (it checked it).</summary>
    [JsonIgnore]
    public EnrolmentTimes Times => SlotEnrolmentFileCodec.TimesOf(CreatedAt, ValidForSeconds);
}

/// <summary>
/// Serialises/deserialises <see cref="SlotRequestFile"/>/<see cref="SlotApproveFile"/> to/from
/// JSON, with explicit version checks on both this small format's own version and (for the
/// approve file) the embedded <see cref="KeyringFormat.KeyringFormatVersion"/> — see
/// <see cref="SlotRequestFile"/>'s doc comment for why JSON was chosen over fixed-binary here, and
/// <c>docs/design/multi-machine-keying.md</c>'s implementation notes on this module's history of
/// version-check gaps (never skip this check for a new persisted format).
/// </summary>
public static class SlotEnrolmentFileCodec
{
    /// <summary>Brief T74 D7: a version 2 request file (tswap 0.3.3 or older), which has no expiry.</summary>
    public const string LegacyRequestFileText =
        "This slot request was made by tswap 0.3.3 or older. It has no expiry, and this tswap no longer approves such " +
        "requests. Nothing was changed. On the requesting machine, update tswap and run 'tswap slot request' again.";

    /// <summary>Brief T74 D7: a version 2 approve file (tswap 0.3.3 or older), which has no expiry.</summary>
    public const string LegacyApproveFileText =
        "This approve file was made by tswap 0.3.3 or older. It has no expiry, and this tswap no longer accepts such " +
        "files. Nothing was changed. It can't be used again: delete it. Update tswap on the approving machine, then have " +
        "this machine's request approved again.";

    /// <summary>A record's <c>Times</c>: valid only on a record the codec returned.</summary>
    internal static EnrolmentTimes TimesOf(long? createdAt, long? validForSeconds) =>
        EnrolmentTimes.TryCreate(createdAt, validForSeconds, out var times, out var problem)
            ? times
            : throw new InvalidOperationException($"This enrolment file record has no usable times ({problem}).");

    public static string SerializeRequest(SlotRequestFile file) =>
        JsonSerializer.Serialize(file, SlotEnrolmentJsonContext.Default.SlotRequestFile);

    /// <summary>
    /// Parses a <see cref="SlotRequestFile"/> previously produced by
    /// <see cref="SerializeRequest"/>. Throws <see cref="TswapException"/> — never a raw
    /// exception — for invalid JSON, a null/empty result, or an unsupported
    /// <see cref="SlotRequestFile.FormatVersion"/>.
    /// </summary>
    public static SlotRequestFile DeserializeRequest(string json)
    {
        SlotRequestFile? file;
        try
        {
            file = JsonSerializer.Deserialize(json, SlotEnrolmentJsonContext.Default.SlotRequestFile);
        }
        catch (JsonException ex)
        {
            throw new TswapException($"Slot request file is not valid JSON: {Validation.TerminalSafeLine(ex.Message)}");
        }

        if (file is null)
            throw new TswapException("Slot request file is empty or invalid.");
        if (file.FormatVersion == SlotRequestFile.PairFormatVersion)
            throw new TswapException(
                "This slot request was made by an older tswap, which enrols a YubiKey pair. Keyring slots now take " +
                "one YubiKey each, and pair enrolments are no longer accepted. On the requesting machine, update " +
                "tswap and run 'tswap slot request <file>' again with one YubiKey plugged in.");
        if (file.FormatVersion == SlotRequestFile.NoExpiryFormatVersion)
            throw new TswapException(LegacyRequestFileText);
        if (file.FormatVersion != SlotRequestFile.CurrentFormatVersion)
            throw new TswapException(
                $"Unsupported slot request file format version {file.FormatVersion} " +
                $"(this build supports {SlotRequestFile.CurrentFormatVersion}). Use a matching tswap version on both machines.");
        if (file.HwBlob is not null)
            ValidateNewSlotBlob(file.Backend, DecodeVariable(file.HwBlob, "slot request file's hardware blob"), "slot request file");
        RequireTimes(file.CreatedAt, file.ValidForSeconds, "slot request file");
        if (file.VaultId is not null)
            DecodeFixed(file.VaultId, KeyringFormat.VaultIdSize, "slot request file's vault id");

        return file;
    }

    public static string SerializeApprove(SlotApproveFile file) =>
        JsonSerializer.Serialize(file, SlotEnrolmentJsonContext.Default.SlotApproveFile);

    /// <summary>
    /// Parses a <see cref="SlotApproveFile"/> previously produced by
    /// <see cref="SerializeApprove"/>. Throws <see cref="TswapException"/> — never a raw
    /// exception — for invalid JSON, a null/empty result, an unsupported
    /// <see cref="SlotApproveFile.FormatVersion"/>, or an unsupported embedded
    /// <see cref="SlotApproveFile.KeyringFormatVersion"/> (this build's <c>slot accept</c> would
    /// otherwise silently reconstruct the wrong AAD and fail the AEAD unwrap with a confusing
    /// "authentication failed" message instead of a clear version error).
    /// </summary>
    public static SlotApproveFile DeserializeApprove(string json)
    {
        SlotApproveFile? file;
        try
        {
            file = JsonSerializer.Deserialize(json, SlotEnrolmentJsonContext.Default.SlotApproveFile);
        }
        catch (JsonException ex)
        {
            throw new TswapException($"Slot approve file is not valid JSON: {Validation.TerminalSafeLine(ex.Message)}");
        }

        if (file is null)
            throw new TswapException("Slot approve file is empty or invalid.");
        if (file.FormatVersion == SlotApproveFile.NoExpiryFormatVersion)
            throw new TswapException(LegacyApproveFileText);
        if (file.FormatVersion != SlotApproveFile.CurrentFormatVersion)
            throw new TswapException(
                $"Unsupported slot approve file format version {file.FormatVersion} " +
                $"(this build supports {SlotApproveFile.CurrentFormatVersion}). Use a matching tswap version on both machines.");
        // Version 2 (a YubiKey keyring vault from before issue #154) and 3 are both current:
        // slot accept keeps the approving vault's version, which its slots' AEAD binds.
        if (file.KeyringFormatVersion is not (KeyringFormat.KeyringFormatVersionWithoutHwBlob or KeyringFormat.KeyringFormatVersion))
            throw new TswapException(
                $"Unsupported keyring format version {file.KeyringFormatVersion} in approve file " +
                $"(this build supports {KeyringFormat.KeyringFormatVersionWithoutHwBlob} and {KeyringFormat.KeyringFormatVersion}).");

        // The new slot's YubiKey blob (brief T4): strictly decoded, and only in a keyring that has
        // the hwBlob column. Its absence is refused by 'slot accept', which needs it.
        if (file.NewSlotHwBlob is not null)
        {
            if (file.KeyringFormatVersion < KeyringFormat.KeyringFormatVersion)
                throw new TswapException(
                    $"Malformed slot approve file: a keyring format version {file.KeyringFormatVersion} slot cannot carry a hardware blob.");
            ValidateNewSlotBlob(file.NewSlotBackend, DecodeVariable(file.NewSlotHwBlob, "approve file's new slot hardware blob"), "slot approve file");
        }

        // A slot's hwBlob must be one KeyringCodec.Encode can write (security review of T2):
        // reject it here with a clear error instead of a raw ArgumentException at slot accept.
        foreach (var slot in file.ExistingSlots ?? [])
        {
            if (slot.HwBlob is null)
                continue;
            if (file.KeyringFormatVersion < KeyringFormat.KeyringFormatVersion)
                throw new TswapException(
                    $"Malformed slot approve file: a keyring format version {file.KeyringFormatVersion} slot cannot carry a hardware blob.");
            if (slot.Kind == SlotKind.Recovery)
                throw new TswapException("Malformed slot approve file: a recovery slot cannot carry a hardware blob.");
            var hwBlob = DecodeVariable(slot.HwBlob, "approve file's existing slot hardware blob");
            if (hwBlob.Length > KeyringFormat.MaxHwBlobSize)
                throw new TswapException(
                    $"Malformed slot approve file: a slot's hardware blob is {hwBlob.Length} bytes, more than the {KeyringFormat.MaxHwBlobSize}-byte limit.");
        }
        RequireDistinctSlotIds(file);
        RequireTimes(file.CreatedAt, file.ValidForSeconds, "slot approve file");

        return file;
    }

    /// <summary>
    /// Nothing binds the approve file's slot list, and <c>slot accept</c> builds the keyring from it plus the new slot:
    /// an id in the list twice, or the new slot's id in it, would make a keyring <see cref="KeyringCodec.Decode"/>
    /// refuses, found only after it was written. Refused here, where the file is read, before any write or backup.
    /// </summary>
    private static void RequireDistinctSlotIds(SlotApproveFile file)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var slot in file.ExistingSlots ?? [])
        {
            var id = Convert.ToHexStringLower(DecodeFixed(slot.SlotId, KeyringFormat.SlotIdSize, "approve file's existing slot id"));
            if (!seen.Add(id))
                throw new TswapException(
                    $"Malformed slot approve file: slot {id[..8]} is in its slot list more than once. {ApproveAgainText}");
        }
        if (file.NewSlotId is null)
            return; // slot accept refuses a file without it, with its own text
        var newId = Convert.ToHexStringLower(DecodeFixed(file.NewSlotId, KeyringFormat.SlotIdSize, "approve file's slot id"));
        if (seen.Contains(newId))
            throw new TswapException(
                $"Malformed slot approve file: the new slot's id {newId[..8]} is also in its slot list. {RequestAgainText}");
    }

    private const string ApproveAgainText = "Have the request approved again. Nothing was changed.";

    /// <summary>The new slot's id already in the approver's keyring: approving the same request again can't help.</summary>
    private const string RequestAgainText = "Run 'tswap slot request' again on this machine and have the new request approved. Nothing was changed.";

    /// <summary>
    /// Brief T74 D2, the last check of a version 3 file: both times present and in range. The codec has no clock; the
    /// commands check the window itself (<see cref="EnrolmentValidity.Check"/>).
    /// </summary>
    private static void RequireTimes(long? createdAt, long? validForSeconds, string what)
    {
        if (!EnrolmentTimes.TryCreate(createdAt, validForSeconds, out _, out var problem))
            throw new TswapException($"Malformed {what}: {problem}");
    }

    /// <summary>FIDO2 plan, task 2: a request or approve file whose new slot is a FIDO2 slot.</summary>
    public const string Fido2SlotNotEnrolledText =
        "A FIDO2 slot isn't requested or approved; add it with 'tswap slot add --fido2' on a machine that can open the vault.";

    /// <summary>
    /// The new slot's blob in a request or approve file, checked against the backend the file
    /// names (brief T5 decision 2): none or YubiKey ⇒ a strictly decoded <see cref="YubiKeySlotBlob"/>
    /// (brief T4); TPM or Secure Enclave ⇒ an opaque blob within <see cref="KeyringFormat.MaxHwBlobSize"/>
    /// that is not a YubiKey blob (a mislabelled request is refused rather than guessed at). A FIDO2 slot
    /// (FIDO2 plan, task 2) is never requested or approved: <see cref="Fido2SlotNotEnrolledText"/>; a damaged
    /// FIDO2 (version 3) blob gets the FIDO2 parser's corrupt text.
    /// </summary>
    private static void ValidateNewSlotBlob(HardwareBackend? backend, byte[] hwBlob, string what)
    {
        if ((backend ?? HardwareBackend.YubiKey) == HardwareBackend.YubiKey)
        {
            var kind = YubiKeySlotKinds.Classify(hwBlob);
            if (kind is YubiKeySlotKind.Fido2)
                throw new TswapException(Fido2SlotNotEnrolledText);
            if (hwBlob.Length > 4 && hwBlob[4] == Fido2SlotBlob.Version)
                throw new TswapException(kind is YubiKeySlotKind.Corrupt corrupt ? corrupt.Error : Fido2SlotNotEnrolledText);
            YubiKeySlotBlob.Decode(hwBlob); // not FIDO2: an OTP blob, or the error its parser gives
            return;
        }
        if (YubiKeySlotBlob.IsYubiKeyBlob(hwBlob))
            throw new TswapException(
                $"Malformed {what}: it names the '{backend!.Value.DisplayName}' backend but carries a YubiKey slot blob.");
        SlotReceiptCodec.ValidateHwBlob(hwBlob, what);
    }

    /// <summary>
    /// Decodes a base64 field to exactly <paramref name="expectedLength"/> bytes. Throws
    /// <see cref="TswapException"/> — never a raw <see cref="FormatException"/> or silent
    /// truncation — for invalid base64 or a wrong-length result, naming
    /// <paramref name="what"/> in the error so a corrupted enrolment file points at the actual
    /// offending field rather than a generic decode failure.
    /// </summary>
    public static byte[] DecodeFixed(string base64, int expectedLength, string what)
    {
        var bytes = DecodeVariable(base64, what);
        if (bytes.Length != expectedLength)
            throw new TswapException($"Malformed enrolment file: {what} must be {expectedLength} bytes, got {bytes.Length}.");
        return bytes;
    }

    /// <summary>Decodes a base64 field of any length. Throws <see cref="TswapException"/> for invalid base64.</summary>
    public static byte[] DecodeVariable(string base64, string what)
    {
        try
        {
            return Convert.FromBase64String(base64);
        }
        catch (FormatException)
        {
            throw new TswapException($"Malformed enrolment file: {what} is not valid base64.");
        }
    }
}

/// <summary>
/// Brief T74 D2: the request and approve files' own JSON context, strict where <see cref="TswapJsonContext"/> isn't: a
/// member given twice is refused (<c>AllowDuplicateProperties = false</c>), so a file can't say one <c>CreatedAt</c> to
/// one reader and another to the next. Numbers must be JSON number tokens and comments are refused (the defaults).
/// Output is what <see cref="TswapJsonContext"/> wrote (indented, no naming policy).
/// </summary>
[JsonSerializable(typeof(SlotRequestFile))]
[JsonSerializable(typeof(SlotApproveFile))]
[JsonSourceGenerationOptions(WriteIndented = true, AllowDuplicateProperties = false)]
internal partial class SlotEnrolmentJsonContext : JsonSerializerContext { }
