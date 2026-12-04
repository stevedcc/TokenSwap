# Brief T74: slot request and approve file hygiene (#498, #499)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.3.4. Issues #498 (the pending slot's private key in plain text) and #499 (approve and request files linger
and never expire). Base `origin/main` at 1d59eab; branch `brief/t74`; every citation is at 1d59eab. Background: the
post-quantum inventory on `design/pq-inventory` (`docs/design/2026-12-pq-inventory.md`, rows 1-6); the hybrid ML-KEM
wrap is #442 and stays out of this brief.

Read AGENTS.md and CLAUDE.md first, then:
- `TswapCli/Commands/SlotCommand.cs`: `ExecuteRequest` `:113-238` (YubiKey keypair and enrol `:175-181`, pending config
  `:184-201`, backup `:205-210`), `ExecuteHardwareRequest` `:248-345` (enrol `:269-287`, pending config `:290-305`, backup
  `:308-313`), `WriteRequestFile` `:461-470`, `ExecuteApprove` `:499-683` (sudo `:520`, request parse `:547`, wrap
  `:607-616`, approve file `:618-634`, closing lines `:657-682`), `ExecuteAccept` `:735-1002` (pending checks `:781-799`,
  cross-checks `:801-831`, password files `:839-842`, unwrap `:845-847`, password and KEK_slot `:849-890`, slot wrap
  `:891-901`, final config `:914-926`, the three save branches `:928-973`, receipt `:975-978`, closing lines
  `:980-1001`), `AcceptRequestPasswordDiffersText` `:1005`, `CheckAcceptVaultPasswords` `:1014`, `DecodePending`
  `:1065-1076`.
- `TswapCli/Commands/SlotEnrol.cs`: the continue branch `:117-133`, `AcceptStep` `:445-483`, `CleanStaged` `:486-490`,
  `Enrolled` `:542-549`, `PendingMatches` `:728`.
- `TswapCli/YubiKeySlotEnrolment.cs` `:29-33`, `:88-124` (`EnrolSerial` takes the password and returns a v2 KEK);
  `TswapCli/VaultPasswordChoice.cs` (`PrintTpmLockoutNotice` `:146`, `AskExisting` `:238-245`, `AskUnverified`
  `:251-259`, `WrongPasswordText` `:29-30`).
- `TswapCore/Keyring/SlotEnrolmentFile.cs` (all of it), `SlotPayloadWrap.cs` `:36-80` and `BuildAad`,
  `RecoverySlotWrap.cs` `:76-160`, `MachineSlotWrap.cs`, `YubiKeySlotKek.cs`, `SlotKeyPair.cs`.
- `TswapCore/Models.cs` (`Config` pending fields `:107-130`, `PendingVaultPassword` `:176`, `TswapJsonContext`
  `:445-451`), `TswapCore/Storage.cs` (`BackupConfig` `:82-85`, `LoadConfig` `:103-113`, `SaveConfig` `:115-121`),
  `TswapCore/RecordVaultStore.cs` (`BackupConfig` `:214`, `SaveConfig` `:233-…`), `TswapCore/IVaultStore.cs`
  (`IFileVaultStore` `:47-72`), `TswapCore/FileOwnership.cs` (`FileBackup.Copy` `:592-597`).
- Tests: `TswapTests/VaultPasswordJoinTests.cs`, `SlotRequestOneKeyTests.cs`, `SlotEnrolmentFileCodecTests.cs`,
  `SlotEnrolmentFileTests.cs`, `HwBlobHardeningTests.cs`, `SlotEnrolTests.cs`, `TimeProviderTests.cs` (a shared fixed
  clock across machines, `:166-185`), `FleetMachine.cs` (`Time` `:96`, `Clock` `:89`, seams `:50-74`, `:203-212`),
  `RecordVaultTestSupport.cs` (`FuncTimeProvider` `:13`), `TpmInitCliTests.cs:399-402` (recovering KEK_slot through
  `SimulatedHardwareService`).
- Docs: `docs/multi-machine.md` (join table `:24-53`, the enrolment folder `:267-297`), `docs/security-model.md`
  (`:105-159`), `docs/design/multi-machine-keying.md` (`:352-410`).

**How to work.** One commit per task, in order. **Test first: for each task, write its tests, run them and quote the
failures, then write the code.** A test that pins behaviour that already holds passes as soon as it is written; its
break-it-once mutation is then the evidence. Each key test has a break-it-once check: change the line named, see the
named test fail, revert; name the line and the failing test in the commit message. `./runtests.sh --unit` after each
task, the full `./runtests.sh` at the end. No hardware suites, `ykman`, `sudo`, real YubiKeys or `~/.config/tswap`:
hardware goes through the existing simulated services (`SimulatedYubiKeyService`, `SimulatedHardwareService` through
`FleetMachine { Tpm = … }` and its Secure Enclave equivalent). **Tests never use the real clock**: every new test sets
`FleetMachine.Time` (or calls the new code with a `DateTimeOffset`) from a fixed instant, and moves time by setting it;
no sleeps. No message and no custom test failure text contains a secret value (a private key, K_v, KEK_slot, a
password or their encodings). Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`; commit with
explicit paths; no push, merge or rebase. Stop and report when the brief can't be built as written. **No existing
test's assertion changes except the three named in "Existing tests", and only once the owner has sanctioned them**
(until then, stop before changing them and report). Changing an existing test's *input* because a rule changed (a file
now needs its new fields, a request now reads a password) is allowed; list each such test in the commit message.

## What is wrong (evidence)

**#498, the pending key.** `slot request` writes the new slot's X25519 private key into `config.json` as plain
base64: `PendingSlotPrivateKey: Convert.ToBase64String(slotKeyPair.PrivateKey)` (`SlotCommand.cs:199` for a YubiKey,
`:302` for a TPM or Secure Enclave; the field is `Models.cs:124`). It stays there until `slot accept` reads it
(`:799`), unwraps K_v from the approve file with it (`:845-847`) and clears it (`:923`). The approve file is
`RecoverySlotWrap.Wrap(K_v, requester public key, …)` (`:610`), so whoever reads that `config.json` and gets the
approve file has K_v with classical maths and no tswap at all. Beyond the issue: every config backup of a pending
config keeps the key too, since `BackupConfig` is a byte copy (`FileBackup.Copy`, `FileOwnership.cs:592-597`) and is
called on a pending config by a repeated `slot request` (`:205-210`, `:308-313`), `slot accept --vault-dir` (`:945`)
and `init` (`InitCommand.cs:142`, `:494`).

KEK_slot, the key the finished slot is wrapped under, is in hand at request time and thrown away:
`CryptographicOperations.ZeroMemory(kekSlot)` at `:179` (YubiKey) and `:287` (TPM, Secure Enclave), because accept
recovers it again (`:868`, `:878`). A YubiKey password slot's KEK_slot is not computed at request at all: the request
asks for no password and only marks the blob (`blob.WithPassword()`, `:180-181`), and accept derives the v2 KEK with
the password it asks for (`YubiKeySlotKek.Recover`, `YubiKeySlotKek.cs:49-77`). For a TPM or Secure Enclave the
password is the hardware object's own auth (inventory rows 4-6), typed at request (`:275-281`) and checked by the
device at accept.

**#499, the files.** `ExecuteAccept` never deletes the approve file it reads (`:735-1002`: no delete of `path`). Neither
file has a time: `SlotRequestFile` (`SlotEnrolmentFile.cs:50-52`) and `SlotApproveFile` (`:105-120`) carry none, so a
request can be approved and an approve file accepted at any later date. `slot enrol --via` deletes its local
enrolment folder on success (`SlotEnrol.cs:542-549`) and has the host clean its staging folder (`:326-329`, `:343`); on
a failed merge both are kept and the message says so (`:332-336`, `cleanSentence` `:257`).

**Why the format version must change (parser-first).** Both files are read through `TswapJsonContext`
(`SlotEnrolmentFile.cs:151`, `:192`), whose options are only `WriteIndented = true` (`Models.cs:450`): unknown members
are skipped, duplicate members are allowed (the last wins), names are case-sensitive, numbers must be JSON number
tokens. A 0.3.3 binary given a file with new optional members would **ignore them and skip the expiry**. What 0.3.3
does refuse is any other `FormatVersion`: `!= 2` for a request (`:165-168`) and for an approve file (`:201-204`), with
"Unsupported slot … file format version N (this build supports 2). Use a matching tswap version on both machines." So
the new fields ship with `FormatVersion` 3, and 0.3.3 refuses every new file instead of reading it without its expiry.

## Owner decisions

None yet. See "Questions for the owner" at the end; the body states the design as decided by the brief writer.

## Design decisions

**D1. One validity rule, three places.** A new `TswapCore/Keyring/EnrolmentValidity.cs`:
- `public const long DefaultValidForSeconds = 604_800;` (7 days), `public const long MaxValidForSeconds = 2_592_000;`
  (30 days), `public const long MaxCreatedAt = 253_402_300_799;` (9999-12-31T23:59:59Z, so
  `DateTimeOffset.FromUnixTimeSeconds` never throws), `public static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(10);`
- `public enum EnrolmentValidityState { Valid, Expired, FromTheFuture }` and
  `public static EnrolmentValidityState Check(long createdAt, long validForSeconds, DateTimeOffset now)`: with
  `created = FromUnixTimeSeconds(createdAt)` and `expires = FromUnixTimeSeconds(createdAt + validForSeconds)`,
  **`FromTheFuture` when `created > now + ClockSkew`, else `Expired` when `now >= expires`, else `Valid`.** Valid is
  `created − 10 min ≤ now < expires`, compared at full `DateTimeOffset` precision (never truncated seconds).
- `public static DateTimeOffset ExpiresAt(long createdAt, long validForSeconds)` and
  `public static string Format(DateTimeOffset t)` = `t.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + " UTC"`.
- Writers set `CreatedAt = ctx.Time.GetUtcNow().ToUnixTimeSeconds()` and `ValidForSeconds = DefaultValidForSeconds`.

Where it is checked: `slot approve` on the request file (approver's clock); `slot accept` on its own pending request
(this machine's clock, from config) and then on the approve file; `slot enrol` before continuing a kept pending
request. Every check runs before any password prompt, hardware call or write.

Why these values: 7 days is the issue's own example and covers carrying files between sites over a weekend;
`slot enrol --via` finishes in minutes. **Not configurable** in 0.3.4: no flag (less to parse, nothing to get wrong),
but readers accept any `ValidForSeconds` from 1 to 30 days, so a later flag needs no format change. Why 10 minutes of
skew: NTP-synced machines differ by well under a second; 10 minutes covers a VM or laptop resumed from sleep before
its clock catches up, and is still far below the 7-day window. The skew applies only to "made in the future": a file
whose maker's clock was behind just looks older and expires a little early, which fails safe. A machine with no
real-time clock that boots at 1970 makes files that are refused as expired at once (their date is in the message).

**D2. File format version 3 (both files).** New members, appended as the last positional parameters of each record,
`[property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] long? CreatedAt = null` and
`… long? ValidForSeconds = null`, JSON names exactly `"CreatedAt"` and `"ValidForSeconds"` (Unix time in whole
seconds, UTC; a duration in whole seconds). `SlotRequestFile.CurrentFormatVersion` and
`SlotApproveFile.CurrentFormatVersion` become 3; new `public const int NoExpiryFormatVersion = 2;` on both.

The two records move from `TswapJsonContext` (`Models.cs:445-447`: drop the three `JsonSerializable` lines for
`SlotRequestFile`, `SlotApproveFile`, `SlotDto`) to a new
`[JsonSourceGenerationOptions(WriteIndented = true, AllowDuplicateProperties = false)] internal partial class SlotEnrolmentJsonContext`
in `SlotEnrolmentFile.cs`, used by all four codec methods. Output is byte-for-byte what `TswapJsonContext` writes plus
the two members (no naming policy either way). If `AllowDuplicateProperties = false` does not refuse a duplicate
member of these positional records (row V11), stop and report.

What `DeserializeRequest` / `DeserializeApprove` accept, in this order (existing checks first, so existing refusal
tests keep their messages):
1. Not JSON, `null`, version 1: as today (`:149-164`, `:189-200`). A duplicate member, a string, fraction, exponent or
   out-of-`long` number in either new member, trailing text after the object, or a comment: System.Text.Json throws, so
   the existing "Slot request file is not valid JSON: …" / "Slot approve file is not valid JSON: …".
2. `FormatVersion` 2: `LegacyRequestFileText` / `LegacyApproveFileText` (D7), before any other check.
3. Any version but 3: the existing "Unsupported … (this build supports 3) …".
4. Every existing check of the version (blobs, keyring version, slots).
5. Then, last: `CreatedAt` null or absent → `Malformed slot request file: CreatedAt is missing.` (approve file: `Malformed
   slot approve file: …`); likewise `ValidForSeconds is missing.`; `CreatedAt` outside 1..`MaxCreatedAt` →
   `Malformed slot request file: CreatedAt must be a Unix time in seconds from 1 to 253402300799, got <n>.`;
   `ValidForSeconds` outside 1..`MaxValidForSeconds` → `Malformed slot request file: ValidForSeconds must be from 1 to
   2592000, got <n>.` A member spelled in another case (`"createdAt"`) is unknown, skipped, and so "is missing".

The codec has no clock: it checks shape only; the commands call `EnrolmentValidity.Check`.

**D3. The approve file's validity is bound into the K_v wrap.** The approve file's only integrity is the AEAD around
K_v (`RecoverySlotWrap` → `SlotPayloadWrap`, AAD `BuildAad(formatVersion, vaultId, k, slotId)`). Version 3 appends
`EnrolmentValidity.AadSuffix(createdAt, validForSeconds)` = `"tswap/approve-validity/v1"u8 || int64 big-endian
createdAt || int64 big-endian validForSeconds` (41 bytes) to that AAD. `SlotPayloadWrap.Wrap`/`Unwrap` and
`RecoverySlotWrap.Wrap`/`Unwrap` get a last optional parameter `byte[]? aadSuffix = null`; null leaves the AAD
byte-identical to today (recovery slots, machine slots and every other caller pass nothing). `slot approve` passes the
suffix of the values it writes; `slot accept` passes the suffix of the values it read. An edited `CreatedAt` or
`ValidForSeconds` that still looks valid fails the unwrap with the existing `SlotPayloadWrap.AuthenticationFailedMessage`;
an edit to an expired or future value is refused earlier by D1. The construction (X25519, HKDF, AES-256-GCM) is
unchanged.

The request file has no integrity to bind into (it is attacker-suppliable by design, `SlotCommand.cs:31`, `:517`). Its
expiry is a staleness guard for the approver; the binding that counts is local: `slot request` stores the same two
values in this machine's config (D4), and `slot accept` checks **those**, so an edited request file can't stretch the
enrolment window on the requesting machine.

**D4. The pending key is sealed under KEK_slot.** A new `TswapCore/Keyring/PendingSlotKeySeal.cs`:
- `public const int SealedSize = 60;`, `Info => "tswap/pending-slot-key/v1"u8`.
- `public static byte[] Seal(byte[] slotPrivateKey, byte[] kekSlot, byte[] slotId, byte[] slotPublicKey)`: key =
  `HKDF-SHA256(ikm: kekSlot, 32 bytes, salt: empty, info: Info || slotId)`; AES-256-GCM, fresh random 12-byte nonce,
  16-byte tag, AAD = `Info || slotId || slotPublicKey`; output `nonce || tag || ciphertext` (60 bytes). Wrong input
  lengths (private key 32, KEK 32, slot id 16, public key 32) throw `ArgumentException` (programmer errors).
- `public static byte[] Unseal(byte[] sealedKey, byte[] kekSlot, byte[] slotId, byte[] slotPublicKey)`: a length other
  than 60, or an AEAD failure, throws `TswapException(UnsealFailedMessage)` with `UnsealFailedMessage = "The pending slot
  key could not be opened."` (the commands replace it with D6's texts). The derived key is zeroed in a `finally`.
- Why a derived key and not KEK_slot itself: the same KEK_slot later wraps the finished slot under `SlotPayloadWrap`'s
  AAD; a separate HKDF key keeps the two ciphertexts in separate domains.

`Config` gets three members appended at the end of its parameter list, each `WhenWritingNull`:
`string? PendingSlotSealedKey` (base64 of the 60 bytes), `long? PendingRequestCreatedAt`,
`long? PendingRequestValidForSeconds` (the values written into the request file). `PendingSlotPrivateKey` stays in
`Config` for reading 0.3.3 configs only; no code writes it (D5). Accept clears all four with the others (`:921-926`).

**This is the protection the finished slot will have**, because it is the finished slot's own KEK_slot: the YubiKey's
response (with the stretched vault password for a password slot, the v2 KDF), or the TPM's or Secure Enclave's sealed
object (whose auth is the vault password for a password slot). FIDO2 slots are never requested
(`SlotEnrolmentFileCodec.Fido2SlotNotEnrolledText`, `SlotEnrolmentFile.cs:243-244`), so they have no pending key.

At request:
- YubiKey (`:166-201`): when `VaultPasswordChoice.Decide` says password, read the folder's vault-password file as now
  (`ReadRequestVaultPassword` returns the decoded file too) and ask `VaultPasswordChoice.AskUnverified(ctx, file)` there,
  before "Insert the YubiKey…"; pass the stretched password to `YubiKeySlotEnrolment.Enrol(ctx, slotId, password:
  stretched)`, which marks the blob and derives the v2 KEK itself (`YubiKeySlotEnrolment.cs:100-112`); delete the
  `blob.WithPassword()` lines `:180-181`. Seal with the returned KEK, then zero KEK, stretched password and the private
  key. The closing line `:226` becomes `This slot needs the vault password: 'slot accept' asks for it again.`
- TPM / Secure Enclave (`:269-287`): seal with the KEK `enrolment.Enrol` returns, then zero both.
- The pending config gets `PendingSlotSealedKey`, `PendingRequestCreatedAt`, `PendingRequestValidForSeconds`; never
  `PendingSlotPrivateKey`.

**D5. A 0.3.3 key never goes back to disk.**
- `Storage.SaveConfig` and `RecordVaultStore.SaveConfig` serialise `config with { PendingSlotPrivateKey = null }`: no
  save by 0.3.4 writes it, whatever the caller passes.
- `BackupConfig` (both stores) goes through a new `TswapCore/ConfigBackup.cs`, `public static string Copy(string file,
  DateTime utcNow, DirectoryOwnerMatcher owner)`: reads the bytes; when they parse as a JSON object that has a member
  named exactly `PendingSlotPrivateKey` (any value), the backup is that object without the member, serialised indented;
  otherwise (no such member, or not parseable JSON) the exact bytes, as `FileBackup.Copy` does today. A 0.3.4 sealed key
  stays in a backup as it is: it opens only with this machine's hardware (and password), the same protection the
  finished slot's own copy in that machine's keyring has, and stripping it would change two existing tests (see
  "Questions").
- `IFileVaultStore` gets `bool RemoveLegacyPendingKey()`, implemented in both stores with the same helper: rewrites
  `config.json` (through `Owner.WriteAtomic`, as `SaveConfig` does) without the `PendingSlotPrivateKey` member; returns
  false when there was none. Only the two refusals below call it (a raw rewrite, so it never runs `RecordVaultStore.SaveConfig`'s
  keyring path on a pending config).

**D6. `slot accept`, in this order** (new steps in bold; the rest as today):
1. Arguments, file exists, `--vault-dir` (`:738-777`). **`--receipt` naming the approve file itself** (equal full paths,
   ordinal on Linux, ordinal-ignore-case on Windows and macOS) → `UsageException(acceptUsage + "\n--receipt can't be the
   approve file.")`.
2. `LoadConfig`; no pending request: `PendingSlotId`, `PendingSlotPublicKey`, or both key fields null → the existing
   "No pending 'slot request' found …" (`:782-783`).
3. **Legacy key** (`PendingSlotPrivateKey` not null, with or without a sealed key): `RemoveLegacyPendingKey()`, then
   refuse with `LegacyPendingText(prefix)`; if the rewrite throws `IOException` or `UnauthorizedAccessException`,
   `LegacyPendingNotRemovedText(prefix, configFile, reason)` instead. The approve file is not touched.
4. Hardware blob present (`:787-793`).
5. **Sealed key**: base64 of exactly 60 bytes, and both validity fields present, else
   `Config is corrupted: this machine's pending slot request has no usable sealed key or validity. Run 'tswap slot request' again on this machine.`
6. **The pending request's validity** (`EnrolmentValidity.Check`, this machine's clock): `PendingExpiredText` or
   `PendingFromTheFutureText`.
7. `DeserializeApprove` (D2), cross-checks (`:801-831`).
8. **The approve file's validity**: `ApproveExpiredText` or `ApproveFromTheFutureText`.
9. Vault-password files (`CheckAcceptVaultPasswords`, unchanged, before any prompt).
10. **Password slot** (`passwordFile is not null`): `PrintTpmLockoutNotice`, then `AskUnverified(ctx, passwordFile)`
    (no K_v yet to check it with).
11. KEK_slot as today (`:861-890`), the provider from step 10. A TPM or Secure Enclave
    `VaultPasswordRefusedException` with `WrongPassword` → `AcceptPendingPasswordText` (replaces the catch at `:879-884`).
12. **`PendingSlotKeySeal.Unseal`**: failure → `AcceptPendingPasswordText` for a password slot, else
    `PendingKeyUnsealFailedText(prefix, hardware)` with `hardware` = `VaultPasswordChoice.HardwareName(backend)`.
13. `RecoverySlotWrap.Unwrap(…, aadSuffix: EnrolmentValidity.AadSuffix(approve.CreatedAt, approve.ValidForSeconds))`.
14. **Password slot: `passwordFile.Verifies(vaultKey, stretched)`**; false → `AcceptRequestPasswordDiffersText`
    (unchanged text, `:1005`): the typed password opened the pending key, so it is the request's, and it is not the vault's.
15. Slot wrap, final config, the save branch (`:891-973`). Zero the unsealed private key with K_v and KEK_slot.
16. **Delete the approve file** (D8).
17. Receipt and closing lines (`:975-1001`), unchanged.

What this costs, stated in the docs: a TPM password slot's accept can no longer check the password against the vault's
verifier before the TPM sees it (the verifier needs K_v, and K_v now needs the unsealed key), so a mistyped password at
accept counts once against the TPM's dictionary-attack lockout. Every ordinary unlock of the finished slot already
works this way. A YubiKey password request now asks for the password at `slot request`, as TPM and Secure Enclave
requests already do.

**D7. Messages** (exact; `<prefix>` is `ctx.Prefix`, `<C>`, `<E>`, `<N>` are `EnrolmentValidity.Format` of created,
expires and now). Command texts are `internal static` methods or constants on `SlotCommand`, codec texts `public const`
on `SlotEnrolmentFileCodec`, so tests use the members, not copies.

| Member | Text |
|---|---|
| `RequestExpiredText` | `This slot request was made at <C> and expired at <E>. Nothing was changed. On the requesting machine, run '<prefix> slot request' again (or '<prefix> slot enrol ... --fresh'), and approve the new request.` |
| `RequestFromTheFutureText` | `This slot request says it was made at <C>, more than 10 minutes ahead of this machine's clock (<N>). Nothing was changed. Check both machines' clocks, then run '<prefix> slot request' again on the requesting machine.` |
| `PendingExpiredText` | `This machine's pending slot request was made at <C> and expired at <E>. Nothing was changed. Run '<prefix> slot request <file>' again (or '<prefix> slot enrol ... --fresh') and have the new request approved.` |
| `PendingFromTheFutureText` | `This machine's pending slot request says it was made at <C>, more than 10 minutes ahead of this machine's clock (<N>). Nothing was changed. Check this machine's clock, or run '<prefix> slot request <file>' again.` |
| `ApproveExpiredText` | `This approve file was made at <C> and expired at <E>. Nothing was changed. Have this machine's request approved again (sudo <prefix> slot approve <request-file> <approve-file> on a machine that opens the vault), then accept the new approve file.` |
| `ApproveFromTheFutureText` | `This approve file says it was made at <C>, more than 10 minutes ahead of this machine's clock (<N>). Nothing was changed. Check both machines' clocks, then have this machine's request approved again.` |
| `LegacyRequestFileText` | `This slot request was made by tswap 0.3.3 or older. It has no expiry, and this tswap no longer approves such requests. Nothing was changed. On the requesting machine, update tswap and run 'tswap slot request' again.` |
| `LegacyApproveFileText` | `This approve file was made by tswap 0.3.3 or older. It has no expiry, and this tswap no longer accepts such files. Nothing was changed. Update tswap on the approving machine, then have this machine's request approved again.` |
| `LegacyPendingText` | `This machine's pending slot request was made by tswap 0.3.3 or older, which kept its private key unprotected in config.json. tswap has removed that key, so this request can't be finished. Run '<prefix> slot request <file>' again (or '<prefix> slot enrol ... --fresh') and have the new request approved. Delete every copy of the old request's approve file.` |
| `LegacyPendingNotRemovedText` | `This machine's pending slot request was made by tswap 0.3.3 or older, which kept its private key unprotected in <configFile>, and tswap couldn't remove it (<reason>). This request can't be finished. Run '<prefix> slot request <file>' again, which replaces it, and delete every copy of the old request's approve file.` |
| `AcceptPendingPasswordText` | `That password doesn't open this machine's pending slot request. Nothing was changed.` + newline + `If you mistyped it, run 'slot accept' again.` + newline + `If you typed this vault's password: ` + `AcceptRequestPasswordDiffersText` |
| `PendingKeyUnsealFailedText` | `This machine's pending slot key doesn't open with its <hardware>: config.json or the device changed since 'slot request'. Nothing was changed. Run '<prefix> slot request <file>' again and have the new request approved.` |
| `ApproveDeletedLine` (stdout) | `Approve file deleted: <full path> (it isn't needed any more; delete any other copies of it).` |
| `ApproveNotDeletedText` (stderr) | `Note: couldn't delete the approve file <full path> (<reason>). Delete it yourself, and any other copies: it holds the vault key, wrapped to this machine's slot.` |
| `ApproveLinkNote` (stderr) | `Note: <full path> was a link; only the link was deleted. Delete the file it pointed to yourself: <target>.` |
| `RequestValidUntilLine` (stdout) | `It expires at <E>: have it approved and accepted before then.` |
| `ApproveValidUntilLine` | `It expires at <E>. 'slot accept' deletes the copy it reads; once it has been carried over, delete this one.` |

`<reason>` is the exception's one-line message (`OneLine`, as `SlotEnrol` uses). `RequestValidUntilLine` follows
`Request file written to: …` (`:228`, `:335`); `ApproveValidUntilLine` follows `✓ Approved. Approve file written to …`
(`:673`, `:676`, on stderr in the stdout form as every other line there); the staged form (`slot enrol`) prints neither.
`ApproveDeletedLine` is printed when the file goes (step 16), before `✓ Slot accepted`, so the existing `EndsWith`
assertions on accept's closing lines (`SlotAcceptReceiptTextTests.cs:61`, `:76`, `:89`) keep holding.

**D8. `slot accept` deletes the approve file.** Step 16 of D6, after the finished config is saved (the approve file can
never be used on this machine again) and before the receipt is written. `File.Delete(path)` on the path given (from
`slot enrol` too, whose `approve.json` is that path). `path` is reported as `Path.GetFullPath(path)`. A path that is a
symbolic link (`new FileInfo(path).LinkTarget is not null`): the link is deleted, never its target, and
`ApproveLinkNote` names the resolved target. `IOException` or `UnauthorizedAccessException` (read-only media, a file
open elsewhere on Windows): `ApproveNotDeletedText`, and accept still succeeds (exit 0). A refused accept leaves the
file as it was. A test seam `AcceptFileSeams { Action<string>? BeforeApproveDelete }` on `CommandContext` (next to
`EnrolSeams`, `CommandContext.cs:208`), passed through by `FleetMachine` like `EnrolSeams` (`FleetMachine.cs:53`,
`:211`), lets a test make the delete throw.

`slot enrol` already removes its own copies on success (`Enrolled`, `CleanStaged`); after a failed merge it keeps its
folder and the host's staging folder by design and says so. Unchanged; the local `approve.json` is now gone after a
successful accept either way.

**D9. 0.3.3 files and pending requests: refused, not accepted once.** The issue leaves this open; fail closed wins
because it strands nobody:
- A 0.3.3 request (version 2) can only be approved by 0.3.3, which writes a version 2 approve file; a 0.3.4 approver
  refuses it (`LegacyRequestFileText`). A 0.3.3 pending request therefore can only ever meet a version 2 approve file.
  Accepting that once would keep a path that accepts an approve file with no expiry and unwraps with a key that sat in
  plain text, exactly what both issues remove.
- Who is affected: a machine that ran `slot request` on 0.3.3 and is upgraded before `slot accept`. What it costs:
  `slot request` again (one hardware enrolment) and `slot approve` again, both machines on 0.3.4. Nothing is lost: the
  approving machine's vault is untouched until a receipt is merged, and the pending machine has no vault yet. Its
  stale `ApprovedSlots` entry on the approver is harmless (no receipt for it can be made).
- Mixed versions refuse clearly in both directions: 0.3.3 refuses version 3 files ("Unsupported … version 3 … Use a
  matching tswap version on both machines."); a 0.3.3 binary reading a 0.3.4 pending config finds no
  `PendingSlotPrivateKey` and says "No pending 'slot request' found", and its next save drops the members it doesn't
  know.
- The plain key is removed as soon as 0.3.4 meets it on the enrolment path (`slot accept`, `slot enrol`), never
  written again by any save (D5), and stripped from any backup 0.3.4 makes. Other commands on such a machine are refused
  by the pending-enrolment guard (`VaultUnlocker.cs:170`) and don't write; the docs tell the user to run `slot request`
  again. Backups made by 0.3.3 are not searched for (out of scope; the docs say to delete them).

**D10. `slot enrol` continuing a kept request** (`SlotEnrol.cs:117-133`, before any SSH call): a legacy key → as D6
step 3 (`RemoveLegacyPendingKey`, `LegacyPendingText`, which names `--fresh`); expired or from the future → D7's
`PendingExpiredText` / `PendingFromTheFutureText`. `--fresh` skips both, as it skips the branch today.

## Task 1: expiry on request and approve files (#499, items 2 and 3)

`EnrolmentValidity` (D1), format version 3 and the strict context (D2), the AAD suffix (D3), the pending validity
members of `Config` (D4's last two), the request and approve writers and their `…ValidUntilLine`s, the checks in
approve, accept (D6 steps 5's validity half, 6, 7, 8, 13) and enrol (D10's expiry half), and D7's six validity texts and
the two legacy file texts. Write the tests, run them and quote the failures, then write the code.

**V. Codec rows** (`SlotEnrolmentFileCodecTests`, one theory per file kind, both kinds generated from one row list):

| # | Input (otherwise a valid version 3 file) | Outcome |
|---|---|---|
| V1 | round trip with `CreatedAt` 1796378400 (2026-12-04T10:00:00Z), `ValidForSeconds` 604800 | equal record; JSON contains `"CreatedAt": 1796378400` and `"ValidForSeconds": 604800` |
| V2 | `FormatVersion` 2, no new members | `LegacyRequestFileText` / `LegacyApproveFileText` |
| V3 | `FormatVersion` 2 **with** both members | the same legacy text |
| V4 | `FormatVersion` 4 | `Unsupported … format version 4 (this build supports 3)` |
| V5 | `CreatedAt` absent; `null`; only `"createdAt"` | `CreatedAt is missing.` |
| V6 | `ValidForSeconds` absent; `null` | `ValidForSeconds is missing.` |
| V7 | `CreatedAt` `0`, `-1`, `253402300800` | the CreatedAt range text with `<n>` |
| V8 | `ValidForSeconds` `0`, `-1`, `2592001` | the ValidForSeconds range text |
| V9 | `CreatedAt` `1`, `253402300799`; `ValidForSeconds` `1`, `2592000` | accepted |
| V10 | `"CreatedAt": "1796378400"`, `1796378400.0`, `1.7e9`, `9223372036854775808` | `… is not valid JSON: …` |
| V11 | `CreatedAt` twice (same value, and different values) | `… is not valid JSON: …` |
| V12 | trailing `x` after the object; a `//` comment inside | `… is not valid JSON: …` |
| V13 | V2's file and a valid version 3 file, through a reader built like 0.3.3's (`TswapJsonContext`'s options, version must equal 2) | version 3 refused by that reader: pins that an old reader can't skip the expiry |

**W. The rule** (`EnrolmentValidityTests`, one generated invariant test): anchors `2026-12-04T10:00:00Z`,
`2028-02-29T23:59:59Z`, `2028-02-22T12:00:00Z` (expires 29 Feb), `2026-12-28T00:00:00Z` (expires across the year end);
offsets from created `−1 day`, `−10 min − 1 ms`, `−10 min`, `0`, `+7 days − 1 ms`, `+7 days`, `+7 days + 1 s`,
`+40 days`; `ValidForSeconds` 604800 and 1. The expected state is computed in the test from the inequality in D1,
written out independently; counters per state, each state ≥ 8 hits. Plus single rows: `ExpiresAt` of the 29 Feb anchor
is `2028-03-07T23:59:59Z`; of `2028-02-22T12:00:00Z` is `2028-02-29T12:00:00Z`; `Format` of the first anchor is
`2026-12-04 10:00:00 UTC` under `CultureInfo.CurrentCulture = de-DE` and `ar-SA` (restored in `finally`).

**X. The AAD** (`SlotEnrolmentAadTests`): `AadSuffix(1796378400, 604800)` is the 25 ASCII bytes then
`00 00 00 00 6B 12 8F 20` then `00 00 00 00 00 09 3A 80` (verify with `BinaryPrimitives` in the test, not a copied hex
string alone); a wrap with the suffix doesn't unwrap without it, or with either value changed by 1; a wrap without a
suffix still matches today's AAD (an existing `RecoverySlotWrap` round-trip test passes unchanged).

**C. Through the CLI** (fixed clocks; `R` the requester's `FleetMachine.Time`, `A` the approver's; `T0` =
`2026-12-04T10:00:00Z`):

| # | Flow | Outcome |
|---|---|---|
| C1 | request at R=T0; approve at A=T0+7d−1ms; accept at R=T0+7d−1ms | joins; config, request file and approve file carry the T0 and approve times |
| C2 | approve at A=T0+7d | `RequestExpiredText`; no approve file written; approver's `ApprovedSlots` unchanged; no unlock call |
| C3 | approve at A=T0−10min (approver behind) | approves |
| C4 | approve at A=T0−10min−1ms | `RequestFromTheFutureText` |
| C5 | request at T0, approve at A=T0+1h, accept at R=T0+7d | `PendingExpiredText`; config byte-identical; approve file still there |
| C6 | request at R=T0, approve at A=T0+1h10min, accept at R=T0+1h (the approver's clock 10 min ahead) | joins |
| C7 | as C6 with the approve at A=T0+1h10min+1ms | `ApproveFromTheFutureText` |
| C8 | request 2028-02-29T23:59:59Z, approve 2028-03-01T00:00:00Z, accept 2028-03-07T23:59:58.999Z | joins |
| C9 | as C8, accept at 2028-03-07T23:59:59Z | `PendingExpiredText` |
| C10 | approve's `ValidForSeconds` edited 604800 → 2592000 in the approve file | `SlotPayloadWrap.AuthenticationFailedMessage`; nothing written |
| C11 | approve's `CreatedAt` edited 1 s later (still valid) | the same authentication failure |
| C12 | request file's `CreatedAt` edited to now+1h on the way (approver at T0+2h, so it looks valid) and approved; accept at R=T0+7d | `PendingExpiredText`: the local copy decides |
| C13 | approve with a version 2 request file (written by the test from a version 3 one, members removed) | `LegacyRequestFileText`; no unlock |
| C14 | accept a version 2 approve file (written by the test) | `LegacyApproveFileText`; nothing written |
| C15 | `slot enrol` (batch, loopback transport as `SlotEnrolTests`) continuing a kept request at R=T0+7d | `PendingExpiredText`; no SSH call (`CallLines` empty) |
| C16 | request and approve output | `RequestValidUntilLine` and `ApproveValidUntilLine` with `2026-12-11 10:00:00 UTC` and the approve's own time |

Break-it-once: `>=` → `>` in `Check` (W's `+7 days` rows and C9 fail); skew `10` → `11` minutes (C4, C7, W's
`−10 min − 1 ms` rows fail); drop the suffix in `ExecuteAccept`'s unwrap only (C1 fails with the authentication text,
showing the suffix is really in the approve wrap); drop it in both (C10 fails: the edit is accepted); remove the
approve-side `Check` call (C2 fails); remove the pending `Check` in accept (C5, C12 fail); remove the legacy version 2
branch (V2, C13 fail with "Unsupported"); `AllowDuplicateProperties = true` (V11 fails); remove the enrol check (C15
fails).

## Task 2: the pending key sealed under KEK_slot (#498)

`PendingSlotKeySeal` (D4), the request changes (D4), D5's save, backup and removal, accept steps 2-5 and 9-15 (D6), the
legacy and password texts (D7), enrol's legacy check (D10). Write the tests, run them and quote the failures, then
write the code.

**P1, the invariant (one generated test, `PendingSlotKeyCustodyTests`).** Shapes: YubiKey touch, YubiKey no touch,
YubiKey + password, TPM, TPM + password, Secure Enclave `--with-touch`, `--no-touch`, Secure Enclave + password. For
each: run `slot request` (record stdout and stderr); recover KEK_slot the test's own way (YubiKey:
`YubiKeySlotKek.Recover` with the simulated key, the pending blob, the slot id and, for a password shape, the stretched
password; TPM and Secure Enclave: `new SimulatedHardwareService(backend, key).Unlock(config with { Keyring = null }, …,
password)` as `TpmInitCliTests.cs:399-402`); `PendingSlotKeySeal.Unseal` the config's sealed key with it to get the
private key **K**. Assert that none of these contains K raw (byte search) or as standard base64, base64 without padding,
base64url, lower- or upper-case hex: `config.json`, every `config.json.bak-*`, the request file, request's stdout and
stderr. Then approve and accept, and assert the finished slot's private key (`SlotSecretPayload.Decode(…).SlotPrivateKey`
after unwrapping the own slot with KEK_slot) equals K, accept's output also contains none of K's encodings, and
`PendingSlotSealedKey`, `PendingSlotPrivateKey` and both validity members are gone. For a password shape, unsealing
with the password-free KEK (YubiKey: `Derive`; TPM/SE: `password: null`) fails. Counters per shape, each shape ≥ 1 run;
the test fails if a shape ran 0 times. Failure text names the shape and the encoding, never the bytes.

**P2, accept per shape** (rows of one theory; every row also checks "nothing written" on refusal: config byte-identical,
no vault folder, approve file present):

| # | Shape, input at accept | Outcome |
|---|---|---|
| P2a | each of P1's shapes, right password where one is needed | joins; for a password shape the finished slot needs the password (`SlotPassword.Requires`) |
| P2b | TPM + password, a wrong password | `AcceptPendingPasswordText`; `Tpm:Unlock` called once (`SimulatedHardwareService.ObserveCalls`) |
| P2c | YubiKey + password, a wrong password | `AcceptPendingPasswordText` |
| P2d | Secure Enclave + password, a wrong password | `AcceptPendingPasswordText` |
| P2e | TPM + password, request typed "a different password", accept types the vault's | `AcceptPendingPasswordText`, which contains `AcceptRequestPasswordDiffersText` |
| P2f | TPM + password, request and accept both type "a different password" (not the vault's) | `AcceptRequestPasswordDiffersText` (step 14) |
| P2g | YubiKey, no password, `PendingSlotSealedKey` with one byte flipped | `PendingKeyUnsealFailedText` naming `YubiKey` |
| P2h | TPM, sealed key 59 bytes; not base64; validity member removed | the D6 step 5 corrupted text |
| P2i | `PendingSlotSealedKey` replaced by the same key sealed for another slot id (test calls `Seal`) | `PendingKeyUnsealFailedText` |

**P3, legacy (0.3.3) pending configs.** The test writes a pending config by hand: today's shape, with
`PendingSlotPrivateKey` (a real key, so a v2 approve file could open) and no sealed key.

| # | Action | Outcome |
|---|---|---|
| P3a | `slot accept <approve>` (v3 approve made for the same slot by the test) | `LegacyPendingText`; `config.json` no longer contains the member or K's encodings; every other member unchanged (compare as JSON); the approve file untouched; no hardware call |
| P3b | P3a with the rewrite made to throw (`config.json` replaced by a read-only file on Unix, or a seam on `RemoveLegacyPendingKey`'s write if the store has none: add `Action<string>? BeforeLegacyKeyRemoval` to `AcceptFileSeams`) | `LegacyPendingNotRemovedText` naming the full config path |
| P3c | config with both `PendingSlotPrivateKey` and a sealed key | treated as legacy (P3a's outcome) |
| P3d | `slot enrol --via … ` (batch) with a kept request folder | `LegacyPendingText`; no SSH call; member removed |
| P3e | `slot request` (answer yes) on that config | the new config holds no `PendingSlotPrivateKey`; the backup it reports holds neither the member nor K's encodings, and every other member of the old config |
| P3f | `init --yubikey` (yes) on that config | the same for its backup |
| P3g | `Storage.SaveConfig` and `RecordVaultStore.SaveConfig` given a `Config` with `PendingSlotPrivateKey = "x"` | the written file has no such member (generated over both stores) |
| P3h | `ConfigBackup.Copy` of: the legacy config; a config without the member; a non-JSON file containing the text `PendingSlotPrivateKey` | stripped; byte-identical; byte-identical |

Break-it-once: restore `PendingSlotPrivateKey: Convert.ToBase64String(slotKeyPair.PrivateKey)` at `SlotCommand.cs:199`
(P1 fails for the YubiKey shapes), and separately at `:302` (P1 fails for TPM and Secure Enclave shapes); seal a
YubiKey password request with the password-free KEK (P1's "fails without the password" check and P2c fail); drop
`slotId` from `Seal`'s HKDF info and AAD (P2i fails); remove step 14's verifier check (P2f joins instead of refusing);
remove the `with { PendingSlotPrivateKey = null }` in `Storage.SaveConfig` (P3g fails for that store); make
`ConfigBackup.Copy` a byte copy (P3e, P3h fail); skip `RemoveLegacyPendingKey` in accept (P3a fails).

## Task 3: `slot accept` deletes the approve file (#499, item 1)

D6 steps 1 and 16, D8. Write the tests, run them and quote the failures, then write the code.

| # | Flow | Outcome |
|---|---|---|
| E1 | plain accept, approve file given by relative path | joins; file gone; stdout has `ApproveDeletedLine` with the full path, before `✓ Slot accepted` |
| E2 | accept `--vault-dir`; accept on a record-store machine | file gone in both |
| E3 | `slot enrol` batch and interactive (loopback transport) | joins; no `approve.json` under the joiner's config folder or the host's `enrol-staged` |
| E4 | `BeforeApproveDelete` throws `IOException("read-only file system")` | exit 0, joined; stderr has `ApproveNotDeletedText` with the full path and that reason; file still there |
| E5 | the same with `UnauthorizedAccessException` | the same |
| E6 | approve file is a symlink to a file elsewhere (Unix; on Windows skip only when `File.CreateSymbolicLink` throws `IOException` or `UnauthorizedAccessException`, saying so in the skip reason) | link gone, target present and unchanged; stderr has `ApproveLinkNote` with the target |
| E7 | accept refused (wrong slot id; C5's expiry; P2b's password; the config save failing (a seam or a read-only config folder)) | approve file present and byte-identical |
| E8 | `--receipt` equal to the approve path (as given; and via a different spelling of the same full path) | usage error with `--receipt can't be the approve file.`; nothing written |
| E9 | the receipt write throws after the config save (existing way to make it fail, if one exists; otherwise seam) | the approve file is already deleted (documented order) |

Break-it-once: remove the delete (E1 fails); delete the link's target instead of the link (E6 fails); drop the
`--receipt` check (E8 fails); move the delete before the config save (E7's save-failure row fails).

## Task 4: docs

- `docs/multi-machine.md`: under the join table (`:24-36`), that a request and an approve file are valid for 7 days
  from when they were made (both machines' clocks within 10 minutes), that `slot accept` deletes the approve file it
  reads and you delete any other copies, that a YubiKey request with `--password` now asks for the password at
  `slot request` too, and a short "From 0.3.3" note: requests and approve files made by 0.3.3 are refused, and a
  request pending on a machine upgraded before `slot accept` must be made again (both machines on 0.3.4); delete old
  `config.json.bak-*` files from that time. The enrolment folder paragraph (`:270-273`): `approve.json` is deleted by
  accept; "next to this machine's pending private key" becomes "next to this machine's pending request".
- `docs/security-model.md`: replace "while this machine's pending private key is in its config" (`:147-148`) with the
  sealed key; a short section "Enrolment files: the pending key and expiry" with D4's protection (and that it equals the
  finished slot's), D3's binding and what it does not bind (a crafted approve file can choose its own times, as today it
  chooses its key, `:131-135`), the TPM lockout count of D6, and the 0.3.3 refusal.
- `docs/design/multi-machine-keying.md` (`:352-410`): format version 3, the two members, the AAD suffix layout, the
  pending seal layout, and why the version bump (old readers ignore unknown members).

No change to `Description`, `HelpUsage` or `docs/commands.md` (no new flag). Release notes are the controller's.

## Existing tests

Assertions that change (owner sanction needed; the implementer stops before changing them until it is given):

1. `SlotRequestOneKeyTests.RequestWithKeyA_ApproveOnTpmVault_Accept_KeyAUnlocksTheAcceptedVault` (`:95`):
   `Assert.Equal(2, request.FormatVersion)` → `3`. Why: D2's version bump, which is what makes 0.3.3 refuse the new files.
2. `VaultPasswordJoinTests.Accept_WrongPassword_RefusesBeforeTouchingTheTpm` (`:116-132`): `Contains(NotThisVaultsPassword)`
   → `Contains(AcceptPendingPasswordText)`, and `DoesNotContain("Tpm:Unlock", calls)` → exactly one `Tpm:Unlock`
   (rename the test `Accept_WrongPassword_RefusesAfterOneTpmTry`). Why: the verifier needs K_v, which now needs the
   key sealed under the TPM's KEK (D6).
3. `VaultPasswordJoinTests.RequestYubiKeyWithPassword_AcceptDerivesV2Kek` (`:221`): `DoesNotContain("Vault password",
   requestErr)` → the request asks for it (`Contains(TerminalPasswordProvider.PromptText, requestErr)`), with the
   password added to the request's input. Why: D4 seals a YubiKey password request with the v2 KEK.

Not changing (checked): `Accept_DifferentPasswordAtRequest_SaysRequestAgain` (`AcceptPendingPasswordText` contains
`RequestDiffersText` verbatim); `Accept_VaultPasswordFilesDiffer_Refuses` (step 9 still precedes the prompt);
`KeyringAssemblyTests.cs:48` (`PendingSlotPrivateKey` null after accept); `InitRecordVaultTests.cs:166-177` and
`GuidedInitTests.cs:841-863` (backup byte-equal to a 0.3.4 pending config: sealed keys are byte-copied, D5);
`SlotCommandTests.cs:226` (the no-pending text is kept); `TpmLockoutWarningTests.cs:141-166` (one notice at request,
one at accept); `SlotAcceptReceiptTextTests` (`EndsWith` holds, D7).

Inputs that change (allowed, list them in the commit): every test that builds a version 2 request or approve record or
JSON as a *valid* file (`SlotEnrolmentFileCodecTests` round trips, `SlotEnrolmentFileTests.RequestFile_OtpBlob_StillAccepted`
and the FIDO2 rows only if their order changes, `HwBlobHardeningTests`'s valid cases, `SlotRequestHardwareTests.cs:276-305`)
gets `CurrentFormatVersion` 3 with `CreatedAt` and `ValidForSeconds`; YubiKey `--password` requests get the password in
their input (`SlotEnrolTests.PasswordAndVaultDir_BothStepsGetTheFolder` `:182`: the password first, then the entropy
answer, then accept's password). If any other existing test fails on a new output line or the new order, stop and
report rather than editing it.

## Out of scope

- `slot request --cancel` (re-running `slot request`, `slot enrol --fresh` or `init` replaces the pending config).
- A flag or setting for the validity (D1); expiry of receipts or of the approver's `ApprovedSlots`.
- Removing the host's staging folder earlier after a failed merge (it would change `SlotEnrolTests` call sequences).
- Searching for and cleaning backups made by 0.3.3 (docs only).
- Making `FleetMachine` default to a fixed clock (existing tests keep `TimeProvider.System`; every new test sets one).
- The hybrid ML-KEM wrap (#442); any change to the approve file's X25519 construction.
- Release notes.

## Questions for the owner

1. Sanction the three assertion changes in "Existing tests". The alternative that keeps them seals the pending key with
   the hardware only (no password for TPM or YubiKey password slots), which is weaker than the finished slot and than
   #498 asks.
2. TPM password slots: accept now lets a mistyped password reach the TPM (one dictionary-attack count per typo), as
   every unlock of the finished slot already does. Acceptable?
3. Validity fixed at 7 days (readers accept up to 30), no flag in 0.3.4. Acceptable, or a flag now?
4. A 0.3.4 config backup keeps a pending request's **sealed** key (byte copy). Stripping it too would change the two
   backup-equality tests named above. Keep (the brief's choice) or strip?

## Amendment history

- r0 (2026-12-04): first draft.
