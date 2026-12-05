# Brief T74: slot request and approve file hygiene (#498, #499)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.3.4. Issues #498 (the pending slot's private key in plain text) and #499 (approve and request files linger
and never expire). Base `origin/main` at 1d59eab; branch `brief/t74`; every citation is at 1d59eab. Background: the
post-quantum inventory on `design/pq-inventory` (`docs/design/2026-12-pq-inventory.md`, rows 1-6); the hybrid ML-KEM
wrap is #442 and stays out of this brief.

Read AGENTS.md and CLAUDE.md first, then:
- `TswapCli/Commands/SlotCommand.cs`: `ExecuteRequest` `:113-238` (YubiKey keypair and enrol `:175-181`, pending config
  `:184-201`, backup `:205-210`), `ExecuteHardwareRequest` `:248-345` (enrol `:269-287`, pending config `:290-305`, backup
  `:308-313`), `WriteRequestFile` `:461-470`, `ExecuteApprove` `:499-683` (sudo `:520`, request parse and blob decode
  `:547-587`, `LoadConfig` `:589`, wrap `:607-616`, approve file `:618-635`, closing lines `:661-682`), `ExecuteAccept`
  `:735-1002` (pending checks `:781-799`, cross-checks `:801-831`, password files `:839-842`, unwrap `:845-847`,
  password and KEK_slot `:849-890`, slot wrap `:891-901`, final config `:914-926`, the three save branches `:928-973`
  with the `--vault-dir` backup `:944-945`, receipt `:975-978`, closing lines `:980-1001`),
  `AcceptRequestPasswordDiffersText` `:1005`, `CheckAcceptVaultPasswords` `:1014`, `DecodePending` `:1065-1076`.
- `TswapCli/Commands/SlotEnrol.cs`: `EnrolFolderName` `:40`, the continue branch `:117-133`, `--fresh` deleting other
  folders `:423-426`, `AcceptStep` `:445-483`, `CleanStaged` `:486-490`, `Enrolled` `:542-549`, `PendingMatches` `:728`.
- `TswapCli/Commands/SlotsCommand.cs:43-51` (`slots --ack` saves the config with no unlock),
  `TswapCli/Commands/InitCommand.cs:62`, `:142`, `:494`, `:499-500`, `TswapCli/Commands/VaultCommand.Move.cs:150-154`,
  `TswapCli/RecordMigration.cs:77`, `:233-236`.
- `TswapCli/YubiKeySlotEnrolment.cs` `:29-33`, `:88-124` (`EnrolSerial` takes the password and returns a v2 KEK);
  `TswapCli/VaultPasswordChoice.cs` (`PrintTpmLockoutNotice` `:146`, `AskExisting` `:238-245`, `AskUnverified`
  `:253-261`, `WrongPasswordText` `:29-30`).
- `TswapCore/Keyring/SlotEnrolmentFile.cs` (all of it), `SlotPayloadWrap.cs` `:36-80` and `BuildAad`,
  `RecoverySlotWrap.cs` (`Wrap` `:76-105`, `Unwrap` `:124-149`, `ObserveReleasedSecrets` and `Release` `:46-64`),
  `MachineSlotWrap.cs`, `YubiKeySlotKek.cs`, `SlotKeyPair.cs`, `TswapCore/Keyring/UnixDirectoryFsync.cs:46`.
- `TswapCore/Models.cs` (`Config` pending fields `:107-130`, `PendingVaultPassword` `:176`, `TswapJsonContext`
  `:445-451`), `TswapCore/Storage.cs` (`BackupConfig` `:82-85`, `LoadConfig` `:103-113`, `SaveConfig` `:115-121`),
  `TswapCore/RecordVaultStore.cs` (`MachineConfig` `:212`, `BackupConfig` `:214`, `LoadConfig` `:220-227`, `SaveConfig`
  `:233-253`, `WriteMachineConfig` `:309-319`, the record write's config save `:2939-2943`),
  `TswapCore/RecordVaultStore.Seen.cs:452-465` (`FillVaultId`), `TswapCore/IVaultStore.cs` (`IFileVaultStore`
  `:47-72`), `TswapCore/FileOwnership.cs` (`FileBackup` `:585-625`), `TswapCore/SeenState.cs:190-215` (a
  `JsonDocument` reader, the precedent for D5's edits), `TswapCore/Vault/VaultUnlocker.cs:170`.
- Tests: `TswapTests/VaultPasswordJoinTests.cs`, `SlotRequestOneKeyTests.cs`, `SlotEnrolmentFileCodecTests.cs`,
  `SlotEnrolmentFileTests.cs`, `HwBlobHardeningTests.cs`, `SlotEnrolTests.cs` (`ReceiptPathIsAFolder` `:399-405`, the
  `BeforeLocalAccess` counts `:854`, `:868`), `TimeProviderTests.cs` (a shared fixed clock across machines, `:167-187`),
  `FleetMachine.cs` (`Time` `:96`, `Clock` `:89`, seams `:50-74`, `:203-212`), `RecordVaultTestSupport.cs`
  (`FuncTimeProvider` `:13`), `TpmInitCliTests.cs:399-402` (recovering KEK_slot through `SimulatedHardwareService`),
  `Older032Tests.cs:36` (comparing bytes without printing them).
- Docs: `docs/multi-machine.md` (join table `:24-53`, the enrolment folder `:267-297`), `docs/security-model.md`
  (`:105-159`), `docs/design/multi-machine-keying.md` (`:352-410`, `:675-682`), `docs/vault-password-and-agent.md:113-117`.

**How to work.** One commit per task, in order. **Test first: for each task, write its tests, run them and quote the
failures, then write the code.** A test that pins behaviour that already holds passes as soon as it is written; its
break-it-once mutation is then the evidence. Each key test has a break-it-once check: change the line named, see the
named test fail, revert; name the line and the failing test in the commit message. `./runtests.sh --unit` after each
task, the full `./runtests.sh` at the end. No hardware suites, `ykman`, `sudo`, real YubiKeys or `~/.config/tswap`:
hardware goes through the existing simulated services (`SimulatedYubiKeyService`, `SimulatedHardwareService` through
`FleetMachine { Tpm = … }` and its Secure Enclave equivalent). **Tests never use the real clock**: every new test sets
`FleetMachine.Time` (or calls the new code with a `DateTimeOffset`) from a fixed instant, and moves time by setting it;
no sleeps. No message and no custom test failure text contains a secret value (a private key, K_v, KEK_slot, a
password or their encodings): compare secret bytes with `Assert.True(a.AsSpan().SequenceEqual(b), "<what>")`, never
`Assert.Equal` on the arrays (xUnit prints both), as `Older032Tests.cs:36` does. Commits end with
`Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`; commit with explicit paths; no push, merge or rebase. Stop
and report when the brief can't be built as written. **No existing test's assertion changes except the four named in
"Existing tests" (owner-sanctioned 2026-12-04 and 2026-12-05).** Changing an existing test's *input* because a rule changed (a file
now needs its new fields, a request now reads a password) is allowed; list each such test in the commit message.

## What is wrong (evidence)

**#498, the pending key.** `slot request` writes the new slot's X25519 private key into `config.json` as plain
base64: `PendingSlotPrivateKey: Convert.ToBase64String(slotKeyPair.PrivateKey)` (`SlotCommand.cs:199` for a YubiKey,
`:302` for a TPM or Secure Enclave; the field is `Models.cs:124`). It stays there until `slot accept` reads it
(`:799`), unwraps K_v from the approve file with it (`:845-847`) and clears it (`:923`). The approve file is
`RecoverySlotWrap.Wrap(K_v, requester public key, …)` (`:610`), so whoever reads that `config.json` and gets the
approve file has K_v with classical maths and no tswap at all.

**Copies that outlive accept** (beyond the issue; GLM's inventory review, PR #494 r2 M-4):
1. `slot accept --vault-dir` backs up `config.json` **before** saving the cleared one (`:944-945`): the backup holds
   the pending key. On 0.3.3 that is the plain key, which is also the finished slot's private key (it goes into the slot
   unchanged, `MachineSlotWrap.Wrap`, `:894-896`), so the backup plus any lingering approve file gives K_v.
2. A repeated `slot request` backs up the existing pending config (`:205-210`, `:308-313`), as does `init` over it
   (`InitCommand.cs:142`, `:494`). `BackupConfig` is a byte copy (`Storage.cs:82-85`, `RecordVaultStore.cs:214`,
   `FileBackup.Copy` `FileOwnership.cs:592-597`), so the key is copied as it is.
3. `slot enrol --via` keeps `<config dir>/enrol/<id>/approve.json` after a failure (`SlotEnrol.cs:117-133` continues
   from it), until its own success path deletes the folder (`Enrolled`, `:547`) or `--fresh` deletes other folders
   (`:423-426`). An enrolment finished by hand (`slot accept` of another copy, or of that one) never removes it.
4. Every 0.3.4 config write that round-trips a loaded `Config` would write a 0.3.3 `PendingSlotPrivateKey` back:
   `Storage.SaveConfig` (`:119`), `RecordVaultStore.WriteMachineConfig` (`:318`, used by `SaveConfig` `:252` **and** by
   the record write `:2939-2943`), `FillVaultId` (`RecordVaultStore.Seen.cs:463`), `vault move`
   (`VaultCommand.Move.cs:153-154`), `migrate --to-records` (`RecordMigration.cs:236`), `init --vault-dir`
   (`InitCommand.cs:499-500`). On a record-store machine `LoadConfig` composes the keyring (`RecordVaultStore.cs:220-227`),
   so `VaultUnlocker`'s pending guard (`VaultUnlocker.cs:170`, `Keyring is null && PendingSlotId is not null`) does not
   stop `create` or `vault move` on a pending machine; and `slots --ack` saves with no unlock at all
   (`SlotsCommand.cs:45-51`).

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
(This rests on the cited code, not a test: a test-built "0.3.3 reader" would only test itself.)

## Owner decisions

1. The three assertion changes in "Existing tests" are sanctioned (owner-sanctioned 2026-12-04).
2. A TPM password slot's `slot accept` may let a mistyped password reach the TPM: one dictionary-attack lockout count
   per typo, as every unlock of the finished slot already does (D6).
3. Validity fixed at 7 days, no flag or setting in 0.3.4; readers accept 1 second to 30 days (D1).
4. Config backups keep a 0.3.4 pending request's **sealed** key as a byte copy; the 0.3.3 plain key is stripped (D5).
5. (2026-12-05) The zeroing of `RecoverySlotWrap.Wrap`'s ephemeral private key is pinned through the release observer,
   and the resulting change to `RecoverySlotWrapTests.WrapAndUnwrap_ZeroTheSharedSecretAndTheKek` is sanctioned
   ("zeroing is essential"): the fourth change in "Existing tests" (D3).

## Post-merge amendment (controller, 2026-12-05)

`origin/main` was merged into `brief/t74` at 8d07140 (T76 #508, T71 #509). Three citations moved; the text above is
edited in place to match:
1. `VaultPasswordChoice.AskUnverified` and `AskExisting` take the vault folder (#493; the prompt names it). The calls
   T74 adds pass it exactly as main's existing call sites do: the YubiKey request the same folder the TPM/SE request
   passes (`SlotCommand.cs:277-279`), accept `vaultDir ?? (ctx.Storage as RecordVaultStore)?.VaultDir` (`:858`). A new
   test asserting the prompt uses `TerminalPasswordProvider.Prompt(folder)` or `PromptStart`.
2. `TerminalPasswordProvider.PromptText` is gone (T71). Sanctioned change 3 becomes
   `Assert.Contains(TerminalPasswordProvider.PromptStart, requestErr)` from main's current
   `DoesNotContain(…PromptStart…)` (`VaultPasswordJoinTests.cs:221`): the same meaning as the owner's sanction, only
   the constant's name changed.
3. `docs/vault-password-and-agent.md:112-116` is now `:113-117`.

## Design decisions

**D1. One validity rule.** A new `TswapCore/Keyring/EnrolmentValidity.cs`:
- `public const long DefaultValidForSeconds = 604_800;` (7 days), `public const long MaxValidForSeconds = 2_592_000;`
  (30 days), `public const long MaxCreatedAt = 253_399_708_799;` (253 402 300 799, the last second
  `DateTimeOffset.FromUnixTimeSeconds` takes, minus `MaxValidForSeconds`: `CreatedAt + ValidForSeconds` is then always a
  legal instant), `public static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(10);`
- `public readonly record struct EnrolmentTimes(long CreatedAt, long ValidForSeconds)`, with `Created` and `Expires`
  (`FromUnixTimeSeconds(CreatedAt)`, `FromUnixTimeSeconds(CreatedAt + ValidForSeconds)`). Values are turned into one
  only through `EnrolmentTimes.TryCreate(long? createdAt, long? validForSeconds, out EnrolmentTimes times, out string?
  problem)`, which checks presence and both ranges (1..`MaxCreatedAt`, 1..`MaxValidForSeconds`) and is the one place that
  does.
- `public enum EnrolmentValidityState { Valid, Expired, FromTheFuture }` and
  `public static EnrolmentValidityState Check(EnrolmentTimes times, DateTimeOffset now)`: **`FromTheFuture` when
  `times.Created - ClockSkew > now`, else `Expired` when `now >= times.Expires`, else `Valid`.** Valid is
  `created − 10 min ≤ now < expires`, compared at full `DateTimeOffset` precision (never truncated seconds). Nothing is
  added to `now`, so a clock at the top of the range can't overflow it.
- `public static string Format(DateTimeOffset t)` = `t.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + " UTC"`.
- Each command run takes **one** `ctx.Time.GetUtcNow()` for its validity checks and the times it writes into an
  enrolment file or the pending config: `CreatedAt = now.ToUnixTimeSeconds()`, `ValidForSeconds =
  DefaultValidForSeconds`; `slot request` writes the same two values into the request file and the pending config.
  Other clock reads (backup names, `ApprovedSlot`, folder stores, `FileBackup.Move`) stay as they are.
  A clock with `now.ToUnixTimeSeconds() < 1` or `> MaxCreatedAt` refuses with `ClockOutOfRangeText` (D7). The check
  comes before any prompt, hardware call or write of the command's own, and after the legacy-key sweep (D5, which runs
  first wherever both run): in `slot request` after the sweep and before the "already has a config" question, `HardwareServices.Enrolment` (`:253`) and `enrolment.Enrol` (`:280`,
  `:284`, which create a TPM or Secure Enclave object); in `slot approve` together with the request's validity check
  (below). `Config.Created` of the pending config (`:194`, `:293`) takes the same `now`. In `slot enrol`, the
  `HardwareServices.Enrolment` call at `SlotEnrol.cs:106` stays before the sweep and the checks: it is a capability probe
  that refuses an OS without that hardware and creates nothing (no `Enrol` call), so it is not a hardware call in this
  rule's sense.
- The approve file's times are the approver's own and independent of the request's: nothing compares the two (C6 and
  C12 depend on that).

Where it is checked: `slot approve` on the request file (approver's clock); `slot accept` on its own pending request
(this machine's clock, from config) and then on the approve file; `slot enrol` before continuing a kept pending
request. Every validity and corruption check runs before any password prompt or hardware call and before the
command's own writes (the legacy-key sweep, D5, may already have rewritten a file); in `slot approve` it sits after the
request's blob decode (`:547-587`) and before `LoadConfig` (`:589`, which can tighten modes on a record store).

Why these values: 7 days is the issue's own example and covers carrying files between sites over a weekend;
`slot enrol --via` finishes in minutes. Not configurable (owner decision 3), but readers accept any `ValidForSeconds`
from 1 to 30 days, so a later flag needs no format change. Why 10 minutes of skew: NTP-synced machines differ by well
under a second; 10 minutes covers a VM or laptop resumed from sleep before its clock catches up, and is still far below
the 7-day window. The skew applies only to "made in the future": a file whose maker's clock was behind just looks
older and expires a little early, which fails safe. A machine with no real-time clock that boots at 1970 makes files
that are refused as expired at once (their date is in the message). Expiry is a refusal by tswap, not a revocation: a
copy is still whatever it was, for whoever holds the key it is wrapped to.

**D2. File format version 3 (both files).** New members, appended as the last positional parameters of each record,
`[property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] long? CreatedAt = null` and
`… long? ValidForSeconds = null`, JSON names exactly `"CreatedAt"` and `"ValidForSeconds"` (Unix time in whole
seconds, UTC; a duration in whole seconds). `SlotRequestFile.CurrentFormatVersion` and
`SlotApproveFile.CurrentFormatVersion` become 3; new `public const int NoExpiryFormatVersion = 2;` on both. Each record
gets `[JsonIgnore] public EnrolmentTimes Times => …`, a computed, expression-bodied property with no backing field (so
it takes no part in record equality and `SlotEnrolmentFileCodecTests.cs:27`'s round trip still compares as today),
valid only on a record the codec returned (it throws
`InvalidOperationException` otherwise), so commands never write `!`.

The two records move from `TswapJsonContext` (`Models.cs:445-447`: drop the three `JsonSerializable` lines for
`SlotRequestFile`, `SlotApproveFile`, `SlotDto`) to a new
`[JsonSourceGenerationOptions(WriteIndented = true, AllowDuplicateProperties = false)] internal partial class SlotEnrolmentJsonContext`
in `SlotEnrolmentFile.cs`, used by all four codec methods. Output is byte-for-byte what `TswapJsonContext` writes plus
the two members (no naming policy either way). Precedent for the option: `SeenState.cs:26-28`, `BrokerConfig.cs:222-230`;
the brief writer checked on the .NET 11 SDK that a source-generated context with it refuses a duplicate member of a
positional record with a `JsonException` (row V11 pins it).

What `DeserializeRequest` / `DeserializeApprove` accept, in this order (existing checks first, so existing refusal
tests keep their messages):
1. Not JSON, `null`, version 1: as today (`:149-164`, `:189-200`). A duplicate member, a string, fraction, exponent or
   out-of-`long` number in either new member, trailing text after the object, or a comment: System.Text.Json throws, so
   the existing "Slot request file is not valid JSON: …" / "Slot approve file is not valid JSON: …".
2. `FormatVersion` 2: `LegacyRequestFileText` / `LegacyApproveFileText` (D7), before any other check.
3. Any version but 3: the existing "Unsupported … (this build supports 3) …".
4. Every existing check of the version (blobs, keyring version, slots).
5. Then, last, `EnrolmentTimes.TryCreate`: `CreatedAt` null or absent → `Malformed slot request file: CreatedAt is
   missing.` (approve file: `Malformed slot approve file: …`); likewise `ValidForSeconds is missing.`; `CreatedAt`
   outside 1..`MaxCreatedAt` → `Malformed slot request file: CreatedAt must be a Unix time in seconds from 1 to
   253399708799, got <n>.`; `ValidForSeconds` outside 1..`MaxValidForSeconds` → `Malformed slot request file:
   ValidForSeconds must be from 1 to 2592000, got <n>.` A member spelled in another case (`"createdAt"`) is unknown,
   skipped, and so "is missing".

The codec has no clock: it checks shape only; the commands call `EnrolmentValidity.Check`.

**D3. The approve file's validity is bound into the K_v wrap.** The approve file's only integrity is the AEAD around
K_v (`RecoverySlotWrap` → `SlotPayloadWrap`, AAD `BuildAad(formatVersion, vaultId, k, slotId)`). Version 3 appends
`EnrolmentValidity.AadSuffix(EnrolmentTimes)` = `"tswap/approve-validity/v1"u8 || int64 big-endian CreatedAt ||
int64 big-endian ValidForSeconds` (41 bytes) to that AAD. `SlotPayloadWrap.Wrap`/`Unwrap` and
`RecoverySlotWrap.Wrap`/`Unwrap` get a last optional parameter `byte[]? aadSuffix = null`; null leaves the AAD
byte-identical to today (recovery slots, machine slots and every other caller pass nothing). `slot approve` passes the
suffix of the values it writes; `slot accept` passes the suffix of the values it read. An edited `CreatedAt` or
`ValidForSeconds` that still looks valid fails the unwrap with the existing `SlotPayloadWrap.AuthenticationFailedMessage`;
an edit to an expired or future value is refused earlier by D1. The construction (X25519, HKDF, AES-256-GCM) is
unchanged. `RecoverySlotWrap.Wrap`'s ephemeral X25519 private key (`:82-104`) is not released today; with it and the
approve file, K_v comes back without the requester's key. T74 releases it in `Wrap`'s existing `finally` through
`Release` (`RecoverySlotWrap.cs:58-64`: zero, then the observer), like the shared secret and the KEK, so
`ObserveReleasedSecrets` sees it (owner decision 5). Test first: change the assertion named in "Existing tests" (item
4), run it and quote the failure (6 released, 7 wanted), then add the release. Break-it-once: remove the
`Release(ephemeral.PrivateKey)` call; `WrapAndUnwrap_ZeroTheSharedSecretAndTheKek` fails (6 released, not 7). A new
test (not a changed one), `Wrap_LowOrderKey_StillReleasesTheEphemeralKey`, pins the exception path: `Wrap` to an
all-zero public key as at `RecoverySlotWrapTests.cs:155` throws, and the observer saw the ephemeral key released once,
all zero (break-it-once: move the release out of the `finally`).
What it does not bind: a crafted approve file chooses its own times, as it already chooses its own K_v
(`docs/security-model.md:131-135`).

The request file has no integrity to bind into (it is attacker-suppliable by design, `SlotCommand.cs:31`, `:517`). Its
expiry is a staleness guard for the approver; the binding that counts is local: `slot request` stores the same two
values in this machine's config (D4), they are bound into the pending key's seal, and `slot accept` checks **those**,
so neither an edited request file nor an edited `config.json` can stretch the window on the requesting machine.

**D4. The pending key is sealed under KEK_slot.** A new `TswapCore/Keyring/PendingSlotKeySeal.cs`:
- `public const int SealedSize = 60;`, `Info => "tswap/pending-slot-key/v1"u8`.
- `public static byte[] Seal(byte[] slotPrivateKey, byte[] kekSlot, byte[] slotId, byte[] slotPublicKey, EnrolmentTimes times)`:
  key = `HKDF-SHA256(ikm: kekSlot, 32 bytes, salt: empty, info: Info || slotId)`; AES-256-GCM, fresh random 12-byte
  nonce, 16-byte tag, AAD = `Info || slotId || slotPublicKey || int64 BE times.CreatedAt || int64 BE
  times.ValidForSeconds`; output `nonce || tag || ciphertext` (60 bytes). Wrong input lengths (private key 32, KEK 32,
  slot id 16, public key 32) throw `ArgumentException`: programmer errors, with one unit row each. The derived key is
  zeroed in a `finally`, as in `Unseal`.
- `public static byte[] Unseal(byte[] sealedKey, byte[] kekSlot, byte[] slotId, byte[] slotPublicKey, EnrolmentTimes times)`:
  a length other than 60, or an AEAD failure, throws `TswapException(UnsealFailedMessage)` with `UnsealFailedMessage =
  "The pending slot key could not be opened."` (the commands replace it with D6's texts). The derived key is zeroed in
  a `finally`.
- Why a derived key and not KEK_slot itself: the same KEK_slot later wraps the finished slot under `SlotPayloadWrap`'s
  AAD; a separate HKDF key keeps the two ciphertexts in separate domains. Why the times in the AAD: the config's copy of
  the window is then as tamper-evident as the key.

`Config` gets three members appended at the end of its parameter list, each `WhenWritingNull`:
`string? PendingSlotSealedKey` (base64 of the 60 bytes), `long? PendingRequestCreatedAt`,
`long? PendingRequestValidForSeconds`. Accept clears all three with the other pending members (`:921-926`).

**This is the protection the finished slot will have**, because it is the finished slot's own KEK_slot: the YubiKey's
response (with the stretched vault password for a password slot, the v2 KDF), or the TPM's or Secure Enclave's sealed
object (whose auth is the vault password for a password slot). FIDO2 slots are never requested
(`SlotEnrolmentFileCodec.Fido2SlotNotEnrolledText`, `SlotEnrolmentFile.cs:243-244`), so they have no pending key.

At request:
- YubiKey (`:166-201`): when `VaultPasswordChoice.Decide` says password, read the folder's vault-password file as now
  (`ReadRequestVaultPassword` returns the decoded file and the vault folder, as on main) and ask `VaultPasswordChoice.AskUnverified(ctx, file, vaultDir)` there (the same folder the TPM/SE request passes, `SlotCommand.cs:277-279`),
  before "Insert the YubiKey…"; pass the stretched password to `YubiKeySlotEnrolment.Enrol(ctx, slotId, password:
  stretched)`, which marks the blob and derives the v2 KEK itself (`YubiKeySlotEnrolment.cs:100-112`); delete the
  `blob.WithPassword()` lines `:180-181`. Seal with the returned KEK (zeroing: the bullet below). The closing line `:226` becomes `This slot needs the vault password: 'slot accept' asks for it again.`
- TPM / Secure Enclave (`:269-287`): seal with the KEK `enrolment.Enrol` returns.
- **Zeroing at request (the one statement of it):** KEK_slot and the pending private key are released, through the same
  helper and `AfterSecretReleased` seam as accept (D6), as `"kek-slot"` and `"pending-private-key"`, in a `finally` that
  covers every path from the keypair's generation (`:175`, `:273`) to the config save: so also a password prompt or a
  vault-password file read that throws (`:277-279`), and an enrolment that throws. The stretched password is a
  `StretchedPassword`, disposed by `using` (native, locked memory, zeroed on `Dispose`, `StretchedPassword.cs:11-15`);
  it is not an `AfterSecretReleased` buffer.
- The pending config gets `PendingSlotSealedKey`, `PendingRequestCreatedAt`, `PendingRequestValidForSeconds`.
- The password is asked once, as TPM and Secure Enclave requests already do (since T17). Asking twice (GLM M-11) is not
  taken here: a typo is caught at accept with `AcceptPendingPasswordText`, and asking twice changes the input of every
  existing password-request test; it is listed under "Out of scope" as a follow-up.

**D5. A 0.3.3 plain key: never written, and stripped wherever tswap meets it.**
- **Structural, every writer at once:** `Config.PendingSlotPrivateKey` changes its attribute from `WhenWritingNull` to
  `[property: JsonIgnore(Condition = JsonIgnoreCondition.Always)]`. System.Text.Json then never reads it into a
  `Config` and never writes it, so none of the six serialisation points in the evidence (item 4) can write it back, and
  none can in future. The property stays (so `KeyringAssemblyTests.cs:48`'s `Assert.Null` still compiles and holds),
  with a doc comment saying it is always null since T74. The brief writer checked on the .NET 11 SDK that a
  source-generated context accepts `JsonIgnore(Always)` on a positional parameter (reads null, writes nothing); P3g pins
  it. No 0.3.4 code sets it.
- **Editing by file bytes, `TswapCore/LegacyPendingKey.cs`:** one method, `public static byte[]? Strip(byte[] json,
  string path)` (no separate "is it there" check: detection is `PendingSlotId` set with `PendingSlotSealedKey` null, D6
  step 3, and every caller needs the stripped bytes anyway). It decodes the bytes the way `LoadConfig` does
  (`Storage.cs:108-109`: a `StreamReader` with `detectEncodingFromByteOrderMarks: true`, so UTF-8 with or without a
  byte-order mark, and UTF-16 or UTF-32 with one), and writes the result back as UTF-8 without a byte-order mark; then
  parses with `JsonDocument` (the AOT-safe precedent, `SeenState.cs:190-215`;
  not `JsonNode`). `Strip` copies the root object member by member with `Utf8JsonWriter` (indented, each value through
  `JsonElement.WriteTo`), leaving out **every** top-level member whose **decoded** name (`JsonProperty.Name`, as the
  deserialiser sees it, so `"\u0050endingSlotPrivateKey"` counts; the brief writer checked that `Name` decodes escapes)
  is exactly `PendingSlotPrivateKey` (duplicates included), so members a newer tswap wrote survive; it returns null when
  there is none. A file that doesn't decode or parse, or whose root isn't an object: if its bytes contain the name in
  ASCII, UTF-16LE, UTF-16BE, UTF-32LE or UTF-32BE, it throws `LegacyKeyUncheckableException(path)`, a `TswapException` whose message is
  `UnparseableConfigWithKeyText(path)` (fail closed: the text may sit next to a key); otherwise it returns null. (A
  UTF-16 or UTF-32 file **without** a byte-order mark is read by neither `LoadConfig` nor `Strip`, but the probes still
  catch the name in it. Best effort, said in a code comment: an escaped spelling of the name in a file that doesn't
  parse is not seen; a live `config.json` that doesn't parse stops every command at `LoadConfig` anyway; and a member
  nested below the root is not looked for, since no tswap ever wrote one there.)
- **Backups:** `FileBackup` gets `public static string CopyTransformed(string file, DateTime utcNow,
  DirectoryOwnerMatcher owner, Func<byte[], byte[]> transform)`, the same `Next` loop and `owner.WriteNew` as `Copy`
  (mode 0600, the folder's owner under sudo, never overwriting, the store's clock in the name). Both `BackupConfig`s call
  it with `bytes => LegacyPendingKey.Strip(bytes, ConfigFile) ?? bytes`. A 0.3.4 sealed key is byte-copied (owner
  decision 4). When `Strip` throws (a config that doesn't parse but mentions the key), no backup is written and the
  exception's message (`UnparseableConfigWithKeyText`) refuses the command: fail closed. This is reachable only in a
  race. Every `BackupConfig` caller has one of two guards before its backup: it loads the config first (`vault move`
  at `VaultCommand.Move.cs:58`/`:66` before `:151`; `migrate --to-records` at `RecordMigration.cs:66` before `:233`;
  `vault merge`, `VaultCommand.cs:62`; `slot merge`, `:1729`; `recover`, `RecoverCommand.cs:62`; `slot add`, `:1391`;
  `slot accept`, `:781`), and a config that doesn't parse stops it there; or it runs the sweep first (`slot request`,
  `:207`, `:310`, which loads only on a record store, `:1054-1055`; `init`, `InitCommand.cs:142`, `:494`), which has
  already refused such a file. A new `BackupConfig` caller needs one of the two. So it is pinned at the store level
  (P3t), not through a command.
- **No backup before a sweep rewrite.** The sweep never backs a file up before stripping it: a backup would copy the
  key it is removing.
- **The live config and old copies, `IFileVaultStore.SweepLegacyPendingKeys()`**, implemented in both stores with one
  shared helper (it never runs `RecordVaultStore.SaveConfig`'s keyring path). Its rules, in order:
  - Signature: `LegacyKeySweepResult SweepLegacyPendingKeys(LegacyKeySweepSeams? seams = null)` on `IFileVaultStore`,
    with `public sealed record LegacyKeySweepResult(IReadOnlyList<string> Changed, IReadOnlyList<string> Notes)` and
    `public sealed class LegacyKeySweepSeams { Action<string>? BeforeRead; Action<string>? AfterRead; Action<string>?
    BeforeWrite }` in TswapCore. It throws only `TswapException`s with D7's texts (the live-file refusals below).
    `LegacyKeySweep.Run(ctx)` (TswapCli) passes `ctx.AcceptSeams?.Sweep`, so the CLI seam record `AcceptFileSeams`
    holds one `LegacyKeySweepSeams Sweep`.
  - The store is not an `IFileVaultStore`, or the config folder doesn't exist: nothing to do. No `config.json`: the
    live-file steps are skipped and the copies are still swept (a folder holding only 0.3.3 backups is cleaned by
    `tswap slots`, which sweeps before it reports "Not initialised").
  - **A live `config.json` that is a link** (`new FileInfo(path).LinkTarget is not null`): it is read through, only to
    check, as `LoadConfig` reads it; when `Strip` finds the member, the sweep refuses with `LegacyKeyLinkedConfigText`
    (naming the path and the resolved target) and writes nothing, since rewriting would replace the link with a
    stripped regular file and leave the key in the target (`WriteAtomic` replaces links, `FileOwnership.cs:153-190`,
    pinned by `FileOwnershipTests.cs:263-282`). Without the member, nothing is done. **A linked live `config.json` is
    checked only, never written by the sweep.** A code comment says hard links are not detected: a `config.json` that
    is a second name of a file elsewhere is stripped at this name, and the other name keeps the key;
    `LegacyKeysRemovedNotice` and the docs say copies under other names must be deleted by hand.
  - **The live `config.json` first.** Run `BeforeRead`, read it as the folder's owner (`Owner.ReadAllBytes`),
    run `AfterRead`; `Strip` it; when it
    returned bytes, re-read the file just before writing and, if the bytes differ from the first read (another process
    saved it meanwhile, the house's stale check, `RecordVaultStore.cs:241`), write nothing and `Strip` the re-read bytes:
    no member any more (another tswap cleaned it) → nothing to do, go on; still a member → **refuse** with
    `LegacyKeyChangedText` (fail closed: the key may still be there, so no later message may say it was removed);
    otherwise run the seam `BeforeWrite` and write with
    `Owner.WriteAtomic(path, bytes, keepMode: false)` (as the folder's owner under sudo, and **0600** whatever mode the
    old file had: the `keepMode: false` precedent is `SeenState.cs:459`; `WriteAtomic` keeps the old mode by default,
    `FileOwnership.cs:159`, `:181-182`). A read failure → refuse with `LegacyKeyUnreadableText`; a write failure →
    refuse with `LegacyPendingNotRemovedText`; `LegacyKeyUncheckableException` → refuse with
    `UnparseableConfigWithKeyText`. A refusal stops the sweep before any other file is touched. So when a command goes
    on past the sweep, the live `config.json` holds no plain key (a linked one included: one that holds the key makes
    the sweep refuse): that is what makes
    `LegacyPendingText`'s "That key has been removed" true at accept step 3.
  - **Then the old copies (the one definition of the sweep's file set; D9 and the docs point here):** every entry
    directly in the config folder whose name starts with `config` (compared `OrdinalIgnoreCase` on every platform), other
    than the live file, which is excluded by its **exact** name `config.json` (ordinal), the file the store reads. So on
    a case-sensitive file system a `Config.json` beside it is a copy and is swept; on Windows and macOS it is the live
    file itself, already handled: the backups `FileBackup` makes (`config.json.bak-*`), the temp orphans `WriteAtomic`
    makes (`config.json.<12 hex>.tmp`, `FileOwnership.cs:163`; one a 0.3.3 save interrupted before its rename may hold
    the key), copies people make (`config.json.bak`, `config.json~`, `config.json.orig`, `Config.json.bak`) and sync
    tools' conflict copies (`config.sync-conflict-….json`, `config (conflicted copy …).json`). Any other file in the
    config folder is not looked at (`Strip` would leave it unchanged anyway); folders, even those named `config…`, are
    skipped silently and never entered. All of them
    are listed as the folder's owner (`Owner.AsOwner`). Skipped with a `Note:` (`LegacyCopyNotCleanedNote`), with these
    exact reasons: a link (`it is a link`), anything not a regular file (`it is not a regular file`; a FIFO or device
    would hang a read), a file over 1 MiB (`it is larger than 1 MiB`). Each other file goes through the same steps as the
    live file, with the same three seams (`BeforeRead`, `AfterRead`, `BeforeWrite`) and `WriteAtomic(…, keepMode:
    false)`; any failure there (read, write, `it changed while tswap was checking it`, `it isn't valid JSON but mentions
    PendingSlotPrivateKey`) is a
    `LegacyCopyNotCleanedNote` naming the file and reason, and the sweep goes on. Why a copy never refuses: an old
    backup must not block the command that would clean the live file (stated in `security-model.md`).
  - It returns the paths it changed and the notes; `LegacyKeySweep.Run` prints `LegacyKeysRemovedNotice` for the
    changed paths and each note on stderr.
- **Who sweeps, and where exactly:** the config folder of the store in use (`TSWAP_CONFIG_DIR` or the default; a
  `--vault-dir` names a vault folder, which holds no config, so it changes nothing here). Each other config folder needs
  its own run, which the docs say. The call `LegacyKeySweep.Run(ctx)` sits at:
  - `slot request`: after the argument checks (`SlotCommand.cs:138-139`), before the clock check and any question (both
    the YubiKey path and `ExecuteHardwareRequest`, which `:150` hands over to after that point);
  - `slot approve`: right after `RequireSudo` (`:520`);
  - `slot accept`: after the `--vault-dir` check (`:771-779`), before `LoadConfig` (`:781`) (D6 step 2);
  - `slot merge`: before `LoadConfig` (`:1729`), which comes before `RequireSudo` (`:1737`) by design ("config.json is
    not secret", `:1728`); a sweep only removes a key, so running it before the sudo check loosens nothing. If the
    caller can't write `config.json`, the refusal is `LegacyPendingNotRemovedText` (its reason names the access error)
    instead of the sudo refusal; the docs say to run it again with sudo;
  - `slot add`: before the backend switch (`:1105`), the one point every backend passes (`RequireSudo` is deep in
    `:1408`);
  - `slot enrol`: D10, after its argument checks and the terminal check (`SlotEnrol.cs:83-109`);
  - `slots`: before `LoadConfig` (`SlotsCommand.cs:45`);
  - `init`: in the main path after its last argument refusal (`InitCommand.cs:134`) and before the first question
    (`:140`); in `ExecuteJoin` after its own refusals (`:479-487`, so after `:487`) and before its first write.
  - not `slot stage` (it runs as the SSH user on the host, on the host's staging folder).
  Why these commands and not all: they are the enrolment commands and the slot
  listing the docs tell an upgrading user to run once; a sweep on `get` or `run` would list the config folder on every
  call. Every other 0.3.4 save drops the key anyway (the structural rule), silently, and `slot accept` then still gives
  the advice (D6 step 3).
- What the backups now hold: after `slot accept --vault-dir` (evidence item 1) the backup of the pending config holds
  the **sealed** key (owner decision 4: it opens only with this machine's hardware and password, as the finished slot's
  copy in the keyring does); a 0.3.3 pending config never reaches that backup, since accept refuses it at step 3. After a
  repeated `slot request` or `init` (item 2): the same.

**D6. `slot accept`, in this order** (new steps in bold; the rest as today):
1. Arguments, file exists, `--vault-dir` (`:738-777`). **`--receipt` naming the approve file**: refused with
   `UsageException(acceptUsage + "\n--receipt can't be the approve file.")` when the two full paths are equal (ordinal
   on Linux, ordinal-ignore-case on Windows and macOS), or when either path is an existing link whose final target
   (`File.ResolveLinkTarget(path, returnFinalTarget: true)`, called only when `new FileInfo(path).LinkTarget is not
   null`) is the other's full path or the other's own final target.
   Best effort, said in a code comment: hard links, 8.3 names and Windows trailing dots are not detected, and a
   case-sensitive macOS volume may over-refuse. Harmless either way, because the approve file is deleted before the
   receipt is written (step 16), and the receipt write replaces, never writes through, a link (`IVaultStore.cs:67-72`).
2. **`LegacyKeySweep.Run`** (D5).
3. `LoadConfig`. `PendingSlotId` null → the existing "No pending 'slot request' found …" (`:782-783`, unchanged text;
   `SlotCommandTests.cs:226`). **`PendingSlotId` set and `PendingSlotSealedKey` null** (a 0.3.3 pending request, whose
   key the sweep or an earlier 0.3.4 save removed) → `LegacyPendingText`. The approve file is not touched. This replaces
   today's `PendingSlotPrivateKey is null` test at `:782` and its decode at `:799`, the only readers of that member.
   `DecodePending` (`:1065-1076`) is a generic base64 decoder (slot id, public key, hardware blob, vault-password file)
   and stays; `SlotEnrol.PendingMatches` (`:728-736`) reads the backend, the touch flag and, through
   `PendingHasPassword`, the blob and `PendingVaultPassword`, never the private key, and stays unchanged.
4. Hardware blob present (`:787-793`).
5. **Sealed key and times**: `PendingSlotSealedKey` base64 of exactly 60 bytes, `PendingSlotPublicKey` base64 of exactly
   32 bytes (both decoded here with their own `try`, not through `DecodePending`, so a bad value gets this step's text),
   and
   `EnrolmentTimes.TryCreate(PendingRequestCreatedAt, PendingRequestValidForSeconds)` succeeding (presence **and**
   ranges), else `Config is corrupted: this machine's pending slot request has no usable sealed key or validity. Run
   'tswap slot request' again on this machine.`
6. **The pending request's validity** (`EnrolmentValidity.Check`, this machine's clock): `PendingExpiredText` or
   `PendingFromTheFutureText`.
7. `DeserializeApprove` (D2), cross-checks (`:801-831`).
8. **The approve file's validity**: `ApproveExpiredText` or `ApproveFromTheFutureText`.
9. Vault-password files (`CheckAcceptVaultPasswords`, unchanged, before any prompt).
10. **Password slot** (`passwordFile is not null`): `PrintTpmLockoutNotice`, then `AskUnverified(ctx, passwordFile, vaultDir ?? (ctx.Storage as RecordVaultStore)?.VaultDir)` (the folder main's accept passes, `:858`)
    (no K_v yet to check it with).
11. KEK_slot as today (`:861-890`), the provider from step 10. A TPM or Secure Enclave
    `VaultPasswordRefusedException` with `WrongPassword` → `AcceptPendingPasswordText` (replaces the catch at `:879-884`).
12. **`PendingSlotKeySeal.Unseal`** with step 5's times. Failure → `AcceptPendingPasswordText` only for a **YubiKey**
    password slot (the password is part of its KDF, so a wrong password and a damaged seal can't be told apart); for
    every other slot, including TPM and Secure Enclave password slots (whose device already accepted the password at
    step 11), `PendingKeyUnsealFailedText(prefix, hardware)` with `hardware` = `VaultPasswordChoice.HardwareName(backend)`.
13. `RecoverySlotWrap.Unwrap(…, aadSuffix: EnrolmentValidity.AadSuffix(approve.Times))`.
14. **Password slot: `passwordFile.Verifies(vaultKey, stretched)`**; false → `AcceptRequestPasswordDiffersText`
    (unchanged text, `:1005`): the typed password opened the pending key, so it is the request's, and it is not the vault's.
15. Slot wrap, final config, the save branch (`:891-973`).

**Zeroing (steps 11-15).** KEK_slot, the unsealed private key and K_v are each zeroed in a `finally` that covers every
path out of steps 11-15, refusals and exceptions included (today `ExecuteAccept` never zeroes `vaultKey`; KEK_slot is
zeroed at `:900`). Each release goes through one helper that zeroes the buffer and then hands it to the test seam
`AcceptFileSeams.AfterSecretReleased(string what, byte[] buffer)` (`what` is `"kek-slot"`, `"pending-private-key"`,
`"vault-key"`), the pattern of `RecoverySlotWrap.ObserveReleasedSecrets` (`RecoverySlotWrap.cs:46-64`).
`PendingSlotKeySeal` releases its derived key the same way through an internal
`PendingSlotKeySeal.ObserveReleasedSecrets`.
16. **`UnixDirectoryFsync.TryFsync(configDir)`** (a no-op on Windows; best effort), so the saved config's rename is on
    disk before anything is deleted; then **delete the approve file and the kept ones** (D8).
17. Receipt and closing lines (`:975-1001`), unchanged.

Why the delete comes before the receipt (GLM M-9 asked for after): once step 15 has saved, the approve file can't be
used on this machine again (the pending request is cleared), so a failed receipt write needs no approve file: plain
`slot accept` has no retry then, and `slot enrol` says to start over or merge the folder (`SlotEnrol.cs:471-477`).
Deleting after the receipt would also delete a receipt that aliases the approve file in a way step 1 can't see.

What this costs, stated in the docs: a TPM password slot's accept can no longer check the password against the vault's
verifier before the TPM sees it (the verifier needs K_v, and K_v now needs the unsealed key), so a mistyped password at
accept counts once against the TPM's dictionary-attack lockout (owner decision 2). A YubiKey password request now asks
for the password at `slot request`, as TPM and Secure Enclave requests already do.

**D7. Messages** (exact; `<prefix>` is `ctx.Prefix`, `<C>`, `<E>`, `<N>` are `EnrolmentValidity.Format` of created,
expires and now). Command texts are `internal static` methods or constants on `SlotCommand` (the sweep's on
`LegacyKeySweep`, the parse one on `LegacyPendingKey`), codec texts `public const` on `SlotEnrolmentFileCodec`, so tests
use the members, not copies.

| Member | Text |
|---|---|
| `RequestExpiredText` | `This slot request was made at <C> and expired at <E>. Nothing was changed. On the requesting machine, run '<prefix> slot request' again (or '<prefix> slot enrol ... --fresh'), and approve the new request.` |
| `RequestFromTheFutureText` | `This slot request says it was made at <C>, more than 10 minutes ahead of this machine's clock (<N>). Nothing was changed. Check both machines' clocks, then run '<prefix> slot request' again on the requesting machine (any approve file for this request is then useless: delete it).` |
| `PendingExpiredText` | `This machine's pending slot request was made at <C> and expired at <E>. Nothing was changed. Any approve file made for it can't be used again: delete it. Run '<prefix> slot request <file>' again (or '<prefix> slot enrol ... --fresh') and have the new request approved.` |
| `PendingFromTheFutureText` | `This machine's pending slot request says it was made at <C>, more than 10 minutes ahead of this machine's clock (<N>). Nothing was changed. Check this machine's clock, or run '<prefix> slot request <file>' again (which makes any approve file for this request useless: delete it then).` |
| `ApproveExpiredText` | `This approve file was made at <C> and expired at <E>. Nothing was changed. It can't be used again: delete it. Have this machine's request approved again (sudo <prefix> slot approve <request-file> <approve-file> on a machine that opens the vault), then accept the new approve file.` |
| `ApproveFromTheFutureText` | `This approve file says it was made at <C>, more than 10 minutes ahead of this machine's clock (<N>). Nothing was changed. Check both machines' clocks, then have this machine's request approved again.` |
| `ClockOutOfRangeText` | `This machine's clock reads <N>, outside the dates an enrolment file can carry (1970-01-01 00:00:01 to 9999-12-01 23:59:59 UTC). Nothing was changed. Set the clock, then run the command again.` (`<N>` is the clock's ISO 8601 round-trip text, since `Format` needs no range) |
| `LegacyRequestFileText` | `This slot request was made by tswap 0.3.3 or older. It has no expiry, and this tswap no longer approves such requests. Nothing was changed. On the requesting machine, update tswap and run 'tswap slot request' again.` |
| `LegacyApproveFileText` | `This approve file was made by tswap 0.3.3 or older. It has no expiry, and this tswap no longer accepts such files. Nothing was changed. It can't be used again: delete it. Update tswap on the approving machine, then have this machine's request approved again.` |
| `LegacyPendingText` | `This machine's pending slot request has no protected key: it was made, or its config.json last saved, by tswap 0.3.3 or older, which kept the key unprotected. That key has been removed, so this request can't be finished. Run '<prefix> slot request <file>' again (or '<prefix> slot enrol ... --fresh') and have the new request approved. Delete every copy of the old request's approve file, and any copy of this config folder made before tswap 0.3.4.` |
| `LegacyPendingNotRemovedText` | `<configFile> holds an unprotected slot private key left by tswap 0.3.3 or older, and tswap couldn't remove it (<reason>). Nothing else was done. Fix the cause and run the command again; until then, keep that file private and delete every approve file made for this machine.` |
| `LegacyKeyLinkedConfigText` | `<configFile> is a link to <target>, and the file it points to holds an unprotected slot private key left by tswap 0.3.3 or older. Nothing was changed. Remove the PendingSlotPrivateKey line from <target> (or replace the link with the file itself), then run the command again.` |
| `LegacyKeyChangedText` | `<configFile> changed while tswap was removing an unprotected slot private key left by tswap 0.3.3 or older, so it was left as it is and may still hold the key. Nothing else was done. Run the command again.` |
| `LegacyKeyUnreadableText` | `tswap couldn't read <configFile> to check it for an unprotected slot private key left by tswap 0.3.3 or older (<reason>). Nothing was changed. Fix the cause and run the command again.` |
| `LegacyCopyNotCleanedNote` (stderr) | `Note: couldn't check <path> for an unprotected slot private key left by tswap 0.3.3 or older (<reason>); delete it if you don't need it.` |
| `KeptApproveFolderNote` (stderr) | `Note: couldn't look in <enrol folder> for kept approve files (<reason>); delete any approve.json in it yourself.` |
| `LegacyKeysRemovedNotice` (stderr) | `Removed an unprotected slot private key, left by tswap 0.3.3 or older, from: <file>, <file>. This is done first, whatever the command does next; a later "Nothing was changed" is about the rest. Copies whose names don't start with "config", copies in other folders, and hard links to config.json are not cleaned: delete them yourself, and every approve file made for this machine before tswap 0.3.4.` |
| `UnparseableConfigWithKeyText` (the live config only; a copy gets `LegacyCopyNotCleanedNote` with the reason `it isn't valid JSON but mentions PendingSlotPrivateKey`) | `<path> isn't valid JSON but mentions PendingSlotPrivateKey, so it may hold an unprotected slot private key. Nothing was changed. Move it somewhere private or delete it, then run the command again.` |
| `AcceptPendingPasswordText` | `That password doesn't open this machine's pending slot request. Nothing was changed.` + newline + `If you mistyped it, run 'slot accept' again.` + newline + `If you typed this vault's password: ` + `AcceptRequestPasswordDiffersText` |
| `PendingKeyUnsealFailedText` | `This machine's pending slot key doesn't open with its <hardware>: config.json or the device changed since 'slot request'. Nothing was changed. Any approve file made for this request can't be used again: delete it. Run '<prefix> slot request <file>' again and have the new request approved.` |
| `ApproveDeletedLine` (stdout) | `Approve file deleted: <full path> (it isn't needed any more; delete any other copies of it).` |
| `KeptApproveDeletedLine` (stdout) | `Deleted the kept enrolment file: <full path>.` |
| `ApproveNotDeletedText` (stderr) | `Note: couldn't delete the approve file <full path> (<reason>). Delete it yourself, and any other copies: it holds the vault key, wrapped to this machine's slot, and a copy of the vault-password file.` |
| `ApproveLinkNote` (stderr) | `Note: <full path> was a link; only the link was deleted. Delete the file it pointed to yourself: <target>.` |
| `RequestValidUntilLine` (stdout) | `It expires at <E>: have it approved and accepted before then.` |
| `ApproveValidUntilLine` | `It expires at <E>. 'slot accept' deletes the copy it reads; once it has been carried over, delete this one.` |

`<reason>` is the exception's one-line message (`OneLine`, as `SlotEnrol` uses). Where each line goes:
`RequestValidUntilLine` follows `Request file written to: …` at `:228` and `:335`, so it prints for a request by hand
**and** for `slot enrol`'s request step (both reach those lines before the hooks return). `ApproveValidUntilLine`
follows `✓ Approved. Approve file written to …` (`:673`, `:676`; on stderr in the stdout form, as every other line
there); the staged approve (`:663`, run by `slot enrol`) prints none. `ApproveDeletedLine` and `KeptApproveDeletedLine`
print at step 16, before `✓ Slot accepted`, so the existing `EndsWith` assertions on accept's closing lines
(`SlotAcceptReceiptTextTests.cs:61`, `:76`, `:89`) keep holding.

**D8. `slot accept` deletes the approve file it read, and every kept one.** Step 16 of D6:
- The file read: the file store's `Owner.Delete(path)` (`FileOwnership.cs:252-257`: as the folder's owner under sudo; the
  file layer covers approve files, `:105-109`; without a file store, `File.Delete`) on the path given (from `slot enrol` too, whose `approve.json` is that path),
  reported as `Path.GetFullPath(path)`. `ApproveDeletedLine` only when something was there (`File.Exists(path)` or a
  link at it); nothing printed when it is already gone. A symbolic link (`new FileInfo(path).LinkTarget is not null`):
  the link is deleted, never its target, and `ApproveLinkNote` names the resolved target.
- **The kept ones:** then every `approve.json` directly inside a folder of `<config dir>/enrol/` (`EnrolFolderName`,
  `SlotEnrol.cs:40`) is deleted, the folder listed with `Owner.AsOwner` (`FileOwnership.cs:300-304`) and each file removed with
  `Owner.Delete`; `enrol/` itself or a sub-folder that is a link is skipped (never followed; `enrol/` as a link gets
  `KeptApproveFolderNote`); a kept `approve.json` that is a link is deleted as a link, with `ApproveLinkNote`, as the
  file read is; `enrol/` missing is nothing to do; `enrol/` not a folder, or not listable, is one `ApproveNotDeletedText`-style note (`KeptApproveFolderNote`) and exit 0. Each deleted file gets `KeptApproveDeletedLine` (the one just read, if it was one of them, is not
  printed twice). Why every one: after a successful accept this machine has no pending request, so each is for a request
  that can never be finished here. The folders and their other files stay (`slot enrol` deletes its own folder on
  success, and after a failed merge its `receipt.json` is still needed, `SlotEnrolTests.cs:541-560`).
- **Also at `slot request`:** the same kept-file loop runs once the new pending config is saved (`:211` for a
  YubiKey, `:314` for a TPM or Secure Enclave, and so also in `slot enrol`'s request step, which runs the same code;
  its own new folder has no `approve.json` yet). A new request makes every kept approve file
  useless here, and this catches one left by an accept that crashed inside step 16.
- `IOException` or `UnauthorizedAccessException` (read-only media, a file open elsewhere on Windows): `ApproveNotDeletedText`
  for that file, and accept still succeeds (exit 0). A refused accept deletes nothing.
- These deletes do not go through `EnrolSeams.BeforeLocalAccess`: that seam's counts are asserted
  (`SlotEnrolTests.cs:854`, `:868`). A new seam record `AcceptFileSeams { Action<string>? BeforeApproveDelete;
  LegacyKeySweepSeams? Sweep; Action<string, byte[]>? AfterSecretReleased }` on `CommandContext` (next to `EnrolSeams`,
  `CommandContext.cs:208`), passed through by `FleetMachine` like `EnrolSeams` (`FleetMachine.cs:53`, `:211`), lets a
  test make a delete, a sweep read or a sweep write throw, change a file between the sweep's read and its re-read, and
  see each released secret (D6's zeroing paragraph).

`slot enrol`'s host staging folder is unchanged: cleaned on success; after a failed merge it is left and the message
says how to clean it. That copy adds no exposure: it sits on the host, which already holds K_v (it made the approve
file), in its own 0700 staging folder. Task 4 adds one line telling the user to clean it.

**D9. 0.3.3 files and pending requests: refused, not accepted once.** Fail closed strands nobody:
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
- Where a plain key can still be after the upgrade, and what removes it: the live `config.json` of a machine pending
  since 0.3.3, and copies made by 0.3.3 or by hand (including the finished slot's key in the backup 0.3.3's `slot accept
  --vault-dir` made). The sweep removes them, for the file set D5 defines, the first time a sweeping command (D5's
  list) runs; any other 0.3.4 config save also drops it from the live file, silently, and `slot accept` still says what to do
  (step 3). Commands are **not** all blocked on such a machine: on a record-store machine `create`, `vault move` and
  others run (the pending guard keys on `Keyring is null`, `VaultUnlocker.cs:170`), which is why the rule is structural.
  Copies outside the config folder (approve files, other backups) can't be found; the docs and the notices say so.

**D10. `slot enrol` continuing a kept request** (`SlotEnrol.cs:117-133`), in this order, all before any SSH call and
after the argument and terminal checks (`:83-109`): the sweep (D5); then, when `existing.PendingSlotId` is set and `--fresh` is not given: a missing sealed key →
`LegacyPendingText` (which names `--fresh`); D6 step 5's check → its corrupted text; D6 step 6 → `PendingExpiredText` /
`PendingFromTheFutureText`; then today's "has no files for" refusal and `PendingMatches` (`:120-131`), unchanged.
`--fresh` skips all but the sweep, as it skips the branch today.

## Task 1: expiry on request and approve files (#499, items 2 and 3)

`EnrolmentValidity` and `EnrolmentTimes` (D1), format version 3, `Times` and the strict context (D2), the AAD suffix
(D3), the pending validity members of `Config`, the request and approve writers with their `…ValidUntilLine`s and
`ClockOutOfRangeText`, the checks in approve, accept (D6 step 5's times half, steps 6, 7, 8, 13) and enrol (D10's times
checks), and D7's validity and legacy file texts. Write the tests, run them and quote the failures, then write the code.

**V. Codec rows** (`SlotEnrolmentFileCodecTests`, one theory per file kind, both kinds generated from one row list):

| # | Input (otherwise a valid version 3 file) | Outcome |
|---|---|---|
| V1 | round trip with `CreatedAt` 1796378400 (2026-12-04T10:00:00Z), `ValidForSeconds` 604800 | equal record; JSON contains `"CreatedAt": 1796378400` and `"ValidForSeconds": 604800`; `Times` equals `(1796378400, 604800)` |
| V2 | `FormatVersion` 2, no new members | `LegacyRequestFileText` / `LegacyApproveFileText` |
| V3 | `FormatVersion` 2 **with** both members | the same legacy text |
| V4 | `FormatVersion` 4 | `Unsupported … format version 4 (this build supports 3)` |
| V5 | `CreatedAt` absent; `null`; only `"createdAt"` | `CreatedAt is missing.` |
| V6 | `ValidForSeconds` absent; `null` | `ValidForSeconds is missing.` |
| V7 | `CreatedAt` `0`, `-1`, `253399708800`, `253402300799` | the CreatedAt range text with `<n>` |
| V8 | `ValidForSeconds` `0`, `-1`, `2592001` | the ValidForSeconds range text |
| V9 | `CreatedAt` `1`, `253399708799`; `ValidForSeconds` `1`, `2592000`; and `253399708799` with `2592000` together | accepted; `Times.Expires` of the last is `9999-12-31T23:59:59Z` |
| V10 | `"CreatedAt": "1796378400"`, `1796378400.0`, `1.7e9`, `9223372036854775808` | `… is not valid JSON: …` |
| V11 | `CreatedAt` twice (same value, and different values) | `… is not valid JSON: …` |
| V12 | trailing `x` after the object; a `//` comment inside | `… is not valid JSON: …` |
| V13 | `Times` on a record built by hand with a null member | `InvalidOperationException` |

**W. The rule** (`EnrolmentValidityTests`, one generated invariant test): anchors `2026-12-04T10:00:00Z`,
`2028-02-29T23:59:59Z`, `2028-02-22T12:00:00Z` (expires 29 Feb), `2026-12-28T00:00:00Z` (expires across the year end),
and `CreatedAt` = `MaxCreatedAt` with `ValidForSeconds` = `MaxValidForSeconds`; offsets from created `−1 day`,
`−10 min − 1 ms`, `−10 min`, `0`, `+7 days − 1 ms`, `+7 days`, `+7 days + 1 s`, `+40 days` (an offset is skipped only
where the instant would pass `DateTimeOffset.MaxValue`, and counted as skipped); `ValidForSeconds` 604800 and 1. The
expected state is computed in the test from the inequality in D1, written out independently; counters per state, each
state ≥ 8 hits. Plus single rows: `Expires` of the 29 Feb anchor is `2028-03-07T23:59:59Z`; of `2028-02-22T12:00:00Z`
is `2028-02-29T12:00:00Z`; `Check` at `now = DateTimeOffset.MaxValue` returns without throwing; `Format` of the first
anchor is `2026-12-04 10:00:00 UTC` under `CultureInfo.CurrentCulture = de-DE` and `ar-SA` (restored in `finally`).

**X. The AAD** (`SlotEnrolmentAadTests`): `AadSuffix((1796378400, 604800))` is the 25 ASCII bytes then
`00 00 00 00 6B 12 8F 20` then `00 00 00 00 00 09 3A 80` (verify with `BinaryPrimitives` in the test, not a copied hex
string alone); a wrap with the suffix doesn't unwrap without it, or with either value changed by 1; a wrap without a
suffix still matches today's AAD (an existing `RecoverySlotWrap` round-trip test passes unchanged).

**C. Through the CLI** (fixed clocks; `R` the requester's `FleetMachine.Time`, `A` the approver's; `T0` =
`2026-12-04T10:00:00Z`; every refusal row also asserts nothing written: config byte-identical, no vault folder, the
approve file present and byte-identical, and the approver's `ApprovedSlots` unchanged where the approver ran):

| # | Flow | Outcome |
|---|---|---|
| C1 | request at R=T0 with a clock that advances 1 s per `GetUtcNow` call; approve at A=T0+7d−1ms; accept at R=T0+7d−1ms | joins; the request file and the config carry the same `CreatedAt` (one read for the request's times, D1); the approve file carries A's instant |
| C2 | approve at A=T0+7d | `RequestExpiredText`; no approve file written; no unlock call |
| C3 | approve at A=T0−10min (approver behind) | approves |
| C4 | approve at A=T0−10min−1ms | `RequestFromTheFutureText` |
| C5 | request at T0, approve at A=T0+1h, accept at R=T0+7d | `PendingExpiredText` |
| C6 | request at R=T0, approve at A=T0+1h10min, accept at R=T0+1h (the approver's clock 10 min ahead) | joins |
| C7 | as C6 with the approve at A=T0+1h10min+1ms | `ApproveFromTheFutureText` |
| C8 | request 2028-02-29T23:59:59Z, approve 2028-03-01T00:00:00Z, accept 2028-03-07T23:59:58.999Z | joins |
| C9 | as C8, accept at 2028-03-07T23:59:59Z | `PendingExpiredText` |
| C10 | approve's `ValidForSeconds` edited 604800 → 2592000 in the approve file | `SlotPayloadWrap.AuthenticationFailedMessage` |
| C11 | approve's `CreatedAt` edited 1 s later (still valid) | the same authentication failure |
| C12 | request file's `CreatedAt` edited to now+1h on the way (approver at T0+2h, so it looks valid) and approved; accept at R=T0+7d | `PendingExpiredText`: the local copy decides |
| C13 | approve with a version 2 request file (written by the test from a version 3 one, members removed) | `LegacyRequestFileText`; no unlock |
| C14 | accept a version 2 approve file (written by the test) | `LegacyApproveFileText` |
| C15 | `slot enrol` (batch, loopback transport as `SlotEnrolTests`) continuing a kept request at R=T0+7d | `PendingExpiredText`; no SSH call (`CallLines` empty) |
| C16 | request and approve output | `RequestValidUntilLine` and `ApproveValidUntilLine` with `2026-12-11 10:00:00 UTC` and the approve's own expiry; `slot enrol`'s request step prints `RequestValidUntilLine` too |
| C17 | request at R=T0, approve at A=T0−10min (approver 10 min behind), accept at R=T0+7d−10min−1ms | joins |
| C18 | as C17, accept at R=T0+7d−10min | `ApproveExpiredText` (the approve file expires before the pending request) |
| C19 | request at R=T0, approve at A=T0; R's clock set back to T0−10min; accept | joins |
| C20 | as C19 with R set back to T0−10min−1ms | `PendingFromTheFutureText` |
| C21 | `slot enrol` continuing a kept request with R set back to T0−10min−1ms | `PendingFromTheFutureText`; no SSH call |
| C22 | `slot request` (YubiKey, TPM and Secure Enclave) and `slot approve` with the clock at `MaxCreatedAt + 1 s`, at 1970-01-01T00:00:00Z and at 1969-12-31T23:59:59Z; and at `MaxCreatedAt` itself | `ClockOutOfRangeText`, with no hardware call (`ObserveCalls`, the simulated YubiKey's challenge count), no prompt read (`LastConsole.Reads` 0) and nothing written; at `MaxCreatedAt` the request is written |

Break-it-once: `>=` → `>` in `Check` (W's `+7 days` rows and C9 fail); skew `10` → `11` minutes (C4, C7, W's
`−10 min − 1 ms` rows fail); compute `FromTheFuture` as `created > now + ClockSkew` (W's `DateTimeOffset.MaxValue` row
throws); `MaxCreatedAt` back to 253402300799 (V7's `253402300799` row fails); drop the suffix in `ExecuteAccept`'s
unwrap only (C1 fails with the authentication text, showing the suffix is really in the approve wrap); drop it in both
(C10 fails: the edit is accepted); remove the approve-side `Check` call (C2 fails); remove the pending `Check` in accept
(C5, C12, C20 fail); make accept's approve-file `Check` return `Valid` for an expired file (C18 fails); make the
pending `Check` never return `FromTheFuture` (C20 fails); remove the legacy version 2 branch (V2, C13 fail with
"Unsupported"); `AllowDuplicateProperties = true` (V11 fails); remove the enrol checks (C15, C21 fail); move the clock check after
the hardware enrolment (C22's no-hardware assertion fails for TPM); set `NumberHandling = AllowReadingFromString` on the
context (V10's string row fails) and `ReadCommentHandling = Skip` (V12's comment row fails; the default is `Disallow`,
which the brief writer checked on the .NET 11 SDK: line and block comments and a trailing comma throw `JsonException`);
make `Times` return a default instead of throwing (V13 fails); take two clock reads in `slot request` (C1 fails).

## Task 2: the pending key sealed under KEK_slot, and the plain key's removal (#498)

`PendingSlotKeySeal` (D4), the request changes (D4), D5 (the attribute, `LegacyPendingKey`, `CopyTransformed`, the
sweep), accept steps 2-5 and 9-15 (D6), the legacy, sweep and password texts (D7), enrol's legacy check (D10). Write
the tests, run them and quote the failures, then write the code.

**P1, the invariant (one generated test, `PendingSlotKeyCustodyTests`).** Shapes: YubiKey touch, YubiKey no touch,
YubiKey + password, TPM, TPM + password, Secure Enclave `--with-touch`, `--no-touch`, Secure Enclave + password. For
each shape the test runs `slot request` **twice** on the same machine (the second answers yes, so a backup of the
first pending config exists), recording stdout and stderr. For each of the two requests it recovers KEK_slot its own
way (YubiKey: `YubiKeySlotKek.Recover` with the simulated key, the pending blob, the slot id and, for a password shape,
the stretched password; TPM and Secure Enclave: `new SimulatedHardwareService(backend, key).Unlock(config with { Keyring
= null }, …, password)` as `TpmInitCliTests.cs:399-402`) and unseals the sealed key with it to get **K1** and **K2**.
It asserts that none of these contains K1 or K2 raw (byte search) or as standard base64, base64 without padding,
base64url, lower- or upper-case hex: every regular file under the machine's config folder (recursively), both request
files, both runs' stdout and stderr; the same scan runs again after approve and after accept, and from approve on it
also looks for K_v (taken from the approver's vault the test's own way) everywhere except the approve file's wrapped
bytes, which hold it encrypted.
Then approve and accept the second, and assert the finished slot's private key (`SlotSecretPayload.Decode(…).SlotPrivateKey`
after unwrapping the own slot with KEK_slot) equals K2, accept's output contains no encoding of K2, and
`PendingSlotSealedKey`, `PendingSlotPrivateKey` and both validity members are gone from `config.json`. For a password
shape, unsealing with the password-free KEK (YubiKey: `Derive`; TPM/SE: `password: null`) fails. Counters per shape,
each shape ≥ 1 run; the test fails if a shape ran 0 times. Failure text names the shape, the file and the encoding,
never the bytes. A second, smaller generated case runs the YubiKey shapes through `slot enrol` (batch) and adds the
enrolment folder's `request.json` to the byte search's file list.

**P2, accept per shape** (rows of one theory; every refusal row also asserts nothing written as in C):

| # | Shape, input at accept | Outcome |
|---|---|---|
| P2a | each of P1's shapes, right password where one is needed | joins; for a password shape the finished slot needs the password (`SlotPassword.Requires`) |
| P2b | TPM + password, a wrong password | `AcceptPendingPasswordText`; `Tpm:Unlock` called once (`SimulatedHardwareService.ObserveCalls`) |
| P2c | YubiKey + password, a wrong password | `AcceptPendingPasswordText` |
| P2d | Secure Enclave + password, a wrong password | `AcceptPendingPasswordText` |
| P2e | TPM + password, request typed "a different password", accept types the vault's | `AcceptPendingPasswordText`, which contains `AcceptRequestPasswordDiffersText` |
| P2f | TPM + password, request and accept both type "a different password" (not the vault's) | `AcceptRequestPasswordDiffersText` (step 14) |
| P2g | YubiKey, no password, `PendingSlotSealedKey` with one byte flipped | `PendingKeyUnsealFailedText` naming `YubiKey` |
| P2h | TPM: sealed key 59 bytes; sealed key not base64; `PendingSlotPublicKey` 31 bytes; a validity member removed; `PendingRequestCreatedAt` 0; `PendingRequestValidForSeconds` 2592001 | the D6 step 5 corrupted text |
| P2i | `PendingSlotSealedKey` replaced by the same key sealed for another slot id (test calls `Seal`) | `PendingKeyUnsealFailedText` |
| P2j | `PendingRequestCreatedAt` edited 1 s later in `config.json` (still valid) | `PendingKeyUnsealFailedText` (the times are in the seal's AAD) |
| P2k | TPM + password and Secure Enclave + password, right password, sealed key with one byte flipped | `PendingKeyUnsealFailedText` naming `TPM` / `Secure Enclave` (the device accepted the password) |
| P2l | YubiKey + password, right password, sealed key with one byte flipped | `AcceptPendingPasswordText` (pinned deliberately: the two causes can't be told apart there) |

**Z, zeroing** (one theory over: a joining accept, P2b's wrong TPM password, P2g's unseal failure, P2f's verifier
refusal, C10's authentication failure, E7's save failure, a successful `slot request`, a `slot request` with no YubiKey
plugged in (the enrolment throws after the keypair exists), a `slot request --tpm --password` whose folder has no
vault-password file (the read throws after the keypair exists), and a `slot request` whose config save fails because
the config folder is 0500 (`InitRecoveryKeyOutTests.cs:297`'s way; `[UnixFact]`, as no tswap seam sits on
`SaveConfig`)): with `AcceptFileSeams.AfterSecretReleased` recording each release, each of `"kek-slot"`,
`"pending-private-key"` and `"vault-key"` that was created on that path is released exactly once and is all zero when
handed over (the stretched password is outside Z: `StretchedPassword`'s own tests cover its `Dispose`); `PendingSlotKeySeal.ObserveReleasedSecrets` sees the derived key released, all zero, once
per `Seal` or `Unseal` call made on that path (none on P2b, which stops at step 11). Failure text names `what`, never the bytes.

**P3, legacy (0.3.3) plain keys.** The test writes files by hand: a pending config of today's shape, with
`PendingSlotPrivateKey` (a real key **K**), no sealed key, and an unknown member `"FutureField": 1`.

| # | Action | Outcome |
|---|---|---|
| P3a | `slot accept <approve>` (a v3 approve file made for the same slot by the test) | `LegacyPendingText`; `config.json` no longer contains the member or K's encodings and is otherwise the same object (compared member by member as JSON, `FutureField` kept); the approve file untouched; no hardware call; stderr has `LegacyKeysRemovedNotice` naming `config.json` |
| P3b | P3a, with a legacy `config.json.bak-*` beside it, and the sweep seam `BeforeWrite` throwing `IOException` for `config.json` | `LegacyPendingNotRemovedText` naming the full config path; exit non-zero; the backup byte-identical (the sweep stopped first) |
| P3c | config with both `PendingSlotPrivateKey` and a sealed key (made by a 0.3.4 request, member added by the test) | the sweep removes the plain member; accept then proceeds on the sealed key and joins |
| P3d | `slot enrol --via …` (batch) with a kept request folder | `LegacyPendingText`; no SSH call; member removed |
| P3e | `slot request` (answer yes) on that config | the new config and the backup it reports hold neither the member nor K's encodings; the backup has every other member of the old config; stderr has `LegacyKeysRemovedNotice` naming `config.json` |
| P3f | `init --yubikey` (yes) on that config | the same for its backup, and the same notice |
| P3g | **writers**, generated over: `Storage.SaveConfig`; `RecordVaultStore.SaveConfig`; a record write (`create`) on a record-store machine whose `config.json` has the member; `slots --ack`; `vault move`; `FillVaultId` (a record-store load of a config with the member and no `VaultId`); `migrate --to-records` (a non-pending classic config with the member: it refuses pending ones, `RecordMigration.cs:77`); `init --vault-dir` over a config with the member; and a direct `JsonSerializer.Serialize(config with { PendingSlotPrivateKey = "x" }, TswapJsonContext.Default.Config)` (the net that covers every writer, present and future: all six serialise through `TswapJsonContext.Default.Config`, and no code writes config JSON by hand) | the written file or text has no such member; per-writer counters, each ≥ 1. A writer that can't be reached with the member present is covered by the net only; the commit message names it |
| P3h | `slots --ack` on the P3 config, then `slot accept` | `slots` prints `LegacyKeysRemovedNotice`; accept gives `LegacyPendingText` |
| P3i | `LegacyPendingKey.Strip` of: the legacy config; a config without the member; the legacy config with a UTF-8 BOM; with the member twice; with the name written `"\u0050endingSlotPrivateKey"`; a non-JSON file containing `PendingSlotPrivateKey`; a non-JSON file without it; a JSON array containing the text | stripped (`FutureField` kept); null (so `BackupConfig` copies the bytes); stripped, with no byte-order mark; both gone; stripped; `LegacyKeyUncheckableException` (message `UnparseableConfigWithKeyText`); null; `LegacyKeyUncheckableException` |
| P3j | config folder with three `config.json.bak-*` (two with the member, at mode 0644 on Unix; one without) and a finished (non-pending) config; run `slots` | the two rewritten without the member, otherwise the same objects, mode 0600 on Unix; the third byte-identical and its mode unchanged; `LegacyKeysRemovedNotice` names the two |
| P3k | P3j with the sweep seam `BeforeWrite` throwing for one backup; and, separately, one backup that isn't JSON but mentions `PendingSlotPrivateKey` | `LegacyCopyNotCleanedNote` naming it (with the reason); the other stripped; `slots` exit 0 |
| P3m | **under sudo, through the ownership seams** (`FileOwnershipTests.cs:234-261`'s `AsRoot()` and `fake.Switches`, `[UnixFact]`; the row lives in `FileOwnershipTests`, where `AsRoot()` is private): a legacy `config.json` and a legacy `config.json.bak-*`, both 0644; run `slots --ack`, and separately `slot approve` (as in that test, on a machine whose config carries the member and a keyring) | both files rewritten without the member; `fake.Switches` contains both full paths, every switch `(UserUid, UserGid)`; both files 0600 afterwards |
| P3n | `slots`, with in the config folder: a `config.json.<12 hex>.tmp` with the member; a `config.json.bak-*` symlink to a legacy file elsewhere; a `config.json.bak-*` FIFO (Unix; made with a `mkfifo` import like the private one in `ControllingTerminalTests.cs:85-86`, declared again in the new test class, not a shell); a 2 MiB `config.json.bak-*` | the tmp stripped; the link, FIFO and large file each a `LegacyCopyNotCleanedNote` with its exact reason, never read or followed (the link row skipped on Windows only as E6 does) (the link's target unchanged); the command finishes (a test timeout guards the FIFO) |
| P3o | `slot accept`, with the sweep seam `AfterRead` rewriting `config.json` (a different, still legacy, content) between the sweep's read and its write; and, separately, the same for a backup during `slots` | live: `LegacyKeyChangedText`, exit non-zero, the file is the seam's version (not reverted), no `LegacyPendingText`, no backup touched; backup: `LegacyCopyNotCleanedNote` with `it changed while tswap was checking it`, `slots` exit 0. A third case: `AfterRead` writes the **stripped** content (as another tswap's sweep would): no refusal, no notice, the command goes on |
| P3p | `config.json` unreadable (the sweep seam `BeforeRead` throws `UnauthorizedAccessException`) | `LegacyKeyUnreadableText`; nothing else touched |
| P3q | `slots`, with the legacy config saved as UTF-16LE with a byte-order mark; then, separately, as UTF-16LE **without** one, and as UTF-32LE without one | with: stripped and rewritten as UTF-8 without a byte-order mark, `LegacyKeysRemovedNotice`; without (both): `UnparseableConfigWithKeyText`, nothing written |
| P3r | `slots`, with `config.json` a link to a legacy file elsewhere; then a link to a file without the member (Unix; on Windows, skip only as E6 does) | `LegacyKeyLinkedConfigText` naming the target; link and target byte-identical; no notice. Without the member: nothing done, the command goes on |
| P3s | `slots`, with `config.json.bak`, `config.json~`, `config.json.orig`, `config.sync-conflict-20261205-120000-ABCDEFG.json` and `config (conflicted copy 2026-12-05).json` with the member; `other.json` with it; a folder `config.d/` holding `config.json` with it. Separately (so no name collides on a case-insensitive volume): `Config.JSON.bak` with the member; and, `[UnixFact]` on a case-sensitive file system only, `Config.json` with the member beside the live `config.json` | the five stripped; `other.json` and `config.d/config.json` untouched, and no note for `config.d/`; `Config.JSON.bak` stripped; `Config.json` stripped while `config.json` is handled as the live file |
| P3l | `BackupConfig` on both stores, the legacy config | the backup has the store clock's name (as `TimeProviderTests.cs:238-256`), mode 0600 on Unix, no member |
| P3t | `BackupConfig()` on each store (`Storage`, `RecordVaultStore`) over a `config.json` that isn't JSON but mentions `PendingSlotPrivateKey` (the race D5 describes, made directly at the store) | `LegacyKeyUncheckableException` with `UnparseableConfigWithKeyText`; no `config.json.bak-*` appears |
| P3u | **every sweep call site, one generated test**: a legacy `config.json.bak-*` in the config folder, then each of `slot request` (YubiKey), `slot request --tpm`, `slot approve`, `slot accept`, `slot merge`, `slot add --yubikey`, `slot enrol` (batch, continuing), `slots`, `init --yubikey`, `init --vault-dir`, run on a machine set up as that command needs (the approver and merger as in `FileOwnershipTests.cs:234-261`'s flow); each may refuse afterwards for its own reasons | for each: the backup stripped and `LegacyKeysRemovedNotice` naming it; per-site counters, each ≥ 1; and `slot stage` (on the host) leaves an equal backup in its config folder byte-identical |

Break-it-once: put `Convert.ToBase64String(slotKeyPair.PrivateKey)` into `PendingSlotSealedKey` instead of the sealed
bytes at `SlotCommand.cs:199` (P1 fails for the YubiKey shapes), and separately at `:302` (P1 fails for TPM and Secure
Enclave shapes); put `PendingSlotPrivateKey`'s attribute back to `WhenWritingNull` (P3g's serialiser row and its
`create` and `vault move` rows fail); seal a YubiKey password request with the password-free KEK (P1's "fails without
the password" check and P2a's YubiKey + password row fail); drop `slotId` from `Seal`'s HKDF info and AAD (P2i
fails); drop the times from the AAD (P2j fails); map every unseal failure on a password slot to
`AcceptPendingPasswordText` (P2k fails); remove step 14's verifier check (P2f joins instead of refusing); make
`BackupConfig` a byte copy again (P3l fails; P3e doesn't, since the sweep strips the live file before that backup); sweep only `config.json` (P3j fails); remove the sweep from `slots`
(P3h's notice and P3j fail); drop the BOM skip (P3i's BOM row fails); rewrite with a raw `File.WriteAllBytes` in the
sweep (P3m fails: no switch recorded); `keepMode: true` (P3j's and P3m's 0600 assertions fail); drop the re-read (P3o
fails: the file is reverted); sweep backups before the live file (P3b's backup assertion fails); follow links in the
copy listing (P3n's link row fails); write through a linked live `config.json` (P3r fails); decode as UTF-8 only
(P3q's first row fails); compare the raw property name instead of `JsonProperty.Name` (P3i's escaped row fails); scan
only `config.json.bak-*` (P3s fails); let `BackupConfig` write a byte copy when `Strip` throws (P3t fails); drop the
sweep from `slot accept` (P3a fails) and from `slot enrol` (P3d fails); drop the sweep from any one call site (P3u's row
for it fails; P3e's and P3f's notice assertions fail for `slot request` and `init`); treat a changed live file as a note
(P3o's live row fails); swallow a live read failure (P3p fails); drop step 5's length checks (P2h's 59-byte row then
gets `PendingKeyUnsealFailedText` from `Unseal`'s own length check, and its 31-byte row the public-key mismatch text of
step 7, `SlotCommand.cs:807-811`; both fail, wanting step 5's text); match the copy names case-sensitively (P3s's
`Config.JSON.bak` row fails); exclude the live file case-insensitively (P3s's `Config.json` row fails on Linux); refuse
when the re-read no longer holds the member (P3o's third case fails); enter `config…` folders or note them (P3s's
`config.d/` assertions fail); keep the old TPM catch at `:879-884` (P2b gives `AcceptRequestPasswordDiffersText`); move
the zeroing out of the `finally` (Z's refusal rows fail).

## Task 3: `slot accept` deletes the approve files (#499, item 1)

D6 steps 1 and 16, D8. Write the tests, run them and quote the failures, then write the code.

| # | Flow | Outcome |
|---|---|---|
| E1 | plain accept, approve file given by relative path | joins; file gone; stdout has `ApproveDeletedLine` with the full path, before `✓ Slot accepted` |
| E2 | accept `--vault-dir`; accept on a record-store machine | file gone in both |
| E3 | `slot enrol` batch and interactive (loopback transport) | joins; no `approve.json` under the joiner's config folder or the host's `enrol-staged` |
| E4 | `BeforeApproveDelete` throws `IOException("read-only file system")` | exit 0, joined; stderr has `ApproveNotDeletedText` with the full path and that reason; file still there |
| E5 | the same with `UnauthorizedAccessException` | the same |
| E6 | approve file is a symlink to a file elsewhere (Unix; on Windows skip only when `File.CreateSymbolicLink` throws `IOException` or `UnauthorizedAccessException`, saying so in the skip reason) | link gone, target present and unchanged; stderr has `ApproveLinkNote` with the target |
| E7 | accept refused (wrong slot id; C5's expiry; P2b's password; the config save failing through a 0500 config folder, `[UnixFact]` as in Z) | the approve file and every kept `approve.json` present and byte-identical |
| E8 | `--receipt` equal to the approve path: as given; a different spelling of the same full path; the receipt path a link to the approve file; the approve path a link and `--receipt` its target | usage error with `--receipt can't be the approve file.`; nothing written |
| E9 | the receipt path is a folder (`SlotEnrolTests.ReceiptPathIsAFolder`'s way, `:399-405`), so the receipt write throws after the config save | the approve file is already deleted (D6's order) |
| E10 | `<config dir>/enrol/aaaa1111/approve.json` and `bbbb2222/approve.json` (with a `receipt.json` beside one) exist; a by-hand accept of a separate approve file | both `approve.json` deleted, with `KeptApproveDeletedLine` each; the folders and `receipt.json` remain |
| E11 | E10 with `BeforeApproveDelete` throwing for one kept file | `ApproveNotDeletedText` for it; the other deleted; exit 0 |
| E12 | `slot enrol`'s merge failing after a successful accept (`SlotEnrolTests.MergeFails_ThisMachineHasItsCopy_TheReceiptIsKept`'s set-up) | the kept folder has `receipt.json` and no `approve.json` |
| E13 | `BeforeApproveDelete` deletes the file itself first (already gone) | no `ApproveDeletedLine`, no note; exit 0 |
| E14 | a kept `enrol/aaaa1111/approve.json` that is a link to a file elsewhere (Windows: skip only as E6 does) | the link deleted, its target unchanged; `ApproveLinkNote` |
| E15 | (links: Windows skip as E6) `enrol/` itself a link to a folder elsewhere holding `x/approve.json`; and, separately, `enrol/` a regular file | `KeptApproveFolderNote` in both; the linked folder's file unchanged; exit 0 |
| E16 | a kept `enrol/aaaa1111/approve.json` exists; `slot request` by hand, `slot request --tpm` by hand, and `slot enrol --fresh` (batch) | it is deleted after the new pending config is saved, with `KeptApproveDeletedLine` |

Break-it-once: remove the delete of the file read (E1 fails); remove the kept-file loop (E10, E12 fail); delete the
link's target instead of the link (E6 fails); drop the `--receipt` check (E8 fails), and separately only its link
branch (E8's link rows fail); move the delete before the config save (E7's save-failure row fails); print
`ApproveDeletedLine` unconditionally (E13 fails); let a delete exception propagate (E4, E5 fail); move the delete after
the receipt write (E9 fails: the approve file is still there); follow a linked `enrol/` (E15 fails); drop the loop from
`slot request` (E16 fails).

## Task 4: docs and comments

- `docs/multi-machine.md`: under the join table (`:24-36`), that a request and an approve file are valid for 7 days
  from when they were made (both machines' clocks within 10 minutes), that `slot accept` deletes the approve file it
  reads and any kept in `<config folder>/enrol/` (as does `slot request`), and you delete other copies, that a YubiKey request with `--password`
  now asks for the password at `slot request` too, and a short "From 0.3.3" note: requests and approve files made by
  0.3.3 are refused; a request pending on a machine upgraded before `slot accept` must be made again (both machines on
  0.3.4); and on **every** machine that ran `slot request` or `slot accept` under 0.3.3, run `tswap slots` once after
  upgrading, which removes an unprotected key from `config.json` and from every file in that folder whose name begins
  with `config` (backups, interrupted saves, hand and sync-conflict copies; not sub-folders); then delete old approve
  files wherever they were carried, and copies the sweep doesn't see (other folders, names not beginning with
  `config`, hard links; a
  `config.json` that was a link replaced by a 0.3.3-era save leaves the key in the old target). If `slot merge`
  refuses with `LegacyPendingNotRemovedText` or `LegacyKeyUnreadableText` because the config isn't writable or readable
  by you (a root-owned config from an old `sudo slot merge`, for example), run it with sudo. The enrolment folder
  paragraph (`:270-273`): kept `approve.json` files are deleted by `slot accept` and by `slot request`; "next to this
  machine's pending private key" becomes "next to this machine's pending request"; and if `slot accept` was
  interrupted after it joined, the approve file given to it is left: delete it.
- `docs/security-model.md`: replace "while this machine's pending private key is in its config" (`:147-148`) with the
  sealed key; a short section "Enrolment files: the pending key and expiry" with D4's protection (and that it equals the
  finished slot's), D3's binding and what it does not bind (a crafted approve file can choose its own times, as today it
  chooses its key, `:131-135`), that expiry is a refusal by tswap and not a revocation, the TPM lockout count of D6, the
  0.3.3 refusal and the sweep.
- `docs/design/multi-machine-keying.md`: `:352-410` gets format version 3, the two members, the AAD suffix layout, the
  pending seal layout, and why the version bump (old readers ignore unknown members); `:675-682` ("the approve file stays
  version 2"; "checks the verifier … before any hardware call") is brought up to date.
- `docs/vault-password-and-agent.md:113-117`: the request now asks for the password for every kind, and accept's order.
- `docs/design/hardware-backends.md:137-138` and `:320` ("format version 2", "byte for byte the version 2 format"):
  version 3, with the two members.
- `docs/multi-machine.md`'s staging paragraph (`:186-218`) already says the message names `slot stage <id> clean`
  after a failure (`:208-212`); add only that after a **failed merge** the staged approve file is among what is left
  there (harmless, the host holds K_v, but clean it). The "From 0.3.3" note says `tswap slots` cleans the config folder
  in use (`config.json` and every file beside it whose name begins with `config`), so each `TSWAP_CONFIG_DIR` folder needs its own run, and copies under other names
  or elsewhere must be found by hand.
- `docs/design/multi-machine-keying.md` and a comment on both records: a new member on the request or approve file
  needs a `FormatVersion` bump, because readers ignore unknown members
  (`VaultPasswordJoinTests.ApproveFile_UnknownMember_IsIgnored` pins that; the receipt codec is strict instead).
- The post-quantum inventory (`docs/design/2026-12-pq-inventory.md`, PR #494, rows 1-2): its "classical today" text
  (the approve file plus the pending `config.json` or a backup) is no longer true after T74. If the file is on the
  implementer's base, update those two rows; otherwise say so in the final report so the controller updates #494.
- `docs/security-model.md`'s new section also states the sweep's asymmetry: the live `config.json` refuses when it
  can't be cleaned or checked, an old copy only gets a note, so an old backup can't block the command that cleans the
  live file.
- Code comments that describe the old behaviour: `Models.cs:107-121` (the pending members), `SlotCommand.cs:107`,
  `:728`, `SlotEnrol.cs:28`, `SlotEnrolmentFile.cs`'s format notes, `RecoverySlotWrap.cs:42-43` (the observer's list of
  secrets gains the ephemeral private key) and `RecoverySlotWrapTests.cs:205-206` (the test's header).

No change to `Description`, `HelpUsage` or `docs/commands.md` (no new flag). Release notes are the controller's.

## Existing tests

Assertions that change (items 1-3 owner-sanctioned 2026-12-04, item 4 on 2026-12-05; name each in the commit message):

1. `SlotRequestOneKeyTests.RequestWithKeyA_ApproveOnTpmVault_Accept_KeyAUnlocksTheAcceptedVault` (`:95`):
   `Assert.Equal(2, request.FormatVersion)` → `3`. Why: D2's version bump, which is what makes 0.3.3 refuse the new files.
2. `VaultPasswordJoinTests.Accept_WrongPassword_RefusesBeforeTouchingTheTpm` (`:116-132`): `Contains(NotThisVaultsPassword)`
   → `Contains(AcceptPendingPasswordText)`, and `DoesNotContain("Tpm:Unlock", calls)` → exactly one `Tpm:Unlock`
   (rename the test `Accept_WrongPassword_RefusesAfterOneTpmTry`). Why: the verifier needs K_v, which now needs the
   key sealed under the TPM's KEK (D6).
3. `VaultPasswordJoinTests.RequestYubiKeyWithPassword_AcceptDerivesV2Kek` (`:221`): `DoesNotContain(TerminalPasswordProvider.PromptStart,
   requestErr)` → the request asks for it (`Contains(TerminalPasswordProvider.PromptStart, requestErr)`), with the
   password added to the request's input. Why: D4 seals a YubiKey password request with the v2 KEK.
4. `RecoverySlotWrapTests.WrapAndUnwrap_ZeroTheSharedSecretAndTheKek` (`:221`): `Assert.Equal(6, released.Count)` → `7`,
   and its comment "a shared secret and a KEK for each of the three calls" gains "and the wrap's ephemeral private key"
   (owner-sanctioned 2026-12-05, owner decision 5). Why: D3 releases `Wrap`'s ephemeral private key through the
   observer; the `Assert.All(…, all zero)` line beside it then covers that key too.

No other assertion changes: the review rounds after r1 added none beyond item 4. Checked: `Accept_DifferentPasswordAtRequest_SaysRequestAgain`
(`AcceptPendingPasswordText` contains `AcceptRequestPasswordDiffersText` verbatim, which the test holds as its own
copy, `RequestDiffersText`, `VaultPasswordJoinTests.cs:26`); `Accept_VaultPasswordFilesDiffer_Refuses` (step 9
still precedes the prompt); `KeyringAssemblyTests.cs:48` (`PendingSlotPrivateKey` is always null now);
`InitRecordVaultTests.cs:166-177` and `GuidedInitTests.cs:841-863` (backup byte-equal to a 0.3.4 pending config: no
plain member, so `Strip` returns null and the bytes are copied, D5); `SlotCommandTests.cs:226` (no `PendingSlotId`: the
no-pending text is kept); `TpmLockoutWarningTests.cs:141-166` (one notice at request, one at accept);
`SlotAcceptReceiptTextTests` (`EndsWith` holds, D7); `SlotEnrolTests.cs:854`, `:868` (D8's deletes bypass
`BeforeLocalAccess`); the `SlotEnrolTests` refusal rows that read the kept `approve.json` (`:531`, `:1310`, `:1328`:
accept was refused, nothing deleted); `MergeFails_ThisMachineHasItsCopy_TheReceiptIsKept` (asserts only
`receipt.json`); `TimeProviderTests.cs:238-256` (backup names unchanged); `FileOwnershipTests.cs:234-261` (the sweep's
reads switch to the same `(UserUid, UserGid)`, which `Assert.All` accepts); `SecureEnclaveOwnerScopeTests`' switch
numbers (`:325`, `:348`, `:416`, `:444`) are measured by a probe run of the same command (`ScopePoint`), and the sweep on
a folder with no `config.json` does nothing, so they shift with it or not at all;
`SlotRequestHardwareTests.AcceptWithADamagedPendingTpmBlob_IsAnActionableTswapError` (`:191-211`: the config it edits
round-trips `PendingSlotSealedKey` and both times, so it reaches the same blob error); `SlotStdioTests.cs:92`, `:122`
(`ApproveValidUntilLine` goes to stderr in the stdout form, so stdout is still exactly the file);
`KeyringAssemblyTests.cs:74-78`'s exact member list (the three new `Config` members are null there; don't set them);
`MachineConfigVaultIdTests.cs:113` (both serialisations drop the plain member). The sweep prints nothing when there is
nothing to remove, so no existing test's output changes.

Inputs that change (allowed, list them in the commit): every test that builds a version 2 request or approve record or
JSON as a *valid* file (`SlotEnrolmentFileCodecTests` round trips, `SlotEnrolmentFileTests.RequestFile_OtpBlob_StillAccepted`,
`HwBlobHardeningTests`'s valid cases, `SlotRequestHardwareTests.cs:276-305`) gets `CurrentFormatVersion` 3 with
`CreatedAt` and `ValidForSeconds`; YubiKey `--password` requests get the password in their input
(`SlotEnrolTests.PasswordAndVaultDir_BothStepsGetTheFolder` `:182`: the password first, then the entropy answer, then
accept's password). If any other existing test fails on a new output line or the new order, stop and report rather
than editing it.

## Out of scope

- `slot request --cancel` (re-running `slot request`, `slot enrol --fresh` or `init` replaces the pending config).
- A flag or setting for the validity (owner decision 3); expiry of receipts or of the approver's `ApprovedSlots`.
- Asking for the request's password twice (GLM M-11): a follow-up issue, since it changes many tests' input.
- Zeroing `SlotSecretPayload.Encode`'s buffer after the slot wrap (GLM M-16): pre-existing in `init` and every `slot
  add` as well as accept, and it needs a test seam; proposed as its own issue, which also lists the slot private keys
  never zeroed in `YubiKeySlotEnrolment.EnrolAsSlot` (`:71`; `NewSlotWrite.cs:34` does zero its own) and
  `InitCommand.BuildKeyringConfig` (`:650`), by owner decision 5's standard.
- Binding a request to a vault id (MiMo F9): pre-existing, the fingerprint is the control today; proposed for 0.3.5.
- Removing the host's staging folder earlier after a failed merge: the host already holds K_v, so the copy adds no
  exposure (D8); the docs say to clean it.
- Finding copies outside the config folder (approve files carried elsewhere, other backups): docs and notices only.
- Making `FleetMachine` default to a fixed clock (existing tests keep `TimeProvider.System`; every new test sets one).
- The hybrid ML-KEM wrap (#442); any change to the approve file's X25519 construction.
- `--receipt` naming `config.json` or the vault's `keyring` overwrites it after the save: pre-existing (GLM r3 M-9);
  proposed as its own issue.
- Release notes.

## Amendment history

- r0 (2026-12-04): first draft.
- r1 (2026-12-04): owner decisions folded in (Owner decisions 1-4): the three assertion changes sanctioned, the TPM
  lockout count accepted, 7 days fixed with no flag, sealed key kept in backups; the questions section removed.
- r2 (2026-12-04), MiMo r1 and GLM r1, plus GLM's PQ-inventory review M-4 (copies that outlive accept):
  - MiMo F1: `MaxCreatedAt` lowered by 30 days, `Check` adds nothing to `now`, `ClockOutOfRangeText`; V7, V9, W, C22.
  - MiMo F2, GLM I-3: the plain member is `JsonIgnore(Always)`, so none of the six config writers (four were missed)
    can write it; P3g covers them plus a serialiser net.
  - MiMo F3: D9 corrected (commands are not all blocked); accept's step 3 gives the advice whoever removed the key; P3h.
  - MiMo F4, GLM M-1: `JsonDocument` + `Utf8JsonWriter` edits, BOM, every duplicate, unknown members kept, fail closed
    on an unparseable file mentioning the key; backups through `FileBackup.CopyTransformed`.
  - MiMo F5, GLM M-10: `--receipt` link check, stated best effort; `ApproveDeletedLine` only when something was deleted.
  - MiMo F6, F7: where `RequestValidUntilLine` prints; one instant per file; approve times independent.
  - MiMo F8, GLM M-3: TPM and Secure Enclave password slots report a bad seal as such; YubiKey pinned (P2k, P2l).
  - MiMo F9: out of scope (pre-existing). MiMo F10, GLM M-9 second half: directory fsync before the delete.
  - GLM I-1: the key test's break-it-once now bypasses the structural rule. GLM I-2: C17-C21 and their mutations.
  - GLM I-4 and inventory M-4: the sweep of `config.json` and `config.json.bak-*`; accept deletes every kept
    `approve.json`; the evidence lists the four copy paths.
  - GLM M-2 (ranges on the config copy), M-4 (label), M-5 (seam, not a read-only file), M-6 (P1 requests twice), M-7
    (V13 replaced by the `Times` row; the code cited instead), M-8 (no printed bytes), M-12 (docs and comments), M-13 (placement in
    approve), M-14 (D10 order), M-15 (`Times`), M-17 (times in the seal's AAD): folded.
  - Not taken, with reasons in the body: GLM M-9 first half (delete after the receipt; D6), M-11 and M-16 (out of scope).
- r3 (2026-12-04), GLM r2 and MiMo r2:
  - GLM I-1: the sweep writes with `keepMode: false` as the folder's owner; P3m tests it under faked root, P3j the mode.
  - GLM M-1, MiMo F-2: the sweep's cases written out (missing files, non-file stores, live file first and stopping,
    read failure text, copy notes with their own text, links and non-regular files skipped, tmp orphans, BOM, UTF-16).
  - GLM M-2: re-read before the write, `LegacyKeyChangedNote` (P3o). GLM M-3: the eight call sites named.
  - GLM M-4: deletes and the `enrol/` listing through `Owner.Delete` / `Owner.AsOwner`, links not followed.
  - GLM M-5, MiMo F-7: the clock check before any prompt or hardware; exact range in the text; C22 extended.
  - GLM M-6 (`Times` computed), M-7 (`Seal` zeroes), M-8 (`IsIn` dropped; V13 "replaced"), M-9 (hardware-backends.md),
    M-10 (`LegacyPendingText` wording); the `ResolveLinkTarget` guard.
  - MiMo I-1: the removed member's two readers named and replaced; `DecodePending` and `PendingMatches` checked, unchanged.
  - MiMo I-2: P3g rows for `FillVaultId`, `migrate --to-records`, `init --vault-dir`. MiMo F-1 (constant names),
    F-3 (which config folder is swept), F-5 (the staging copy: no exposure, docs line), F-8 (D1's sentence), F-10.
  - Not taken: MiMo B-1 (its sandbox lacked the code; the brief's citations were checked at 1d59eab by the writer and by
    GLM r2), F-4 (`PrintTpmLockoutNotice` already returns for every backend but TPM, `VaultPasswordChoice.cs:148-149`),
    F-9 (`WriteAtomic` already flushes the temp file to disk before the rename, `FileOwnership.cs:166-169`).
- r4 (2026-12-05), GLM r3 and MiMo r3 (both read the code at 1d59eab):
  - GLM I-1: a live `config.json` that is a link and holds the key refuses with `LegacyKeyLinkedConfigText` (P3r).
  - MiMo F-1, GLM M-3: `Strip` decodes as `LoadConfig` does (UTF-8/16/32 by byte-order mark) and probes the name in
    UTF-16 too (P3q). `LegacyPendingText` keeps "That key has been removed": step 3 is reached only after the sweep has
    stripped or refused the live file, so the sentence is true there (GLM M-3's softer wording not taken).
  - MiMo F-2, GLM M-5: zeroing of KEK_slot, the unsealed key and K_v in a `finally` over steps 11-15, pinned by
    `AfterSecretReleased` and the seal's own observer (Z).
  - MiMo F-3 (public key length, P2h), F-4 (the notice says the sweep is done first), F-6 (`BackupConfig` refuses when
    `Strip` throws, P3t), F-7 (every `config.json*` name, P3s), F-8 (inventory rows 1-2 in Task 4), F-9 (staging docs
    as a delta), and the one-clock-read-per-run rule (C1 with an advancing clock).
  - GLM M-1 (whole-tree scan and K_v in P1), M-2 (decoded names, P3i), M-4 (no backup before a sweep write), M-6 (format
    rule in docs), M-7 (kept links, linked `enrol/`; E14, E15), M-8 (the loop also at `slot request`; E16), M-10 (the
    listed break-it-once gaps), M-11 (the sweep's signature and seams), M-12 (`init` and `slot enrol` sweep after their
    argument and terminal checks), M-13 (step 5 decodes itself), M-14 (with F-6); the citation slips; the two tests
    added to the checked list; FIFO through the existing `mkfifo` import.
  - GLM M-9: out of scope, its own issue.
  - Not taken: MiMo F-5 (comments): the default `ReadCommentHandling` is already `Disallow`; checked on the .NET 11 SDK
    (line and block comments and a trailing comma throw `JsonException`), so V12 holds as written; a break-it-once now
    pins it.
- r5 (2026-12-05), GLM r4 and MiMo r4:
  - MiMo I-1, GLM m2: a live `config.json` that changes during the sweep now refuses (`LegacyKeyChangedText`), so
    `LegacyPendingText` is only reached when the key is gone; P3o.
  - GLM I-1: verified at 1d59eab (`VaultCommand.Move.cs:58`, `:66`, `:151`; `RecordMigration.cs:66`, `:233`): every
    `BackupConfig` caller loads first, so `Strip` throws there only in a race. P3t is now a store-level row; D5 says so.
  - GLM I-2: P3e and P3f assert the notice; P3u pins every call site (and `slot stage`'s absence); the wrong
    break-it-once parentheticals are corrected.
  - GLM m1 (one definition of the file set, in D5), m3/MiMo M-4 (UTF-32 probes), m4/MiMo M-9 (the clock sentence
    narrowed), m5/MiMo M-10 (step 5's break-it-once), m6/MiMo M-2 (Z per call, P2g's row), m7/MiMo M-3 second half
    (request-time zeroing in a `finally`, Z rows), m8 (Windows link skips, commands named, private helpers), m9/MiMo
    M-11 (`init`'s two points), m10 (E16 over all request paths; docs), m11 (seams for copies), m12 (body hygiene).
  - MiMo M-1 (sweep before the clock check, stated once), M-5 (best effort stated), M-6/M-7 (names starting with
    `config`, case-insensitive, sync conflict copies; hard links in the notice and docs), M-8 (exact reasons), M-12
    (merge without write access: docs), MiMo nit `:618-635`.
  - GLM R-1 (docs), R-3 (delete advice in the expired, legacy-approve and unseal texts), R-4 (docs).
  - MiMo M-3 first half (the ephemeral key): zeroed unpinned; pinning it would change an existing assertion, so it is a
    question for the owner.
- r6 (2026-12-05): owner decision 5 folded in: `RecoverySlotWrap.Wrap`'s ephemeral private key is released through the
  observer (D3, with its break-it-once), the count change in `WrapAndUnwrap_ZeroTheSharedSecretAndTheKek` is the fourth
  sanctioned assertion change, and the questions section is removed.
- r7 (2026-12-05), MiMo r5 and GLM r5 (GLM: ready):
  - MiMo I-1: the live file is excluded from the copy set by its exact ordinal name, so a Linux `Config.json` is a copy;
    P3s gains it; the notice names the set as "names that don't start with config".
  - MiMo M-1 / GLM M1: D5's race argument names both guards (load first, or sweep first) and every caller.
  - MiMo M-2 (the link parenthetical), M-3/M-4 and GLM M7 (request zeroing stated once, from the keypair's generation;
    Z names its three buffers; two new throwing rows), M-5 (docs in user terms), M-6 and GLM M8/M9 (citations,
    `Config.Created`, the observer comments), M-7 (`slot enrol`'s capability probe), M-8 (a re-read already stripped
    is not a refusal; P3o's third case), and the nits (count wording, P3l order, the from-the-future texts, the
    vault-password file in `ApproveNotDeletedText`).
  - GLM M2 (P3l only), M3 (0500 config folder, Unix only, instead of a seam that doesn't exist), M4 (copies swept
    without a live file), M5/M6 (P3s split for case-insensitive volumes; folders skipped silently), M10 (both merge
    texts in the docs), M11 (a new exception-path test, no assertion change), M12 (the follow-up issue's list).
