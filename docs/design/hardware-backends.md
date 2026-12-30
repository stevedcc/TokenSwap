# Hardware backends

tswap protects its vault with a hardware root of trust. Historically that was always a
pair of YubiKeys; the code is now shaped so TPM (Windows/Linux) and the Apple Secure
Enclave (macOS) can be added as siblings without touching command logic or the on-disk
format of existing vaults.

## The seam

```
TswapCore/Vault/
├── IHardwareKeyService.cs      the seam: recover the vault master key for this machine
├── YubiKeyHardwareService.cs   YubiKey backend for plain vaults and legacy pair slots (challenge-response + 1-of-2 XOR)
├── IYubiKeyService.cs          low-level ykman driver (YubiKey-specific, unchanged)
└── VaultUnlocker.cs            picks a backend from Config.Backend and delegates
```

`IHardwareKeyService` deliberately abstracts **"recover the key,"** not "run a
challenge-response":

```csharp
public interface IHardwareKeyService
{
    HardwareBackend Backend { get; }                 // which Config.Backend value it handles
    bool IsSimulated { get; }                         // test mode
    byte[] Unlock(Config config, Func<IReadOnlyList<int>, int> chooseSerial);
}
```

This matters because the backends do **not** share a primitive:

| Backend | Recovery primitive | Notes |
|---|---|---|
| YubiKey | HMAC-SHA1 challenge-response. Keyring slot: HKDF-SHA256 over one key's response (one key per slot, brief T4). Plain vault and legacy pair slot: XOR-reconstruct + PBKDF2 | Removable tokens. Keyring vault: each key is its own slot. Plain vault: two keys, either unlocks |
| YubiKey FIDO2 (v0.3.0) | hmac-secret output (PRF) of a non-discoverable FIDO2 credential, under user verification (PIN) and a touch; HKDF-SHA256 into the slot key | One credential per slot, rp id `tswap.crawford.dev`. Linux/macOS: Yubico's .NET SDK; Windows: `webauthn.dll`. See [YubiKey FIDO2 slots](#yubikey-fido2-slots-v030-issue-193) |
| TPM 2.0 | seal/unseal (Linux) or RSA-OAEP wrap/unwrap (Windows) a machine-bound key | Linux: `tpm2-tools` shellout, verified on a physical Intel PTT (#155). Windows: CNG Platform Crypto Provider, verified on a Parallels virtual TPM; also run on a physical TPM (Dell XPS 17 9710) during development, not recorded; a v0.1.0 re-check is open (#156) |
| Secure Enclave | ECIES wrap/unwrap against a non-extractable P-256 key | **Cannot** do HMAC or export key bytes; presence via the key's access control, chosen at enrolment (`--with-touch` / `--no-touch`, brief T11) and fixed in the key |

A rename of the old `IYubiKeyService` would have kept `Challenge(serial, string)` and
`ListSerials()` — operations the Secure Enclave literally cannot implement. So the low-level
`IYubiKeyService` stays as the YubiKey *driver*, and `IHardwareKeyService` is the new seam
one level up that each backend implements in its own terms.

<a id="the-enrollment-seam-issue-151"></a>

### The enrolment seam (issue #151)

Unlock and enrolment are two seams. Enrolment is a sibling interface,
`IHardwareEnrolmentService` (`TswapCore/Vault/IHardwareEnrolmentService.cs`):

```csharp
public sealed record HardwareEnrolment(byte[] KekSlot, byte[] HwBlob);

public interface IHardwareEnrolmentService
{
    HardwareBackend Backend { get; }
    bool IsSimulated { get; }
    HardwareEnrolment Enrol();   // random KEK_slot + this backend's blob that recovers it
}
```

**Decision (brief T2, option (b) of #151).** The Secure Enclave, Linux TPM and Windows TPM
services implement it, and so does the simulated test backend. Each one generates `KEK_slot`
randomly inside `Enrol`, wraps or seals it, and returns the key with its own blob. It never
builds a `Config`: the caller decides where the blob is stored. **YubiKey does not implement
it**: a YubiKey cannot wrap caller-supplied bytes, it *derives* `KEK_slot` from a challenge, so
the CLI derives it (since brief T4, `TswapCli/YubiKeySlotEnrolment.cs`, from one key per slot;
see "YubiKey keyring slots" below) and passes it in. Why a sibling
interface rather than an `Enrol` method on `IHardwareKeyService` (option (a)):
`IHardwareKeyService` stays a pure unlock seam (a backend can be unlock-only), and no console
I/O moves behind an interface, which option (a) would have forced for YubiKey.

### The simulated backend (issue #153)

`SimulatedHardwareService` (`TswapCore/Vault/`, next to `TestKeyYubiKeyService`) implements
both seams for a TPM or Secure Enclave vault without hardware: `Enrol` AES-GCM-wraps a random
`KEK_slot` under a 32-byte "machine" key, and `Unlock` reads the blob from where the real
backend would and unwraps it. A blob from one simulated machine fails on another with a
`TswapException`, as a sealed blob fails on a different TPM. It is selected only in test mode:
`TswapCli/HardwareServices.cs` reads `TSWAP_TEST_KEY` in Debug builds only (in Release
`ReadTestKey` always returns null, which `ReleaseBuildGateTests` checks against a real Release
build), and only a non-null test key selects the simulated TPM and Secure Enclave, keyed by
that test key. It proves the keyring and enrolment plumbing, never the hardware
root-of-trust property; the trait-gated hardware suites stay as they are.

### TPM and Secure Enclave vaults are keyring vaults (brief T2, decisions 2 and 4)

**A keyring vault is all `--tpm` and `--secure-enclave` make** (`--keyring`, once accepted beside
them, is gone since v0.2.0). `tswap init --tpm` makes a keyring vault with a Machine slot, whose `KEK_slot` the TPM
protects, plus a Recovery slot; `--no-recovery` drops the Recovery slot, as on YubiKey. No flag
creates the old single-slot form any more. `--tpm` and `--secure-enclave` stay mutually
exclusive (with `--yubikey` too; the guided plain `init` is how several are set up in one run),
and `init` rejects any argument that is not one of its known flags (#177).

**Existing single-slot TPM/Secure Enclave vaults** (no `Keyring`, the vault key itself in
`TpmSealedKey`/`SecureEnclaveWrappedKey`) keep unlocking unchanged: `VaultUnlocker` is untouched
and a config without a keyring still uses the recovered 32 bytes as the vault key. **There is no
automatic migration**: re-create the vault with `tswap init --tpm` (or `--secure-enclave`) and
re-add your secrets. The population is the maintainer's own machines.

### YubiKey keyring slots: one key per slot (brief T4, issue #184)

Decisions made in brief T4 (the design reasoning is in `MULTI_MACHINE_KEYING.md` §YubiKey slots):

1. **A YubiKey keyring slot is one key.** `KEK_slot = HKDF-SHA256(ikm: that key's HMAC-SHA1
   response to the slot's challenge, salt: the slot's salt, info: "tswap/yubikey-slot/v1" ||
   slotId)`, 32 bytes (`TswapCore/Keyring/YubiKeySlotKek.cs`). Challenge and salt are 32 random
   bytes each, per slot, from the CSPRNG. HKDF rather than PBKDF2 because the response is a
   uniformly random 160-bit MAC; stretching adds nothing. The response bytes are zeroed after
   use. At enrolment the key is challenged twice and the responses compared in constant time;
   a key that answers differently is refused before anything is written. The key is challenged
   through the unchanged `IYubiKeyService.Challenge(serial, string)`
   with the challenge's 64 hex characters, the same 64-byte shape a pair vault's
   `UnlockChallenge` has always had.
2. **The slot's parameters live in its v3 hardware blob**, a `YubiKeySlotBlob`
   (`TswapCore/Keyring/YubiKeySlotBlob.cs`), with no keyring format change: 74 bytes,
   `"TSYK" || version 1 || serial (int32 LE) || challenge (32) || salt (32) || touch policy (1)`.
   Decoding is strict (wrong magic, unknown version, wrong length, trailing bytes, unknown
   touch policy: `TswapException`). The magic tells it apart from a TPM or Secure Enclave blob.
3. **Unlock** (`VaultUnlocker`): first the vault's own backend, unchanged (TPM, Secure Enclave,
   or a legacy pair slot). If that throws (backend not in this build, another machine's TPM, no
   enrolled pair key plugged in) or the vault's own slot is itself a one-key slot, every slot
   with a YubiKey blob whose serial is plugged in is tried; `chooseSerial` picks the key when
   several match, and the first slot that authenticates wins. Such a slot works on any machine
   with the vault files and that key, without `KeyringSlotId`. With no key plugged in the error
   says "No plugged-in YubiKey matches a slot of this vault" and lists the slot serials. A slot
   whose blob fails to decode is skipped, and named in the error only if nothing else unlocks.
4. **`init --yubikey`** (until v0.2.0 `init --keyring`) enrols one plugged-in key (the serial prompt when several are plugged
   in): one YubiKey machine slot plus the recovery slot unless `--no-recovery`;
   `YubiKeySerials = []`, `RedundancyXor = ""`, no `UnlockChallenge`/`MasterKeySalt` (the
   convention for non-pair vaults); `Backend` stays YubiKey (null). The XOR vault can no longer be created. No command makes new pair enrolments.
5. **`slot add --yubikey`** (sudo) unlocks this machine's vault by any slot, enrols a plugged-in
   key that has no slot yet (it refuses a key that has one, including a legacy pair slot's
   keys; a version 2 keyring is refused first, before sudo and any unlock), appends the new slot (its own slot id and X25519 keypair) to this machine's keyring,
   backs up `config.json` first and prints the slot's fingerprint. This is how a TPM vault on
   the router gets the owner's keys: plug each key into the router and run it.
6. **`slot request`** enrols one key and its request file (format version 3 since brief T74, with
   `CreatedAt` and `ValidForSeconds`) carries the slot's blob; `slot approve` copies it into the approve
   file (format version 3, with its own `CreatedAt` and `ValidForSeconds`), and `slot accept`
   checks it against its own pending copy (`Config.PendingSlotHwBlob`), re-derives `KEK_slot`
   from the key and writes the blob into the new slot. A version 1 request (an older tswap's
   pair request) is refused with an actionable message. `slot approve` does not change the
   approver's own keyring; since brief T5 the approver adds the finished slot with `slot merge`
   (below).
7. **Existing vaults keep working, byte for byte.** A YubiKey machine slot **without** a YubiKey
   blob is a **legacy pair slot**: its `KEK_slot` still comes from the two-key XOR share and the
   per-machine fields (`YubiKeySerials`, `RedundancyXor`, `UnlockChallenge`, `MasterKeySalt`)
   through the unchanged `YubiKeyHardwareService`. Pair keyring vaults (versions 2 and 3) and
   plain XOR vaults unlock as before (fixtures: `KeyringV2FixtureTests`,
   `KeyringV3PairFixtureTests`). A **version 2** keyring cannot take a one-key slot (it has no
   `hwBlob` column and its slots' AEAD binds version 2), so `slot add --yubikey` and `slot
   approve` refuse it with what to do instead; it keeps working with its existing slots.

`slots` describes a one-key slot by its own key ("YubiKey 12345678, touch required"), whatever
the vault's backend.

### Several keys plugged in, and the touch posture (brief T7, issues #198 and #185)

Which key unlocks when several are plugged in (`YubiKeySelection`, used by `VaultUnlocker` and `YubiKeyHardwareService`) moved to [setup.md](../setup.md#several-yubikeys-plugged-in).

What the user sees of the touch posture (`Config.AcknowledgedTouch`, `tswap slots --ack`) moved to [security-model.md](../security-model.md#yubikey-touch-or-no-touch).

**The touch posture** in a slot's blob (the last byte, above) is recorded at enrolment from
whether the key asked for a touch during the enrolment challenge:
`IYubiKeyService.ChallengeReportingTouch`. `ykman otp calculate` prints "Touch your YubiKey..."
on stderr exactly when the key reports that it waits for one (the OTP HID keepalive status
"user presence needed"); a key without touch answers at once with nothing on stderr. **Checked
against the yubikey-manager 5.9.2 source** (`ykman/_cli/otp.py` `calculate`, which calls
`prompt_for_touch` in `ykman/_cli/util.py`; `yubikit/core/otp.py` signals it on
`RESP_TIMEOUT_WAIT_FLAG`). `ykman otp info` can't read a slot's touch setting, so slots enrolled
before this stay "unknown". Over USB only (tswap's only transport for `calculate`).

### YubiKey FIDO2 slots (v0.3.0, issue #193)

The design and the owner's decisions are in
[the FIDO2 slot design](../superpowers/specs/2026-11-06-fido2-slot-design.md); what a user sees is
in [setup.md, FIDO2 slots](../setup.md#fido2-slots). This section records the format and the seam.

**The blob.** A FIDO2 slot is a machine slot whose hardware blob is a `Fido2SlotBlob`
(`TswapCore/Keyring/Fido2SlotBlob.cs`) under the YubiKey magic with **version 3**, so v0.2.x reads
it as "needs a newer tswap" (`YubiKeySlotBlob.Parse` refuses any version above 2) and never
misreads it; `init --fido2` writes `Backend = YubiKey` for the same reason. Integers are
little-endian:

| Field | Bytes | Notes |
|---|---|---|
| magic `TSYK` | 4 | shared with `YubiKeySlotBlob` (versions 1 and 2) |
| version | 1 | 3 |
| flags | 1 | bit 0: the slot needs the vault password; always present, so `0x00` is a valid password-free slot; other bits: needs a newer tswap |
| PRF version | 1 | 1 (the transform below); 0 is corrupt, above 1 needs a newer tswap |
| serial | 4 | int32, 0 = unknown (Windows, or a key that reports none); never negative |
| AAGUID | 16 | the key's model id from the attestation, RFC 4122 byte order (`Guid.ToByteArray(bigEndian: true)`) |
| PRF input | 32 | random per slot (CSPRNG) |
| rp id length | 1 | 18 |
| rp id | n | UTF-8 `tswap.crawford.dev`; any other value is corrupt |
| credential id length | 2 | uint16, 16 to 1023 |
| credential id | n | as the key returned it |

So a blob is 80 bytes plus the credential id. Decoding is strict: truncation, trailing bytes, an
out-of-range length or a negative serial is `Malformed FIDO2 slot blob: .... Restore config.json
from backup.`; unknown flags or a newer PRF version is `needs a newer tswap (FIDO2 slot flags 0xNN)`
(or `PRF version N`). `YubiKeySlotKinds.Classify` routes a `TSYK` blob by version (1-2 OTP, 3
FIDO2, above 3 needs a newer tswap, 0 corrupt), and every reader of YubiKey slot blobs goes through
it. Layout pin: `Fido2SlotBlobTests.Fido2Blob_LayoutIsPinned`; the v0.2.0 parser pin:
`Fido2Blob_V020ParserSaysNeedsNewer`.

**The salt and the KEK.** The key is sent the WebAuthn PRF transform of the slot's PRF input,
`salt = SHA-256(UTF-8("WebAuthn PRF") || 0x00 || input)` (`Fido2Prf.Salt`, pinned by the spike's
vector). tswap applies it on every OS: on Linux and macOS it sends the salt through the SDK; on
Windows it hands the salt to `webauthn.dll` raw, with `WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG`
set, so the key gets the same salt on every OS (`SdkAndWindowsPaths_SendTheKeyTheSameSalt`). Not
`webauthn.dll`'s own conversion: webauthn.h gained that default and the raw-salt flag together
(Feb 2022) while the API version stayed 4, so an earlier API-4 `webauthn.dll` may pass a salt raw,
which would give a wrong KEK without an error; with the flag and tswap's own hash, both generations
send the same salt (a DLL that rejected the flag would fail loudly). The key's 32-byte hmac-secret output (with user verification;
a key keeps separate outputs with and without it) becomes the slot key:

```
KEK_slot = HKDF-SHA256(ikm  = output(32),
                       salt = PRF input(32),
                       info = "tswap/fido2-slot/v1" || slotId,      output length 32)

password slot:
KEK_slot = HKDF-SHA256(ikm  = output(32) || stretched vault password(32),
                       salt = PRF input(32),
                       info = "tswap/fido2-slot/v2" || slotId,      output length 32)
```

(`TswapCore/Keyring/Fido2SlotKek.cs`.) HKDF, not PBKDF2, as for `YubiKeySlotKek`: the output is a
uniformly random MAC under a secret that never leaves the key. The output, the concatenated input
and the KEK are zeroed after use. At enrolment the output comes from an assertion of the
just-made credential (a second PIN and touch), never from make-credential, so the KEK is derived
exactly as at unlock (`SlotAddFido2_KekIsDerivedFromOpenOutput`).

**The credential.** Relying-party id `tswap.crawford.dev` (owner decision: a domain the owner holds,
so a later phone app can be associated with it), non-discoverable (`rk = false`: nothing stored on
the key), user verification required, hmac-secret on, a small user entity (16 random bytes as the
user id, name `tswap`, no display name). Every make-credential carries the vault's FIDO2 credential
ids as its exclude list, so a key that already holds one of them refuses (on Windows the only
duplicate check; on Linux and macOS a silent probe refuses earlier). Since brief T19 a key of any
brand is accepted (the AAGUID is kept for naming: `YubicoAaguids` names Yubico's models); on
Windows enrolment asks for direct attestation, because under "none" `webauthn.dll` zeroes the
AAGUID, and an all-zero AAGUID is still refused there (`Fido2Failure.UnknownKey`).

**The seam.** `IFido2Service` (`TswapCore/Vault/Fido2/`) is what commands and the unlocker use:
list the keys (every brand), enrol, open, locate a slot's key silently, set a first PIN. `Fido2Service`
implements it over the device seam `IFido2Keys`, maps every device failure to a `Fido2Exception`
with a text from `Fido2Texts` (every FIDO2 message is there), and asks for a PIN only through the
caller's `Fido2Pin` delegate, at most once per operation, so it never retries a wrong PIN. The
device implementations:

- `SdkFido2Keys` (Linux, macOS): Yubico's .NET SDK 1.18.1. It sends raw `MakeCredential` and
  `GetAssertion` commands under a PIN token from `TryVerifyPin` (permissions get-assertion or
  make-credential, for the rp id) rather than the SDK's high-level `Fido2Session` calls, which hide
  CTAP statuses such as an excluded credential. The silent probe is an assertion with user presence
  off, no PIN token and no extension: no PIN and no touch. CTAPHID error frames (busy,
  timeout) are read from the raw answer, since the SDK reports them as success. A plugged-in key
  that can't be read is left out of the listing, said on stderr with its problem (the listing fails
  only when no key could be read); the probe's first holder wins over another key's failure.
- `Libfido2Fido2Keys` (Linux, macOS; brief T19): every other brand, through libfido2 loaded at run
  time (`TswapCore/Vault/Fido2/Libfido2/`). `Libfido2Native` binds Appendix A's 57 functions as
  function pointers (`delegate* unmanaged[Cdecl]`, no `DllImport`) from the one handle
  `Libfido2Loader` loaded; unprivileged it takes the first libfido2 found (next to the binary, then
  the soname on Linux or Homebrew, `/usr/local/lib`, MacPorts on macOS), under sudo only a root-owned
  one from an allow-list, with no `LD_*`/`DYLD_*` variable set
  ([security-model.md](../security-model.md#libfido2-under-sudo-root-owned-only)). It skips Yubico
  devices (USB vendor `0x1050`), sends the same CTAP2 parameters as the SDK path (rp id, user,
  ES256, `rk` off, hmac-secret, the same salt: `FidoOpt.False`, never 0, where an option is off), so
  a slot made by one backend opens on the other, and maps `FIDO_ERR_*` codes to `Fido2Failure`s with
  the constant's name as the detail. A key's `Product` name comes from its USB strings, sanitised
  (control characters dropped, at most 64 characters).
- `CompositeFido2Keys` (Linux, macOS): both of the above at once; key refs carry their backend
  (`sdk:`, `libfido2:`), and libfido2 loads on the first listing or probe. Its status
  (`IFido2Keys.OtherBrands`) gives the "needs libfido2" texts when it is missing.
- `WebAuthnFido2Keys` (Windows): `webauthn.dll`, API version 4 or later; it talks to every brand. One assertion carries every
  FIDO2 credential of the vault in its allow list, each with its own salt
  (`pCredWithHmacSecretSaltList`, `Fido2Prf.Salt` of its PRF input, passed raw); the credential
  that answers picks the slot. Transports USB and NFC (NFC untested). Windows' dialog asks for the
  PIN, so the `Fido2Pin` delegate is never called there; it is still required, as the no-terminal
  gate. HRESULTs are mapped by a table
  (`NTE_EXISTS`: the key already has a slot; `NTE_NOT_FOUND` at an assertion: the key picked holds
  none of the credentials; cancel and timeout; anything else is reported with its HRESULT). Under
  `-v` every failed HRESULT is printed too, on stderr: `Windows HRESULT 0x........ (NAME)`.
  Each answer is read only as far as its struct version goes; refused: a resident credential, one
  not shown to have hmac-secret (the extension output's BOOL; without one, `bPrfEnabled` from
  attestation version 5), an hmac-secret output that isn't 32 bytes, and an assertion by a
  credential that wasn't asked for. `webauthn.dll` is loaded from System32 only.
- `FakeFido2Keys` (tests): credentials, PIN state and retries, and different outputs with and
  without user verification, so every path is tested without hardware.

`CliHost` builds one service per process (none in test mode) and hands it to the unlocker and to
`CommandContext.Fido2`. The PIN comes from `Fido2PinPrompt` over `CommandContext.Terminal`
(`ControllingTerminal`: `/dev/tty` with echo off on Linux and macOS, restored on SIGINT, SIGTERM,
SIGQUIT and SIGHUP, which still end the process; SIGTSTP is not intercepted, so Ctrl+Z really stops
it, and SIGCONT turns the echo off again; a failed echo switch is a cancel. On Windows only the
console check, it never reads). No terminal: no delegate,
and the service refuses before any key call. Since 0.3.3 the PIN typed there (Linux, macOS) is sent in NFC, as CTAP 2.1 §6.5.1
requires (`Fido2PinPrompt.NormalisePin`; bytes that aren't UTF-8 are sent as they are), a new PIN's
minimum counts characters, and a PIN ending in a NUL byte is refused before anything is sent (§6.5.1: a
PIN must not end in 0x00). There is no second try with the typed bytes after the key refuses a PIN.

**Unlock: pass 4.** `VaultUnlocker.Unlock` tries FIDO2 slots last, after pass 1 (password-free
slots), pass 2 (the agent) and pass 3 (the vault-password prompt for other password slots). A vault
that can only be opened here through FIDO2 slots skips the vault-password prompt; when the vault has
a password slot, a running agent is asked first, so its answer saves the PIN and touch. On
Linux and macOS it locates each slot's key silently, asks for the PIN only for a key that holds
the credential, and opens one slot per run; on Windows it runs one ceremony over the remaining
slots. A FIDO2 password slot reuses the password typed in this run, or asks for it before the PIN;
when a TPM or Secure Enclave password slot refused that password in pass 3, the FIDO2 password
slots are left out. `UnlockWithPasswordSlots` (`agent start`, `broker unlock`) never sees FIDO2
slots, and `broker serve` refuses a FIDO2 own slot.

### A TPM or Secure Enclave machine joins a fleet (brief T5, issue #152)

`slot request --tpm` and `slot request --secure-enclave` enrol the joining machine's own hardware
through the enrolment seam, exactly as `init --tpm` / `--secure-enclave` do:
`HardwareServices.Enrolment(backend, testKey, requirePresence).Enrol()` returns a random `KEK_slot` and the
backend's blob. `KEK_slot` seals the pending slot's private key (brief T74, `Config.PendingSlotSealedKey`) and is
then zeroed; the blob is kept as the pending slot's blob
(`Config.PendingSlotHwBlob`) with `Config.Backend` set, and travels in the request file next to
an optional `Backend` field (`"tpm"` / `"secure-enclave"`; omitted for a YubiKey request, which is
byte for byte the request format of its version, now version 3 with `CreatedAt` and `ValidForSeconds`). With no flag the request is the one-YubiKey request above;
the two flags are mutually exclusive.

- **Validation.** A request or approve file that names TPM or Secure Enclave must carry a blob of
  1 to `MaxHwBlobSize` bytes that is not a `YubiKeySlotBlob`; one that names none (YubiKey) must
  carry a strictly decoded `YubiKeySlotBlob`. `slot approve` names the requester's backend and
  passes blob and backend on (`NewSlotBackend`).
- **Accept.** `slot accept` checks the approve file's backend and blob against its pending copy,
  then recovers `KEK_slot` through `VaultUnlocker.UnlockHardware`: `HardwareBlobLocator` reads
  `PendingSlotHwBlob` for a pending config (no keyring yet), so each backend's unchanged `Unlock`
  unseals or unwraps it. `VaultUnlocker.Unlock` still refuses a pending config before that, so
  the pending blob never opens a vault. Accept writes the receipt that `slot merge` takes back to
  the approver (see `MULTI_MACHINE_KEYING.md` §Fleet enrolment).
- **One config per machine.** Each machine keeps its own config (its own `KeyringSlotId`); `slot
  merge` brings the keyrings together. `VaultUnlocker` opens a TPM / Secure Enclave slot only as
  the config's own slot and never offers another machine's blob to local hardware (security
  review: a planted Secure Enclave slot could unlock with an attacker-known `K_v`, and foreign
  tries cost TPM dictionary-attack exposure, latency or Touch ID prompts). When the own TPM /
  Secure Enclave slot fails, the error adds `VaultUnlocker.ForeignHardwareSlotHint`: the slot
  belongs to another machine or its hardware is unavailable; use this machine's own config and
  `slot merge`, or a YubiKey slot or the recovery key. YubiKey slots stay portable (T4).
- **Known gap (brief T11): the posture of a requesting Secure Enclave slot is invisible to the
  approver.** `slot request --secure-enclave --no-touch` records `RequiresTouch = false` in the
  requesting Mac's own config, but the request file is unchanged (no posture field), so
  `slot approve` can neither verify nor show it; `slot request --no-touch` says so in its output.
  A tswap older than T11 hard-codes "presence required" for every Secure Enclave slot, so on such a
  binary `tswap slots` shows a no-touch slot as presence-gated (display only; the key enforces the
  truth and unlock is unaffected).
  (A posture field would only be the requester's claim anyway: the key's policy can't be read back
  from its blob.)
- **Recovery.** `recover --tpm` / `--secure-enclave` enrol the same way after the recovery key
  opened the vault, and make the new slot this machine's own (`Backend`, `KeyringSlotId`).

## Config discriminator

`Config` carries an optional backend tag:

```csharp
HardwareBackend? Backend   // null == YubiKey; omitted from config.json when null
```

- **Backward compatible:** a vault created before this field existed has no `Backend` key,
  loads as `null`, and `VaultUnlocker` treats `null` as YubiKey. Existing `config.json`
  files are byte-for-byte unchanged (the field is `JsonIgnore`d when null).
- **Additive:** each backend adds only the config fields it needs, and only writes them for
  its own vaults. Never repurpose or reorder existing YubiKey fields.

## Secure Enclave: implemented, runs unsigned, verified on real hardware

`TswapCore/Vault/SecureEnclaveHardwareService.cs` implements `IHardwareKeyService`, backed by
`TswapCore/Vault/Interop/AppleSecureEnclaveInterop.cs`, which P/Invokes into a small native Swift
shim (`TswapCore/Vault/Interop/swift/TswapSecureEnclave.swift`, compiled to `libtswapse.dylib` by
an MSBuild target in `TswapCore.csproj`, macOS-only). `Wrap` creates a new Secure Enclave key pair
and ECIES-wraps the vault key to it (ephemeral P-256 key agreement + HKDF-SHA256 + AES-GCM, all
via CryptoKit); `Unwrap` reconstitutes the key and decrypts — for a key made with `--with-touch`
this is the call that triggers Touch ID / the password prompt. The blob is self-contained: the Secure Enclave key's own `dataRepresentation`
plus the ciphertext package. In a keyring vault (what `tswap init --secure-enclave` makes) it is
the machine slot's `hwBlob` and wraps that slot's `KEK_slot`; in a single-slot vault made before
keyring vaults it is `Config.SecureEnclaveWrappedKey` and wraps the vault key. Built only by
`HardwareServices.SecureEnclave` (`TswapCli/HardwareServices.cs`) behind `OperatingSystem.IsMacOS()`,
always wrapped for sudo (next section). `TswapTests/SecureEnclaveHardwareServiceTests.cs`
holds the trait-gated tests (`Category=SecureEnclave`, run with `./runtests.sh --secure-enclave`
on a Mac) — they now pass via plain `dotnet test`, no publishing or signing required.

### Under sudo: used as the vault folder's owner, not root (brief T12, issue #157)

What a user sees and does under sudo (who Touch ID asks, the cases that can't use a `--with-touch` slot, re-running `recover`, and the two conclusions: less privilege than root, not more; the TPM and YubiKeys still run as root under sudo) moved to [security-model.md](../security-model.md#under-sudo-the-secure-enclave-asks-you-not-root).

macOS asks Touch ID or the password of the process's effective user. Under sudo that was root, so
a `--with-touch` slot showed *"tswap needs to authenticate to continue — Enter the password for the
user System Administrator"*, which nobody can answer, and the unlock failed: that dialog under sudo
was this bug. Now every Secure Enclave call (the unlock, and creating the key in `init`, `slot
request` and `recover`) runs as the **owner of the vault's config folder**, normally the logged-in
user, so macOS asks them. It is the identity T5 already does all of the vault's file work as
(`OwnerScopedHardwareService` → `DirectoryOwnerMatcher.AsOwner` on `config.json`: `seteuid`, restored
after). A switch that fails is a hard stop: the command fails with T5's error as it is
(`OwnerSwitchException`), nothing runs as root, and no other slot (a one-key YubiKey slot) is tried;
the same holds when the folder's owner can't be read there. `VaultUnlocker` treats that error this
way for every backend, so a TPM vault would stop the same way on a failed owner switch (the switch
code is shared), though the TPM's own hardware call never switches.
`SecureEnclaveOwnerScopeTests` covers this with the simulated Secure Enclave and a fake identity
switch; `SecureEnclaveFactoryScanTests` fails if a Secure Enclave service is built anywhere else.

### Status: PoC-grade, not yet production-hardened

Functionally verified end-to-end (`tswap init --secure-enclave` → `add`/`get`/`list`/`names`,
plus the presence-cancellation failure path — see `TswapSecureEnclave.swift`'s header comment),
but three things are still open before this should be trusted as a primary vault backend:

- **Only tested on Apple Silicon** (M4 Pro, macOS 26 and 27.2). The Intel-Mac T2 Secure Enclave path is
  untested — CryptoKit's `SecureEnclave` API availability/behaviour there is unverified.
- **No independent cryptographic review.** The ephemeral-ECDH + HKDF-SHA256 + AES-GCM
  construction in `TswapSecureEnclave.swift` is a hand-rolled ECIES equivalent; it's been
  verified for correctness (round-trips, fails cleanly on denial), not reviewed by anyone with
  cryptography expertise for subtler issues.
- **The wrapped-key blob is versioned by the keyring (issue #154).** In a keyring vault the
  blob (length-prefixed `dataRepresentation` + ECIES package, see `AppleSecureEnclaveInterop.cs`)
  is the machine slot's `hwBlob`, so the keyring's `formatVersion` (3), which every slot's AEAD
  binds, versions it: a future packing change is a new keyring version that older builds reject
  with a clear "created by a newer tswap" error. The legacy single-slot field
  `Config.SecureEnclaveWrappedKey` is unversioned; vaults that use it still unlock but are not
  migrated (re-create with `tswap init --secure-enclave` and re-add your secrets).
- `tswap init --secure-enclave` makes a keyring vault (machine slot + recovery slot), the same
  enrolment shape as the other backends; see "TPM and Secure Enclave vaults are keyring vaults".

### Touch or no touch: an explicit choice (brief T11)

Every command that creates a Secure Enclave key (`init`, `slot request`, `recover`) needs exactly
one of `--with-touch` or `--no-touch` next to `--secure-enclave`, in any order; neither, both,
either twice, or either without `--secure-enclave` is a usage error raised before anything is read,
prompted for or written. No config setting, environment variable or prompt chooses it. Below the
CLI every parameter defaults to presence required
(`HardwareServices.Enrolment(..., requirePresence = true)`, `SecureEnclaveHardwareService(bool
requirePresence = true)`), and any other backend with `requirePresence: false` throws.

- `--with-touch`: the key is created with `[.privateKeyUsage, .userPresence]`; every unwrap
  prompts for Touch ID or the login password (as every Secure Enclave key did before T11).
- `--no-touch`: `[.privateKeyUsage]` only. The key still never leaves the Secure Enclave and is
  still bound to this Mac. What it gives up, as the warning on stderr says: (a) this Mac's slot
  unlocks the vault without Touch ID or a password; (b) anything that can run code on this Mac and
  read this vault's config, from any account, including root, can unlock the vault without the
  owner noticing: the key carries no user binding, and the config file's permissions are what keep
  other accounts out; (c) the slot can't be changed or removed later: tswap has no slot removal and
  all slots wrap the same vault key, so the only way to drop it is a new vault and moving the
  secrets over. Prior art: `age-plugin-se --access-control none`.
- **The policy lives in the key.** A CryptoKit key's access control is fixed when it is created and
  can't be read back, so `Config.RequiresTouch` (`false` for a `--no-touch` slot, `true` otherwise)
  is the only record of it. It only changes what tswap says (the completion summary, `tswap
  slots`, whether a prompt is promised), never what the Secure Enclave enforces. Existing configs
  (`true`) are unchanged.
- **Lock behaviour.** What `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` means for a no-touch key
  with the screen locked, over ssh, after a reboot before login, or with "require password after
  sleep": see the recorded check below. Nothing here asserts it.
- **No recurring banner** for a no-touch Secure Enclave slot (`SecurityWarnings.Current` lists
  YubiKey slots only: their posture is set outside tswap; this one is chosen with the flag).
- **`tswap` and `libtswapse.dylib` ship together.** Enrolment calls `tswap_se_wrap_v2(...,
  requirePresence: Int32)` (1 presence, 0 none, anything else `-4` and no key); `tswap_se_wrap` is
  kept unchanged for an older binary. A newer `tswap` beside an older dylib gets
  `EntryPointNotFoundException`, reported as "update libtswapse.dylib together with tswap", never
  a silent key. Only the file beside the binary is loaded; the embedded copy is what `tswap
  installscript` writes out. Each native return code has its own message
  (`SecureEnclaveReturnCodes`).
- **Tests.** The simulated Secure Enclave writes the choice into its (test-only) blob as one flag
  byte, so CLI tests read what reached the backend (`SecureEnclaveTouchChoiceTests`).
  `SecureEnclaveShimSourceTests` pins the Swift C ABI on every OS. `SecureEnclaveNoTouchRoundTripTests`
  (not in the manual-only category) enrols with `requirePresence: false` and unwraps on macOS when
  `tswap_se_available()` is true, with a timeout; elsewhere it writes why and returns, or fails
  with `CI_REQUIRE_SE=1`. CI's "Secure Enclave probe (macOS)" step prints whether the runner has a
  Secure Enclave: on `macos-latest` it printed `true` (PR #203, run 41114279617), so the macOS
  unit-test step sets `CI_REQUIRE_SE=1` (that step only) and a round trip that can't run fails CI.

### Checking a no-touch Secure Enclave slot on a Mac

How to run this check, its recorded results and the v0.1.0 release gate it served (met on 2026-10-31, #157) moved to the setup guide: [setup.md](../setup.md#checking-a-no-touch-secure-enclave-slot-on-a-mac).

### Why a Swift shim, not raw Security.framework P/Invoke (the path not taken)

The first implementation P/Invoked `SecKeyCreateRandomKey`/`SecItemCopyMatching` directly
(Security.framework's `SecItem` API), storing a keychain-resident key tagged by
`kSecAttrApplicationTag`. **Verified on real Apple Silicon hardware (M4 Pro/macOS 26): this path
requires the calling process to be codesigned with a real Apple Developer Team ID, and even that
isn't sufficient on its own.** `SecKeyCreateRandomKey` with `kSecAttrTokenID =
kSecAttrTokenIDSecureEnclave` fails with **OSStatus -34018 (`errSecMissingEntitlement`)** for:
unsigned, ad-hoc-signed (`codesign -s -`), a real "Apple Development" certificate with no
entitlements, and even a genuine self-signed X.509 code-signing certificate — four independent
signer identities, identical failure. Adding the `keychain-access-groups` entitlement to an
"Apple Development"-signed binary instead gets the process **silently killed at launch**
(AMFI enforces a matching provisioning profile for that "restricted" entitlement, which a bare
`codesign` invocation doesn't produce). This blocks *any* local testing without a paid Apple
Developer Program membership and a **Developer ID Application** certificate specifically (not the
free "Apple Development" kind) — untested here, since none was available. (From v0.3.0 the
releases are signed with a Developer ID Application certificate, issue #240, but the shim keeps the
CryptoKit design below, which needs no entitlement; the raw `SecItem` path was not tried again.
Whether CryptoKit's Secure Enclave keys work under Developer ID and the hardened runtime is checked by
the release dry run, which makes and opens a no-presence key from the tarball and from the installed
package on GitHub's runner, and by the owner's checks on a real Mac (presence, the vault password,
keys made by unsigned builds): `docs/superpowers/macos-signing-owner-checks.md`. Results go here.)

Real prior art pointed at a different design: [`age-plugin-se`](https://github.com/remko/age-plugin-se)
(a Secure Enclave `age` plugin, plain CLI binary, no app bundle, no codesign step in its
Makefile at all) uses Apple's higher-level **CryptoKit** `SecureEnclave.P256.KeyAgreement.PrivateKey`
API instead of raw `SecItem` calls. Verified directly on this hardware: creating a key, exporting
its `dataRepresentation`, reconstituting it in a fresh process, and performing the actual
presence-gated key-agreement operation all **succeed completely unsigned** — no entitlement, no
Developer ID, no provisioning profile. The difference is architectural, not a signing trick:
CryptoKit's `SecureEnclave` key type never touches the keychain (`SecItemAdd`) at all — its
`dataRepresentation` is an SEP-encrypted, app-managed blob the caller stores itself (here, inside
`Config.SecureEnclaveWrappedKey`), which is exactly what avoids the `keychain-access-groups` gate.

One more wrinkle worth recording: splitting the ECDH step across languages (SE-side agreement in
Swift, ephemeral key + KDF + AEAD in C# via `System.Security.Cryptography`) was tried and
**does not work** — `CryptoKit`'s `SharedSecret.withUnsafeBytes()` is not interoperable with
.NET's `ECDiffieHellman.DeriveKeyMaterial` for the same keys (verified: identical private-key
import, identical derived public key via base-point multiplication, still a different shared
secret). The fix is architectural, not a format fix: the entire ECIES-equivalent operation
(ephemeral key generation, HKDF, AES-GCM, on both wrap and unwrap) runs inside the Swift shim via
CryptoKit end-to-end, so no raw ECDH value ever crosses the FFI boundary.

### The trade-off this brings

CryptoKit is Swift-only (no C ABI), so using it from C# means building and linking a native
shim — this repo's macOS build now needs the **Swift toolchain** (Xcode Command Line Tools;
`swiftc`) in addition to the .NET SDK. The MSBuild target that compiles the shim is gated to
macOS only (`$([MSBuild]::IsOSPlatform('OSX'))`), so it's a no-op on Windows/Linux and doesn't
affect CI there. `dotnet publish -c Release` (NativeAOT, the CI tripwire per the AOT note below)
was verified to still produce a working, unsigned binary.

**Static-linking the shim into the AOT binary was tried and doesn't work — verified on real
hardware, not assumed.** `swiftc -emit-library -static` plus NativeAOT's `<NativeLibrary>` /
`<DirectPInvoke>` items link cleanly (`otool -L` shows no dylib dependency at all), and the
presence-*free* calls (`SecureEnclave.isAvailable`, key creation) work correctly. But the
presence-*gated* call — the one that actually matters — reliably fails with
`authenticationFailure` after genuine, repeated Touch ID authentication. Codesigning was ruled
out as the cause (identical ad-hoc/linker-signed flags on both binaries). Best working theory:
NativeAOT's linker isn't Swift-aware, and something about how it merges the statically-linked
Swift object code's runtime metadata breaks whatever more complex Swift-runtime machinery
`LocalAuthentication` depends on internally — not root-caused further since a proven alternative
(below) existed. **Don't revisit static linking without solving that failure mode first.**

### Distribution: the dylib is embedded, not shipped as a companion file

`libtswapse.dylib` ships in two ways from the same build, for two different purposes:

- **`None` + `Copy*Directory`** in `TswapCore.csproj` puts it next to `TswapCore.dll`/`tswap` in
  build/publish output, exactly as before — local dev builds and the hardware test suite are
  unaffected, still loaded via `AppContext.BaseDirectory` at runtime.
- **`EmbeddedResource`** puts the same bytes inside the compiled assembly itself. `tswap
  installscript` (`InstallScript.cs`) reads its own embedded copy, base64-encodes it directly
  into the generated install script, and the script writes it to `/usr/local/bin/libtswapse.dylib`
  as an explicit step alongside the binary install — verified end-to-end: generated the real
  script, decoded its embedded blob and confirmed it byte-for-byte matches the compiled dylib,
  then ran a sandboxed copy of the script (swapping `/usr/local/bin` for a temp dir) and
  confirmed `init --secure-enclave`/`add`/`get` all work from a directory containing *only* the
  two files the script produced — no connection to the build tree.

A lazily-extracted runtime cache directory (write the embedded bytes to `~/.cache/tswap/` or
similar on first use) was considered and rejected: installation should be one deliberate,
visible step the user can review before running, not a hidden first-run side effect — and it
shouldn't depend on the pre-install download surviving on disk afterward, which a user is likely
to delete once installed.

This also fully closes the packaging gap that motivated it: `release.yml`'s zip/tar step and
`ci.yml`'s artifact-upload step both only ever captured the single `tswap`/`tswap.exe` binary,
silently dropping any companion file — now moot, since there is no companion file to drop.
(`release.yml` has a separate, pre-existing, unrelated break — it still references a
root-level `tswap.csproj` that hasn't existed since the CLI-decomposition refactor moved it to
`TswapCli/TswapCli.csproj`; not fixed here.)

**Signed releases (v0.3.0, issue #240).** Release builds sign the dylib inside the MSBuild target,
right after `swiftc` and **before** it is embedded (`TswapMacSignIdentity`), so the copy next to
`tswap` and the one `installscript` writes are the same signed bytes; signing the publish folder
afterwards would leave the embedded copy unsigned, and the hardened runtime's library validation
would refuse it. `package.sh --smoke` checks on every macOS build that the dylib `installscript`
writes is byte-for-byte the archive's. Both Mach-Os are signed with the Developer ID Application
identity, hardened runtime, secure timestamp, no entitlements, and notarised; library validation then
loads only a `libtswapse.dylib` signed with the same Team ID (or by Apple), so a planted, unsigned,
ad-hoc or older (v0.2) one is refused, with a message saying the two files must come from one release.
It checks the signer, not the release: a dylib from another signed v0.3+ release loads (one too old for
this `tswap` then fails on a missing entry point, since new shim functions get new names). Local builds stay ad hoc, as before.

The installer package (`tswap-osx-arm64.pkg`, signed with Developer ID Installer, notarised and
stapled) is a second channel to the same place `installscript` uses, `/usr/local/bin`; run from that
installed copy, `installscript` writes only the per-user steps. The shim is built with an explicit
deployment target, `SecureEnclaveShimMinOS` (14.0, tswap's own minimum since .NET 11, whose NativeAOT targets macOS 14; issue #265: without it the
dylib said macOS 26.0), and the release checks that both Mach-Os and the package's distribution say
the same minimum. Signing does not change how this backend functions locally: an unsigned build
works as before.

## Linux TPM: implemented, verified on a software simulator and on a physical Intel PTT

`TswapCore/Vault/LinuxTpmHardwareService.cs` implements `IHardwareKeyService`, backed by
`TswapCore/Vault/Interop/Tpm2ToolsInterop.cs`, which shells out to the `tpm2-tools` CLI
(`tpm2_createprimary`/`tpm2_create`/`tpm2_load`/`tpm2_unseal`) via `System.Diagnostics.Process`
with argument arrays — the same pattern as `YkmanYubiKeyService`, not P/Invoke. `Seal` creates a
TPM-bound primary key under the owner hierarchy and seals the vault key to it as a TPM keyed-hash
object; `Unseal` regenerates the primary and unseals. The sealed blob is self-contained: a 4-byte
length-prefixed public portion followed by the private (encrypted) portion. In a keyring vault
(what `tswap init --tpm` makes) it is the machine slot's `hwBlob` and seals that slot's
`KEK_slot`; in a single-slot vault made before keyring vaults it is `Config.TpmSealedKey` and seals
the vault key. Registered in `TswapCli/Program.cs` behind `OperatingSystem.IsLinux()`.
`TswapTests/LinuxTpmHardwareServiceTests.cs` holds the trait-gated tests (`Category=Tpm`, run with
`./runtests.sh --tpm`). The tests run only when `TPM2TOOLS_TCTI` names a
simulator (`./runtests.sh --tpm` sets swtpm at 127.0.0.1:2321 when neither variable is set) or `TSWAP_TEST_REAL_TPM=1` is set (#471); the six that
fail an authorisation or read the lockout need a simulator always.

**Which TPM tswap talks to (`TPM2TOOLS_TCTI`).** tpm2-tools reads its transport from `TPM2TOOLS_TCTI`. Without it,
tpm2-tss walks a default list (`tctildr-dl.c`, read in 2.4.6, 3.2.3 and 4.1.3): `libtss2-tcti-default.so`, tabrmd,
the device nodes `/dev/tpmrm0` and `/dev/tpm0`, and then, since 3.0, the swtpm and mssim socket transports at
`localhost:2321`. On a machine with no usable TPM device, whatever listens on that port would be taken for the TPM. So
when the variable is unset or empty, tswap gives every tpm2-tools child an explicit device (`TpmTransport`):
`device:/dev/tpmrm0` if that node exists, else `device:/dev/tpm0` if that one does, else `device:/dev/tpmrm0`, whose
"No such file or directory" is what the probe reads as "no TPM found". It never falls through to a socket. This changes
which transport a machine running the tpm2-abrmd daemon gets: tpm2-tss's list tries tabrmd before the device, tswap now
goes to the device. Where the daemon is the only way in (no `/dev/tpmrm0`, a kernel before 4.12; or a device node the
user can't open while the daemon answers them), set `TPM2TOOLS_TCTI=tabrmd`. A value that is set is passed on unchanged, which is how the tests and a developer use a
simulator; when it names anything but the `device` or `tabrmd` transport (swtpm, mssim, libtpms, cmd, pcap, another
library), tswap prints on stderr, at every TPM enrolment (`init --tpm`, `slot add --tpm`, `slot request --tpm`,
`recover --tpm`) and once per process at the first TPM unlock: "Warning: TPM2TOOLS_TCTI names a simulator or another
transport that is not a TPM device, so keys sealed through it are not protected by this machine's TPM. Unset it to use
this machine's TPM." It is a warning only: the slot is still made, and nothing in the vault records it.

**No persisted primary key.** A TPM 2.0 primary key is deterministic — the same hierarchy plus
the same public template always regenerates the same key, derived from that hierarchy's primary
seed (TPM2 spec, Part 1, "Primary Seeds"). **Verified directly against swtpm for this codebase**
(not assumed): two back-to-back `tpm2_createprimary -C o` calls on the same simulator produced a
byte-identical RSA modulus, and since issue #261 repeated calls give byte-identical public areas for
both the RSA-2048 and the ECC P-256 template on an Intel PTT and an Infineon SLB 9665 too. So `Config.TpmSealedKey` only stores the sealed object's public/private
blobs; the primary is always regenerated fresh from the owner hierarchy, on both `Seal` and
`Unseal`, and never written to disk. The owner hierarchy (not the null hierarchy) was chosen
because its primary seed survives `TPM2_Startup` (a reboot) and only changes on an explicit
`TPM2_Clear` — **also verified directly**: a blob sealed before `tpm2_startup --clear` unseals
fine afterward, while the same blob fails to load under a primary regenerated after `tpm2_clear`
with a TPM-reported `tpm:parameter(1):integrity check failed` error. That is exactly the
"machine-bound, invalidated on factory reset" property this backend needs, with zero extra
bookkeeping.

### Storage primary: ECC P-256 for new slots (v0.3.0, issue #261)

The Linux slot persists no primary, so every unlock runs `tpm2_createprimary -C o` and loads the
sealed object under it. Generating an RSA-2048 key in the TPM was most of an unlock, so new slots
seal under an ECC P-256 storage primary instead. Measured with `tpm2_createprimary` alone (#155,
#261):

| Chip | `-G rsa2048` | `-G ecc256` |
|---|---|---|
| Intel PTT (the router) | 1.74 s | 0.26 s |
| Infineon SLB 9665 | 8.2 s | 0.63 s |

**Protection unchanged.** Both primaries are restricted decryption keys whose symmetric algorithm,
the one that protects their children, is AES-128-CFB (`tpm2_readpublic` of each on the SLB 9665:
`sym-alg: aes`, `sym-mode: cfb`, `sym-keybits: 128`). The sealed object is the same keyed-hash object
with the same attributes and auth either way; only the parent's key type changes, and TCG's PC Client
TPM profile requires both RSA-2048 and P-256.

**The flag.** A new Linux TPM slot's blob always has the `TSTP` header, with flags bit 1 (`0x02`,
`TpmSlotBlob.EccPrimary`) set: `0x02` without the vault password, `0x03` with it (since 0.4.1 `0x06` and
`0x07`, with the primary's name: ["The primary's name"](#linux-tpm-the-primarys-name-502)). A legacy package (no
header) and `TSTP 0x01` mean RSA-2048, as before; `TpmHardwareServiceBase` passes the bit to the
backend, and `Tpm2ToolsInterop.Unseal(package, eccPrimary, …)` rebuilds the primary it names. The
known flags are per magic and the same on every OS: `TSTP` knows bits 0 to 2, `TSSE` only bit 0. A
bit the magic doesn't know is "needs a newer tswap" whatever else is set (checked first, as v0.2.0
does); else bit 0 is a password slot; else a known bit is password-free; `0x00` is corrupt. So
`TSTP 0x02` lists as password-free on Windows and macOS too, and `TSSE 0x02` needs a newer tswap.
`TpmSlotBlob.Wrap` refuses flags `0x00` and any bit it doesn't know, so tswap never writes a header
it would itself refuse. Windows writes what it always has (a header-less package, or `TSTP 0x01`) and
ignores the bit: a Windows package's key is found by its name, not by a primary. The simulated TPM
of the test suite always writes the Linux layout. `Config.TpmSealedKey` (single-slot vaults from
before keyrings) is written by no current code and is read as RSA, as before.

**Pinned templates.** Both primaries' templates are pinned through tpm2-tools' own options, not
left to its compiled-in defaults: the RSA one must stay what v0.2.0's `-G rsa2048` gave, or existing
slots stop opening after a tool upgrade; the ECC one is new and pinned from the start.

```
tpm2_createprimary -C o -G rsa2048:null:aes128cfb -g sha256 -a fixedtpm|fixedparent|sensitivedataorigin|userwithauth|restricted|decrypt -c <primary.ctx>
tpm2_createprimary -C o -G ecc256:null:aes128cfb  -g sha256 -a fixedtpm|fixedparent|sensitivedataorigin|userwithauth|restricted|decrypt -c <primary.ctx>
```

`LinuxTpmEccPrimaryTests` (`Category=Tpm`) checks each against the TPM it runs on: the public area is
byte-identical to the one the default `-G rsa2048` / `-G ecc256` gives, and the template tpm2-tools
sent (`--template-data`) equals TPMT_PUBLIC bytes committed in the test, so a tool upgrade that
changed both invocations at once still fails it:

| Template | TPMT_PUBLIC (tpm2-tools 5.7) |
|---|---|
| RSA-2048 | `0001` rsa, `000b` sha256, `00030072` attributes, `0000` no policy, `0006 0080 0043` aes 128 cfb, `0010` scheme null, `0800` 2048 bits, `00000000` exponent (65537), `0000` no unique |
| ECC P-256 | `0023` ecc, `000b` sha256, `00030072` attributes, `0000` no policy, `0006 0080 0043` aes 128 cfb, `0010` scheme null, `0003` NIST P-256, `0010` kdf null, `0000 0000` no unique |

Fields the command line doesn't name: tpm2-tools' algorithm specifier has no place for the ECC KDF
(null) or the RSA exponent (0, meaning 65537), and tswap passes no unique data (`-u`) and no policy
(`-L`), so both stay empty. The committed template bytes pin all four.

**Downgrade by editing the blob fails closed.** The primary is the sealed object's parent: loaded
under the other primary, `tpm2_load` fails its integrity check (`tpm:parameter(1):integrity check
failed`), so clearing or setting bit 1 never opens a slot under the wrong key; swtpm tests force both
directions. **Accepted limit:** removing the whole header from an ECC slot leaves a package that is
read as RSA, so the owner gets the generic "Could not unlock with the TPM. The sealed key may have been
created on a different machine, …" text, not the stripped-header text a password slot got before.
It fails closed either way. Clearing only the password bit (`0x03` to `0x02`) still gets the
stripped-header text, and so does a v0.2.0 RSA password slot with its header removed.

**Older builds.** v0.2.0's header parser refuses any flag bit but bit 0 before it touches the TPM
(`v0.2.0:TswapCore/Keyring/SlotPassword.cs`), so a v0.2.0 tswap meeting a new slot says `needs a newer
tswap (blob version 1 or unknown flags); upgrade tswap.`, never an unseal failure. A unit test runs that
released parser against the blobs this build writes.

**Existing slots stay RSA.** Nothing converts them, and they keep opening as before. On Linux,
`tswap slots` ends with a note when this machine's own TPM slot (the one the unlock reads: the TPM
vault's machine slot named by `KeyringSlotId`, or its first machine slot when that is unset, as
`HardwareBlobLocator` does) is a header-less package or `TSTP 0x01`: it uses RSA-2048, a slot made
by v0.3.0 or later unlocks two to four times faster (2.4× on the Intel PTT, 4× on the SLB 9665,
below), and re-enrolling a slot in place isn't supported yet
([#264](https://github.com/stevedcc/TokenSwap/issues/264)). There is no note for an ECC slot, for
another machine's slot, for a YubiKey or Secure Enclave blob, or when `slots` runs on Windows or
macOS (a Windows TPM slot has no primary to choose). `tswap slots` names each slot's kind from its blob:
`TPM (Linux, ECC P-256)` for a `TSTP` header with bit 1, `TPM (Windows)` or `TPM (Linux, RSA-2048)` from the
package's shape (a Windows package starts with its CNG key name, a Linux one with a marshalled `TPM2B_PUBLIC`),
`Secure Enclave` from a `TSSE` header or its package's 125-byte wrapped key, and `hardware-sealed (kind not
recorded)` otherwise; only the slot this machine's `config.json` names says `this machine's` (brief T36,
[#350](https://github.com/stevedcc/TokenSwap/issues/350)). The note's own rule is unchanged: it fires for any own
non-ECC TPM slot, so also for a Windows-made own slot, which needs a TPM vault's config copied from Windows to
Linux, where that slot can't unlock anyway.

**On real hardware (2026-11-07, #261).** tswap built from this branch and the released v0.2.0
binary, each machine with a throwaway vault (`--no-password --no-recovery`):

| | Infineon SLB 9665 (discrete, owner's workstation) | Intel PTT (router, as a `tss` member) |
|---|---|---|
| New ECC slot: `init --tpm` / `create` | 1.46 s / 2.49 s | 0.65 s / 1.04 s |
| New ECC slot: unlock (`run true {{x}}`, three runs) | 2.43–2.50 s | 1.04–1.08 s |
| v0.2.0 RSA slot: unlock with the new build | 9.97 s | 2.53 s (v0.2.0 itself: 2.53 s) |
| `slots` | `TPM (ECC P-256), …` for the new slot, `TPM, …` for the v0.2.0 one | the same |
| v0.2.0 binary on the new ECC slot | refused before touching the TPM: "Slot …: needs a newer tswap (blob version 1 or unknown flags); upgrade tswap." | the same |

The rest of an unlock (loading and unsealing the sealed object, the flushes) is about 1.8 s on the
SLB 9665 and 0.8 s on the PTT, so an ECC unlock is about 4× faster on the SLB 9665 and 2.4× on the
PTT.

<a id="status-verified-on-one-physical-tpm-intel-ptt-single-vendor"></a>

### Status: verified on two physical TPMs (Intel PTT and Infineon SLB 9665)

**Second vendor (2026-11-07, #261):** an Infineon SLB 9665 (a discrete TPM in the owner's
workstation) ran both paths with this build: a new ECC slot, and an RSA-2048 slot made by the
released v0.2.0 binary, which the new build opened (table above). The Intel PTT ran both too.

**Physical hardware (2026-10-29, #155):** the router's Proxmox host, a CWWK CW-MBX-AD12 with an
Intel i3-1215U (firmware TPM: Intel PTT, Alder Lake, manufacturer `INTC`; model from #155's first
comment), the host TPM passed through to a Fedora CoreOS 44 VM on Proxmox
(`-tpmdev passthrough,…,cancel-path=/dev/null`; a CRB TPM has no cancel file). Results: two
`tpm2_createprimary -C o` calls give byte-identical public areas (about **1.8 s each** on PTT,
milliseconds on swtpm); `init --tpm` → `create` → read works, and the value survives a guest
reboot; an unlock takes **2.5 to 2.9 s**, almost all of it regenerating the primary key. With empty
owner auth and an unauthorised sealed object tswap makes no auth attempts, so the lockout counter
stays 0 (a wrong *lockout* auth on this PTT blocks lockout-auth use for 24 hours). Two bugs found
on that run (a relative config folder, `sudo -u` picking the wrong vault) were fixed in PR #179
(brief T1). Since then the same machine has run every hardware check of briefs T5–T12, all on
keyring vaults (`init --tpm` makes one since #151), with the lockout counter at 0 throughout;
the checks are listed in the project's retros (remote enrolment, record store, the broker, sudo
unlock as root and as a `tss` member).

**Still open:** a full host power cycle (a VM reboot doesn't power-cycle the PTT; none was recorded
on the SLB 9665 either) and `tpm2_clear` (the TPM holds the router's vault). The paragraphs below are
from the simulator phase; their "no real hardware" points are superseded by this one.

#### Simulator phase (before 2026-10-29)

Functionally verified end-to-end (`tswap init --tpm` → `add`/`get`, plus the full test suite),
**but every verification so far is against a software TPM simulator (swtpm), never a physical
TPM.** A software simulator proves the code speaks the TPM2 protocol correctly — seal/unseal
round-trips, error handling, wire format — it does **not** prove the real hardware root-of-trust
property holds. Concretely still open before this should be trusted as a primary vault backend:

- **No real TPM hardware has been used at any point.** All testing ran against
  `danieltrick/swtpm-docker` via the `swtpm` TCTI (see "Dev/test setup" below for the exact
  setup). Real hardware may behave differently in ways a simulator can't surface — timing,
  lockout/anti-hammering behaviour, vendor-specific quirks, or a stricter owner-hierarchy
  authorisation policy than the simulator's default (empty) owner auth.
- **No PCR or PIN policy support.** `MULTI_MACHINE_KEYING.md`'s per-backend table lists TPM's
  primitive as "seal `KEK_slot` to a machine-bound key (**optionally** PCR/PIN policy)" — this
  pass implements only the unconditional case (no policy digest on the sealed object at all).
  Boot-state binding (PCR policy) and a PIN/password gate are both real, useful **standalone**
  hardening for this backend on its own merits — not a component of any future threshold-unlock
  scheme. `MULTI_MACHINE_KEYING.md`'s "Why not k ≥ 2 (yet)" section is explicit that a TPM
  PIN/PCR check doesn't compose into an independent second factor for multi-device unlock (same
  root of trust as this slot); it's worth having for this backend regardless.
- **The sealed blob is versioned by the keyring (issue #154)**, as for the Secure Enclave: in a
  keyring vault it is the machine slot's `hwBlob` under the AEAD-bound keyring `formatVersion`, so
  a change to `Tpm2ToolsInterop`'s packing is a new keyring version, rejected clearly by older
  builds. The legacy single-slot `Config.TpmSealedKey` is unversioned; such vaults still unlock
  but are not migrated (re-create with `tswap init --tpm` and re-add your secrets).
- **Small transient-object budgets are a real constraint, verified, not assumed.** The swtpm
  instance this backend was developed against exhausted its transient-object slots after two or
  three chained `tpm2_*` invocations without an intervening `tpm2_flushcontext -t` — every
  subsequent command then failed with "out of memory for object contexts" until flushed. Real TPMs
  commonly have similarly small transient-object counts, so `Tpm2ToolsInterop` flushes
  unconditionally before every `createprimary`/`load` call (verified as a safe no-op when there's
  nothing to flush) rather than only reacting to that failure.
- `tswap init --tpm` makes a keyring vault (machine slot + recovery slot); see "TPM and Secure
  Enclave vaults are keyring vaults". Multi-factor unlock (PIN/PCR policy, #133) is still out.
- **TPM availability/enablement is explicitly out of scope.** No detection wizard, no "enable your
  TPM in BIOS" guidance. A missing TPM (or, in dev/test, an unreachable simulator) fails once with
  one clear, direct error — matching "No YubiKey detected."

### Dev/test setup: swtpm in a container

Verified working setup (Apple Silicon Mac, Apple's `container` tool — a `docker`/`podman`
equivalent works the same way against the same image):

```
container run -p 127.0.0.1:2321-2322:2321-2322 danieltrick/swtpm-docker:latest
```

- Image: [`danieltrick/swtpm-docker`](https://github.com/danieltrick/swtpm-docker) — Alpine-based
  multi-stage build (compiles `libtpms`+`swtpm` from source into a minimal Alpine runtime image).
  Multi-arch including **arm64** (runs natively, no emulation on Apple Silicon).
- Exposes the standard swtpm ports: 2321 = TPM command port, 2322 = control port.
- **`tpm2-tools` is not bundled in that image** — run it separately (a second container, or
  wherever the `dotnet test`/dev loop actually runs) and point it at the simulator via the socket
  TCTI:
  ```
  export TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=2321"
  tpm2_startup --clear   # the simulator needs an explicit startup command real hardware doesn't
  ```
- For a second container to run `tpm2-tools` in: any standard distro image works (`apt install
  tpm2-tools` on Debian/Ubuntu, `dnf install tpm2-tools` on Fedora; on Alpine it's in the
  `community` repo, alongside `libtss2-esys`/`libtss2-fapi`/etc. from `tpm2-tss`).
- Image tags/availability can drift — re-verify this still works exactly as described before
  trusting it blindly; this is "what worked when last checked," not a guarantee.

### Why a shellout to tpm2-tools, not P/Invoke libtss2-esys/libtss2-fapi (the path not taken)

Unlike the Secure Enclave (which needed a native Swift shim because CryptoKit has no C ABI), the
TSS2 stack does expose a C ABI (`libtss2-esys`, `libtss2-fapi`) that a direct P/Invoke binding
could target. That path was not taken: `tpm2-tools` is well-packaged across every major Linux
distro (`apt install tpm2-tools` on Debian/Ubuntu, `dnf install tpm2-tools` on Fedora, `apk add
tpm2-tools` plus the separate `tpm2-tss-tcti-*` packages on Alpine — the TCTI backend libraries
are split into their own packages there, verified while building the dev/test environment), it's
the same shellout pattern this codebase already uses for YubiKey (`ykman` via
`YkmanYubiKeyService`), and it avoids a large P/Invoke surface against the TSS2 APIs' many opaque
structs and the ESAPI's own transient-object/session lifecycle (which, per the flush-before-every-call
finding above, has sharp edges worth keeping behind a CLI's higher-level error handling rather than
reimplementing directly).

## Windows TPM: implemented, verified on a virtual TPM, also run on a physical one during development

`TswapCore/Vault/WindowsTpmHardwareService.cs` implements `IHardwareKeyService`, backed by
`TswapCore/Vault/Interop/PlatformCryptoProviderInterop.cs`, which reaches Windows' TPM-backed CNG
"Microsoft Platform Crypto Provider" (PCP) entirely through managed
`System.Security.Cryptography.Cng` APIs (`CngKey`/`RSACng`) — no P/Invoke or native shim needed,
unlike the Secure Enclave (no C ABI) or Linux (a CLI shellout was chosen over a large P/Invoke
surface). `Wrap` creates a non-exportable RSA-2048 key under a **freshly-generated random name**
and RSA-OAEP-SHA256-encrypts the vault key to it, bundling the key's name into the returned blob;
`Unwrap` reads the name back out and re-opens exactly that key. The bundled (name + ciphertext)
blob is stored where the Linux backend's is (the machine slot's `hwBlob` in a keyring vault, or
the legacy `Config.TpmSealedKey` in a single-slot vault), under the same `tpm` backend tag, since
a vault is inherently tied to one machine's OS already. Registered in `TswapCli/Program.cs` behind
`OperatingSystem.IsWindows()`. `TswapTests/WindowsTpmHardwareServiceTests.cs` holds the
trait-gated tests (`Category=TpmWindows` — deliberately distinct from Linux's `Category=Tpm`,
since both test classes compile on every OS regardless of `[SupportedOSPlatform]` and need to be
independently excludable, see `runtests.sh --tpm-windows`). The `Unlock` validation this shares
with `LinuxTpmHardwareService` (base64 decode, 32-byte length check, identical error message
text) lives once in `TswapCore/Vault/TpmHardwareServiceBase.cs` rather than being duplicated —
each subclass overrides one `RecoverKey` method that calls its own `Unseal`/`Unwrap`.

**Why wrap/unwrap, not TPM2 seal/unseal like Linux — a real, verified platform difference,
not a stylistic choice.** A PCP key created with `ExportPolicy = None` (required for a
TPM-backed, non-extractable key) **cannot be exported in any blob format** — verified directly
against this backend's dev VM: `CngKeyBlobFormat.OpaqueTransportBlob` and every PCP-specific
format name tried (`PCPKEY_TPM20`, `PCPKEY_TPM12`, `PCP_PLATFORM_ATTEST_KEY_BLOB`, etc.) all
failed with "not supported" / "invalid type specified." So there is no self-contained blob to
hand back the way `AppleSecureEnclaveInterop.Wrap` or `Tpm2ToolsInterop.Seal` do on their own —
**verified directly** that a key created in one process is opened and used successfully by a
completely separate process via `CngKey.Open` alone, with no other state passed between them, so
bundling the name into the blob and reopening by that name at unlock time works cleanly.

**The key name is random per `Wrap` call, not a single fixed name — a real bug caught in code
review before this shipped, not a hypothetical.** An earlier version used one hard-coded
persisted name for every vault on the machine. Because PCP key names are a single flat,
machine-wide namespace with no per-vault scoping, a *second* `tswap init --tpm` — a different
vault via a different `TSWAP_CONFIG_DIR`, or simply running the test suite on a machine with a
real vault already enrolled — would silently overwrite the *first* vault's key and permanently
break its ability to unseal. Generating a fresh random name per `Wrap` call and bundling it into
the blob eliminates the shared-namespace problem entirely: every vault, and every test run, gets
an isolated key with nothing to configure. The tradeoff is that re-running `init --tpm` now
leaves the old named key orphaned in the PCP key store rather than cleanly overwriting it —
harmless key-store clutter, not a correctness issue: each vault uses only its own machine slot's key.

### Status: virtual TPM verified; physical TPM tested during development, v0.1.0 re-check open

**Physical hardware:** during development (July 2026) the owner also ran the backend on a Dell XPS
17 9710 (Windows 11, x64, very likely Intel PTT). That run wasn't written down at the time, so its
commands and results are not recorded here (#156). In July the code supported only a single-slot
`init --tpm` vault; the keyring v3 machine slot, the recovery slot and remote enrolment came later. A
check list for the released v0.1.0 on two physical machines (a Windows 10 desktop and the XPS) is
in #156.

The rest of this section describes the virtual-TPM verification.

#### Virtual TPM (Parallels)

Functionally verified end-to-end (`tswap init --tpm` → `add`/`get`/`list`, the full test suite,
and a NativeAOT `dotnet publish -c Release`), all against a **Parallels VM running Windows 11
ARM64 with Parallels' own virtual TPM** — not a physical TPM. Concretely still open:

- **Physical TPM: only the undocumented July development run (see above).** A software/virtual TPM proves the
  code speaks the CNG/PCP APIs correctly — key creation, wrap/unwrap round-trips, error
  handling — it does not prove the real hardware root-of-trust property holds. Real hardware may
  differ in lockout/anti-hammering behaviour, timing, or vendor-specific PCP quirks.
- **`Get-Tpm` (the standard PowerShell TPM-status cmdlet) fails on this VM with a TBS-level
  HRESULT (`0x80284005`, "output buffer too small")** — a quirk specific to querying Parallels'
  virtual TPM through that particular cmdlet's WMI provider, not a sign the TPM itself is
  unhealthy: `tpmtool getdeviceinformation` (a different, lower-level tool) reports it present,
  initialised, and `Ready For Storage: True` on the same machine. Worth knowing if `Get-Tpm`
  throws during any future diagnostic work on a Parallels VM — it doesn't mean the TPM is broken.
- **No attestation policy support.** Since brief T17 a slot can carry the vault password as the
  key's usage auth ([below](#windows-tpm-pcp_usageauth-at-creation-and-at-use)); otherwise the
  unconditional wrap/unwrap case is the only one, matching Linux's scope.
- **The wrapped blob is versioned by the keyring (issue #154)**, as for the other two backends;
  the legacy single-slot `Config.TpmSealedKey` is unversioned and not migrated.
- `tswap init --tpm` makes a keyring vault (machine slot + recovery slot), as on Linux.
- **TPM availability/enablement is explicitly out of scope** — no detection wizard, no "enable
  your TPM in BIOS" guidance. A missing TPM fails once with one clear, direct error.

### Dev environment note: this VM's internet connection is a marginal cellular link

Unrelated to the TPM work itself, but worth recording since it cost real time and could bite
future work on this VM: this dev VM's internet (a Huawei WiFi router on a SIM/cellular
connection) reliably **truncates large downloads mid-transfer** (`"unexpected EOF or 0 bytes
from the transport stream"`) — confirmed to be genuine link marginality, not a Parallels virtual
NIC bug, by reproducing the identical failure with a raw `Invoke-WebRequest` outside NuGet
entirely. Small requests (KB-sized) always succeed; large ones (the 27–40MB `win-arm64` runtime
packages this project's AOT publish needs) reliably fail on ordinary HTTP clients. The working
fix: `curl.exe -C - --retry N --retry-delay N --retry-all-errors`, which resumes from wherever
the connection dropped instead of restarting the whole file, then pointing NuGet at a local
folder source (`dotnet nuget add source <folder>`) containing the resulting `.nupkg` files so
`dotnet build`/`publish` never needs the flaky path again for those specific packages.

## The vault password per backend (brief T17)

A slot with a vault password ([The vault password and the agent](../vault-password-and-agent.md); the file and blob formats
are in [multi-machine-keying.md](multi-machine-keying.md#the-vault-password-brief-t17-v020)) hands
its backend the 32-byte **stretched password**. Where the hardware can, the hardware checks it.

| Backend | Bound as | Checked by | Wrong password |
|---|---|---|---|
| Linux TPM | the sealed object's auth value | the TPM, under dictionary-attack protection | `Wrong vault password. The TPM counts failed attempts and locks out for a while after several.` |
| Windows TPM | the PCP key's usage auth (`PCP_USAGEAUTH`) | the TPM, under Windows' lockout | the same text |
| Secure Enclave | the key's application password (`.applicationPassword`) | the Enclave (no rate limit shown) | `Wrong vault password (or this slot was made on another Mac).` |
| YubiKey | mixed into `KEK_slot`'s HKDF input | the KDF only: whoever holds the key can guess offline at one Argon2id per guess | `Wrong vault password (or this slot's key changed).` |

**One prompt is one hardware attempt:** a wrong password is never retried silently, on any backend.

### Linux TPM: the auth value through tpm2-tools

Every call, in order (brief T76; `<tmp>` is the operation's temp folder, `<s>` the session memfd's descriptor, `<a>`
the auth memfd's; the session is explained in "Encrypted sessions (#501)" below):

| # | Seal (password-free and password) | stdin |
|---|---|---|
| 1 | `tpm2_getcap properties-fixed` | |
| 2 | `tpm2_flushcontext -t` | |
| 3 | `tpm2_createprimary -C o -G ecc256:null:aes128cfb -g sha256 -a <primary attributes> -c <tmp>/primary.ctx` | |
| 4 | `tpm2_flushcontext -t` | |
| 5 | `tpm2_startauthsession --hmac-session -c <tmp>/primary.ctx -S /proc/self/fd/<s>` | |
| 6 | `tpm2_sessionconfig /proc/self/fd/<s>` | |
| 7 | `tpm2_flushcontext -t` | |
| 8 | `tpm2_create -C <tmp>/primary.ctx -P session:/proc/self/fd/<s> -u <tmp>/seal.pub -r <tmp>/seal.priv -i -`, with a password then `-a fixedtpm\|fixedparent\|userwithauth -p file:/proc/self/fd/<a>` | the key |
| 9 | `tpm2_flushcontext /proc/self/fd/<s>` | |

| # | Unseal (password-free and password; the ECC or RSA primary the `TSTP` flag picks) | stdin |
|---|---|---|
| 1-4 | as seal rows 1-4, with the flagged primary's template | |
| 5 | `tpm2_load -C <tmp>/primary.ctx -u <tmp>/seal.pub -r <tmp>/seal.priv -c <tmp>/loaded.ctx` | |
| 6 | `tpm2_flushcontext -t` | |
| 7 | `tpm2_startauthsession --hmac-session -c <tmp>/primary.ctx -S /proc/self/fd/<s>` | |
| 8 | `tpm2_sessionconfig /proc/self/fd/<s>` | |
| 9 | `tpm2_flushcontext -t` | |
| 10 | `tpm2_unseal -c <tmp>/loaded.ctx -p session:/proc/self/fd/<s>`; with a password `-p session:/proc/self/fd/<s>+file:-` | password: `hex:<64 lowercase hex>` |
| 11 | `tpm2_flushcontext /proc/self/fd/<s>` | |

- **Seal:** the data to seal stays on stdin; the auth comes from an inherited **memfd** (fd `<a>`, made without
  `MFD_CLOEXEC`). The parent closes its copy as soon as `tpm2_create` has started, and on every failure
  path. The object keeps dictionary-attack protection (no `noda`; a swtpm test reads the attributes
  back with `tpm2_print`).
- **Unseal:** `tpm2_load` (no auth: the parent has none, and the private blob is already encrypted by
  it), then `tpm2_unseal` with the auth on stdin after `session:<file>+`. `tpm2_createprimary` and
  `tpm2_load` carry nothing secret and get no session.
- **The content is `hex:<64 lowercase hex>`**, which tpm2-tools turns back into the raw 32 bytes.
  tpm2-tools reads a `file:` auth as a **password string and cuts it at the first NUL byte**, verified
  on swtpm with tpm2-tools 5.7: a file whose first byte is 0x00 sealed an **empty** auth (a plain
  `tpm2_unseal` without `-p` opened it), and `ab\0cd` became `ab`. Raw stretched bytes would have
  weakened about 1 slot in 8 and sealed 1 in 256 with no auth at all. A swtpm test pins that the auth
  really is the raw 32 bytes (`-p hex:<S>` unseals it; an empty auth gets `0x98E`).
- **Why a memfd, not a FIFO** (the brief's first plan): tpm2-tools seeks every `file:` path except
  `-`, and on a FIFO that fails (`Error getting current file offset for file "a.fifo" error: Illegal
  seek`, then `Invalid key authorization`), for `-p` and for `-i` alike. `tpm2_create` needs stdin for
  the sealed data, so its auth can't use `file:-`; `/proc/self/fd/<N>` of an inherited memfd is
  seekable and is never a file on disk. The `hex:` text lives only in byte arrays that are zeroed
  after use; neither it nor the stretched password ever appears in argv, the environment, a temp file
  or a log line (unit tests check every tpm2 call's argv through the process seam).
- **Errors:** `0x98E` (`TPM_RC_AUTH_FAIL` for the object's session, "the authorization HMAC check
  failed and DA counter incremented" on swtpm) is the wrong-password text above when a password was
  supplied, and `This slot's hardware object needs a password, but its blob doesn't say so: restore config.json from backup, or upgrade tswap.` (a stripped header) when none was. `0x921` (`TPM_RC_LOCKOUT`) is
  `The TPM is in dictionary-attack lockout after failed password attempts; wait and try again.`
- **The lockout warning.** At each TPM password enrolment (`init`, `slot request`, `recover`,
  `slot accept`) tswap reads `lockoutAuthSet` from `tpm2_getcap properties-variable`; when it is 0
  it prints, once, on stderr: `Warning: this TPM's lockout password is empty, so anyone who can use
  the TPM can reset its failed-password counter and keep guessing the vault password. Setting one (as
  root: tpm2_changeauth -c lockout) affects every program that uses this TPM.` tswap never sets it
  (machine-wide). **A failed probe is silent**: no warning and no error.
- **Tests:** `Tpm2ArgvTests` (unit, a fake tpm2-tools that enforces the auth and the session) and
  `LinuxTpmPasswordTests` (`Category=Tpm`, `./runtests.sh --tpm` against swtpm; the lockout test
  drives swtpm into lockout and runs only on swtpm, and the class clears swtpm's DA counter, never a
  real TPM's).

### Encrypted sessions (#501)

**What was wrong** (measured 2026-12-04 with synthetic values, tpm2-tools 5.7 / tpm2-tss 4.1.5, `TSS2_LOG=tcti+trace`,
on swtpm and on an Infineon SLB 9665 through `/dev/tpmrm0`):

1. **Seal sent the stretched password and the key in clear.** `tpm2_create -p` is not an authorisation: it is the new
   object's `userAuth` inside `TPM2B_SENSITIVE_CREATE`, a command parameter, and `-i -` puts the key in the same
   structure. Without a decrypt session both appeared verbatim in the `TPM2_Create` command (`0x153`). Password-free
   slots too: their `KEK_slot` crossed the bus at enrolment.
2. **Unseal returned the key in clear** in `TPM2_Unseal`'s (`0x15e`) response.
3. **Unseal's auth was an offline oracle.** Since tpm2-tools 4.0, `-p <password>` starts an unsalted, unbound HMAC
   session (`tpmKey` and `bind` both `TPM_RH_NULL`, an empty salt), whose HMAC key is the auth value itself: one captured
   unseal let an attacker test password guesses offline at one Argon2id per guess, without the TPM's dictionary-attack
   counter.

So a passive bus sniffer on a discrete TPM got the stretched password and `KEK_slot` from one enrolment, and `KEK_slot`
plus an offline guessing oracle from one unlock. Firmware TPMs (Intel PTT, AMD fTPM) have no external bus.

**The fix.** `tpm2_startauthsession --hmac-session -c <primary.ctx>` starts a session that is **salted** (the salt is
encrypted to the primary) and **bound** to the primary, with `decrypt|encrypt` set (AES-128-CFB, the tool's default).
The primary is the one the operation already rebuilds (ECC P-256, or RSA-2048 for a slot from before #261); another salt
key would cost 0.26 s to 8.2 s more per operation. The session is the **authorisation** session of `tpm2_create` (`-P
session:<file>`, the parent's auth, empty) and of `tpm2_unseal` (`-p session:<file>` or `session:<file>+file:-`, the
object's auth). What the encryption covers (tpm2-tss `Tss2_Sys_Create.c`, `Tss2_Sys_Unseal.c`, `esys_iutil.c`): ESYS
encrypts the first command parameter, so for `TPM2_Create` the whole `TPM2B_SENSITIVE_CREATE` (password and key; its
size field stays in clear), and with `encrypt` the first response parameter (`outPrivate`; for `TPM2_Unseal` the key,
`outData`). On unseal the password's HMAC is keyed from the salted session key. Sizes, handles, public areas, nonces and
HMACs stay in clear. tswap never adds `-S` to these commands: an auxiliary encrypting session next to `-p <password>`
would still send the auth's HMAC through tpm2-tools' own unsalted session. In the traced dumps of both TPMs above, the
auth and the key appear 0 times with the session (5 and 3 times without); the dumps did contain the `0x153`/`0x15e`
command codes.

**Checked, not assumed.** After the start tswap runs `tpm2_sessionconfig <file>` (never `-Q`) and refuses unless its
`Session-Attributes:` line names both `decrypt` and `encrypt` (exactly one such line; tokens from tpm2-tools' fixed list
`continuesession`, `auditexclusive`, `auditreset`, `decrypt`, `encrypt`, `audit`; none empty or repeated). This reads
tpm2-tools' record of the session, not the TPM's, and can't show salting; it is a net against a tool change and the first
cross-process reload of the session. Salting is pinned by the exact argument vector, the tpm2-tools source, and
`LinuxTpmPasswordTests.Wire_Start_IsSaltedAndBound`, which reads the `TPM2_StartAuthSession` command on swtpm: `tpmKey`
and `bind` are transient handles and `encryptedSalt` is not empty (run by `./runtests.sh --tpm`, not by the default run
or CI).

**No fallback, ever.** A session that can't be started, checked, reloaded, used or flushed fails the operation; tswap
never retries without it. The messages:

| When | Message |
|---|---|
| the start fails with `0x903` (`TPM_RC_SESSION_MEMORY`) or `0x905` (`TPM_RC_SESSION_HANDLES`) | `Could not start an encrypted session with the TPM: it has no free session slots. Sessions left by programs that were killed are freed when the machine restarts. tpm2-tools reported: …` |
| the start fails otherwise (also an older tpm2-tools, which rejects `--hmac-session`) | `TPM operation failed while starting an encrypted session with the TPM (tswap needs tpm2-tools 5.1 or later and never falls back to an unencrypted session): …` |
| `tpm2_sessionconfig` fails | `TPM operation failed while checking the encrypted TPM session: …` |
| the attributes lack `decrypt` or `encrypt` | `The TPM session tswap started does not encrypt its parameters, so tswap will not send the key or the vault password to the TPM.` |
| the flush fails after a successful seal or unseal | `TPM operation failed while closing the encrypted TPM session: …` (an unseal zeroes the recovered key first) |

`TPM_RC_AUTH_FAIL` still reads `0x98E` (the authorising session is session 1 on both commands, checked on swtpm) and
`TPM_RC_LOCKOUT` `0x921`, so the wrong-password and lockout texts are unchanged.

**The session file is secret.** `tpm2_startauthsession` saves the session (`Esys_ContextSave`, which appends ESYS's
metadata: `salt`, `sessionKey` and `sessionValue`). ESYS sets `sessionValue` to the session key followed by the auth of
the entity the session authorises, so after a password unseal the file holds the **stretched password** in clear; after
`tpm2_create` it holds the session key and salt, enough to decrypt a captured transcript. Every tool reopens it with
`fopen(path, "rb")` and rewrites it with `fopen(path, "w+b")`, so it must be a path each child can reopen: tswap uses
`/proc/self/fd/<s>` of its own memfd (`tswap-tpm-session`, empty at creation, without `MFD_CLOEXEC`), never a file in the
temp folder. The `session:` syntax splits at the first `+`; that path can't contain one, and no user or environment input
reaches it. The memfd is open for the whole operation, so every tpm2-tools child of the operation inherits it (the
inheritance window of `UnixMemfd` grows to the operation). After the flush, on every path, it is **truncated to zero, then
closed**: a child that inherited it keeps the memfd alive, but no longer its content. Truncation releases the pages
without overwriting them, and like the auth memfd they are swappable shared memory.

**Flushed on every path** once the start was attempted, by `tpm2_flushcontext <file>` in a `finally` (never `-s`/`-l`,
which flush other programs' sessions too). On a path that is already failing the flush catches everything and never
replaces the original exception; on the success path its exit code is checked like every other tpm2-tools call, and a
failure fails the operation. `tpm2_flushcontext -t` lists transient objects only, so it never touches the session.

**Across processes, by device.** The 5.7 man page warns that a session saved to a file "will not work with resource
managers (RMs) outside of tpm2-abrmd". The kernel RM (`/dev/tpmrm0`) flushes the sessions in a client's space when it
closes (`drivers/char/tpm/tpm2-space.c`, `tpm2_del_space`), but a session the client saved itself is no longer loaded, so
the kernel's own save gets `TPM_RC_REFERENCE_H0` and forgets it; it then lives on the TPM as a saved session that the next
process reloads from the file. Observed on the SLB 9665: after `tpm2_startauthsession` exited, another process listed it
under `tpm2_getcap handles-saved-session`, and `tpm2_sessionconfig`, `tpm2_create`, `tpm2_unseal` and
`tpm2_flushcontext` reloaded it. If a TPM or RM can't reload the session, the first cross-process use is
`tpm2_sessionconfig`, so the operation fails there, with the checking message, before any key or password is sent.

| TPM and access | Run |
|---|---|
| swtpm (no RM) | yes, by the `--tpm` suite |
| Infineon SLB 9665 through `/dev/tpmrm0` (kernel 7.3) | yes, by hand while designing, and 2026-12-06 with main 182a3c7 (the release check, below) |
| Intel PTT through `/dev/tpmrm0` (the router, i3-1215U) | yes, 2026-12-06 with main 182a3c7 (the release check, below) |
| tpm2-abrmd (supported by the man page) | not run |
| a raw `/dev/tpm0` (no RM) | not run |
| any other TPM (AMD fTPM, other firmware or discrete TPMs) | not run |

**Versions.** `--hmac-session`, `tpm2_sessionconfig` and `-S` on create/unseal came in tpm2-tools 5.1 (2021-05-24).
No version is parsed: an older tpm2-tools rejects `--hmac-session`, which is a failed start, and tswap refuses with the
"5.1 or later" message above. 5.7 was run (swtpm, SLB 9665) and 5.8 (Intel PTT), password-free and password slots on
both. 5.4 and 5.6 were checked against their source while this was designed, and 5.1, 5.2 and 5.3 by a reviewer
of the 0.3.4 release notes (2026-12-05: `-c` sets decrypt and encrypt, and `tpm2_sessionconfig` prints the same
`Session-Attributes:` line).

| Distribution | tpm2-tools |
|---|---|
| Fedora 44 | 5.7 |
| Fedora 45, rawhide | 5.8 |
| Fedora CoreOS stable/next (Fedora 45 base) | 5.8 |
| Debian 12 bookworm | 5.4 |
| Debian 13 trixie | 5.7 |
| Ubuntu 24.04 noble | 5.6 |
| Ubuntu 26.04 resolute | 5.7 |

**Cost.** On the SLB 9665 the salted start takes 0.9 s, `tpm2_sessionconfig` 0.14 s and the flush 0.12 s, so an unlock
there is about **1.2 s slower** (plus one more `tpm2_flushcontext -t` process, not measured; a design-time run). End to
end on the merged build (below), a password-free unlock is about **1.25 s slower** on the SLB 9665 and about **0.55 s
slower** on the Intel PTT.

**The release check, 2026-12-06.** The check the T76 brief made mandatory before release, run on both physical TPMs
with a build of main 182a3c7 (tswap 0.3.4-pre-182a3c7, NativeAOT linux-x64), each through `/dev/tpmrm0`, in throwaway
vaults:
- **Intel PTT:** the router's i3-1215U (passed through to its VM), tpm2-tools 5.8, kernel 7.3.4-300.fc45, as the `tss`
  member `tswaptest`.
- **Infineon SLB 9665:** the owner's workstation (oort), tpm2-tools 5.7 (Fedora 44), kernel 7.3.3-200.fc44, as the
  owner's user (a `tss` member) under `env -i` with `HOME` and `XDG_CONFIG_HOME` in a throwaway folder under
  `/var/tmp`.

A password-free slot, every command exit 0:

| | Intel PTT | SLB 9665 |
|---|---|---|
| `init --tpm --no-password --no-recovery`, `create x 24` | exit 0 | 2.69 s, 3.59 s |
| `slots` | `TPM (Linux, ECC P-256), sealed to this machine's TPM, no password` | `TPM (Linux, ECC P-256)` |
| unlock (`run true {{x}}`) with 0.3.4 | 1.63, 1.61, 1.61 s | 3.56, 3.56, 3.54 s |
| the same slot with v0.3.3 (no session) | 1.07, 1.08 s | 2.29, 2.31 s |
| v0.3.3 opens the 0.3.4 slot; 0.3.4 opens a v0.3.3 slot | yes; yes (1.62 s) | yes; yes (3.55 s) |

A password slot, with a fresh random test password per run (never printed), typed by a pty driver after each prompt
appeared (the times include about 0.2 s of the driver's pause per prompt):

| | Intel PTT | SLB 9665 |
|---|---|---|
| `tpm2_getcap handles-saved-session` before | empty | empty |
| `init --tpm --password --no-recovery` | exit 0, 2.10 s | exit 0, 3.48 s |
| `create x 24` | exit 0, 2.30 s | exit 0, 4.16 s |
| read (`run true {{x}}`), three times | exit 0, 2.27, 2.28, 2.27 s | exit 0, 4.16, 4.16, 4.15 s |
| one wrong password | exit 1, `Wrong vault password. The TPM counts failed attempts and locks out for a while after several.` | the same |
| read after it | exit 0, 2.27 s | exit 0, 4.14 s |
| `slots` | `TPM (Linux, ECC P-256), sealed to this machine's TPM, vault password` | the same |
| `tpm2_getcap handles-saved-session` after | empty | empty |
| the password in any output | no | no |

A successful 0.3.4 unlock means the session started, `tpm2_sessionconfig` reported `decrypt` and `encrypt` (tswap
refuses otherwise), and the session was reloaded across tpm2-tools processes on that TPM through the kernel RM. The
password run also covers the seal of a password through the session, the wrong-password text and no session left
behind.

**No file or slot format change.** The session changes the transport only: the sealed object, the package layout
(`len(pub) LE32 | pub | priv`), the `TSTP` header and flags, the primary templates and the slot format are unchanged, so
there is no migration and no re-enrolment. `LinuxTpmPasswordTests.SessionSealedObject_HasTheSameFormat` compares the
public area of an object sealed through the session with one sealed as v0.2.0 did: equal except the `keyedhash:` line
(the `unique` digest over a fresh seed, different for every creation anyway). v0.2.0-style RSA packages made without
any session still unseal through it.

**No secret-bearing logs.** tpm2-tss logs the plaintext parameter, the session key and the salt at debug level when
`TSS2_LOG` asks for it (to stderr or `TSS2_LOGFILE`), and tswap puts a failed call's stderr into its messages, so every
tpm2-tools child starts without `TSS2_LOG` and `TSS2_LOGFILE`. The only environment variables tpm2-tools itself reads
are `TPM2TOOLS_TCTI` and `TPM2TOOLS_ENABLE_ERRATA`; 5.8's `-z/--pwd-session` is an option only, which refuses a
`session:` auth, and tswap never passes it.

**Threat model and what stays open.** The fix answers a passive capture of the TPM bus.
- **An active interposer** that replaces the primary's public key in the `TPM2_CreatePrimary` response would learn the
  salt. Since 0.4.1 the primary's name is pinned and checked before salting
  ([#502](#linux-tpm-the-primarys-name-502)).
- **Not run:** tpm2-abrmd, a raw `/dev/tpm0`, and any TPM but the two above (AMD fTPM included); a bus capture or
  `TSS2_LOG=tcti+trace` dump of the merged build (the traced dumps above are from the design-time run); a slot on the
  RSA-2048 primary (made before v0.3.0) through the session on real hardware (swtpm only); and opening the router's own
  vault, whose existing slot is a TPM password slot, with 0.3.4 (the release check used throwaway vaults).
- **A killed tswap leaks one saved session, on every device.** Once `tpm2_startauthsession` has exited no process owns
  the session, so a tswap killed before its flush leaves it on the TPM until the TPM restarts (`TPM2_Startup(CLEAR)`, a
  reboot); nothing can flush it without `-s`, which would flush other programs' sessions.
- **Session-slot exhaustion.** Leaked or concurrent sessions can use up the TPM's session slots
  (`TPM_PT_ACTIVE_SESSIONS_MAX`, 64 on the SLB 9665; the specification's minimum of loaded sessions is 3); the start
  then fails with the session-slots message. Concurrent tswap processes each use their own session and flush only it.

### Linux TPM: the primary's name (#502)

The session above is salted to the storage primary's public key, which tswap has from the TPM's answer to
`TPM2_CreatePrimary`. A device on the bus that puts its own key into that answer gets the salt, so the session protects
nothing against it. Since 0.4.1 tswap knows which key to expect.

**The name.** One TPM derives the same primary from the same template every time, so the key's TPM name (`000b` and the
SHA-256 of its public area, 34 bytes) identifies it until the TPM is cleared. tswap computes it from the key that
`tpm2_createprimary` prints and the pinned template: that is the public area it received and wrote to the context file the
session is salted to. `tpm2_readpublic` would ask the TPM again, over the same bus, and a device could let the honest answer
through. The check comes right after `tpm2_createprimary`: before a session starts, the package is loaded or an auth is sent.

**New slots** hold the name: `TSTP` flags bit 2 (`0x04`, `TpmSlotBlob.PinnedPrimary`), only together with bit 1, with the
34 bytes between the header and the package. A tswap before 0.4.1 says such a slot needs a newer tswap.

**Slots from before 0.4.1** stay as they are. A slot never changes once written: other machines remember the slots they saw
and report a changed one as tampering, and two copies of a synced vault are merged by that rule. So this machine keeps the
names of its own older slots in `tpm-primary.json` beside `config.json` (`TpmPrimaryPins`), each under the SHA-256 of the slot's
package, written after the slot's first successful unlock. A damaged file is reported and the slot is pinned again.

| Slot | Name matches | Another name | tpm2-tools' output unreadable |
|---|---|---|---|
| new, or older and pinned | opens | refused; names both causes: the TPM was cleared or replaced, or something answers for it | refused |
| older, not pinned yet | - | opens, and is pinned | opens with a note |
| being made | - | - | refused, nothing sealed |

**What stays open.** It is trust on first use: a device already on the bus when a slot is made, or at an older slot's first
unlock with 0.4.1, is what gets pinned. Someone who can also write this machine's files can take the pin away: delete
`tpm-primary.json`, or replace a new slot's blob with one without the name, which this machine then reports as a changed slot
only after the unlock. A device on the bus can still stop the TPM from working. Tested on swtpm only (`LinuxTpmPrimaryPinTests`
compares the computed name with `tpm2_readpublic -n` for both templates), with tpm2-tools 5.7's output.

### Windows TPM: `PCP_USAGEAUTH` at creation and at use

- A password key is created with `PCP_USAGEAUTH` set to the 32 stretched bytes. **Every** open, of a
  password or password-free key, is `CngKeyOpenOptions.Silent`; a password key then gets the same
  `PCP_USAGEAUTH` bytes and exactly one `Decrypt`, with no retry. No `NCRYPT_PCP_*` exemption flag is
  set, so the key stays under Windows' dictionary-attack protection. (The spec's
  `NCRYPT_PIN_PROPERTY` at use was replaced by `PCP_USAGEAUTH` at creation and at use, as the owner's
  spike of 2026-11-02 confirmed.)
- **Error codes** (the owner's spike): `0x80090010` (`NTE_PERM`, "Access denied") with a password
  supplied is the wrong-password text; `0x80090031` (the provider ignored the authorisation because
  dictionary-attack mitigation triggered) and `0x80290409` (the Platform Crypto Device ignored it;
  this one also blocks key **creation**) are
  `Windows has locked TPM use for this user after too many wrong passwords (by default for up to 8 hours, or until an administrator resets the TPM lockout). Slots on this machine without a vault password may be blocked meanwhile too.`;
  `0x80090022` (`NTE_SILENT_CONTEXT`) on a password slot is a tswap bug (`tswap opened a
  password-protected TPM key without its password (a tswap bug; please report it).`), and on a legacy
  blob the stripped-header text.
- **The lockout, and a denial of service:** Windows counts wrong passwords per Windows user and across
  all standard users of the machine. About 4 wrong passwords for one user, or 9 across all standard
  users, lock TPM use for up to 480 minutes. The lock is not tswap's: it covers every TPM use of the
  machine, blocks key creation, and may block password-free slots. Another local standard user can
  therefore lock **everyone's** TPM use for hours with wrong passwords against their own keys (they
  still can't open the vault). A Windows TPM password enrolment prints
  `Windows locks TPM use after about 4 wrong passwords, for up to 8 hours; run 'tswap agent start' to avoid retyping it.`
  Windows manages the lockout authorisation itself, so there is no lockout-password warning.
- **Tests:** `WindowsTpmPasswordUnitTests` (every OS, through the `IPcpKeyStore` seam) and
  `WindowsTpmPasswordTests` (`Category=TpmWindows`, real hardware; `WrongPassword_RightMessage` spends
  one of the user's failed-password attempts). The hardware tests are the owner's step before release. The
  `Category=TpmWindows` tests run only with `TSWAP_TEST_REAL_TPM=1` (`./runtests.sh --tpm-windows` sets it; #471).

### Secure Enclave: the Enclave checks the password

- **The owner's spike** (2026-11-02, macOS 27.2, M4 Pro): a CryptoKit
  `SecureEnclave.P256.KeyAgreement.PrivateKey` created with `[.privateKeyUsage, .applicationPassword]`
  (or with `.userPresence` too) under an `LAContext` carrying `setCredential(<32 bytes>,
  .applicationPassword)`, then reopened from its `dataRepresentation` in a fresh context: the right
  credential works; a wrong one, or one with a flipped bit, fails at key agreement (CryptoTokenKit
  `-3`, AKSError `-536362989`); no credential with `interactionNotAllowed` fails with `LAError -1004`;
  the right credential still works after two failures. **No Enclave rate limit was shown**, so tswap
  says the Enclave enforces the password and the slot is useless off this Mac and without it, never
  that the chip rate-limits guesses.
- **New shim entry points** (`tswap_se_wrap_v3`, `tswap_se_unwrap_v2`, each taking the 32-byte
  credential): an older `libtswapse.dylib` beside a newer tswap fails closed at the first call
  (`EntryPointNotFoundException`, mapped to "update libtswapse.dylib"), never falling back to the old
  entry points. The old three entry points are unchanged byte for byte.
- **Return codes:** `-6` a credential that isn't 32 bytes (checked before the Enclave is touched);
  `-7` a failed key agreement with a credential (a wrong password, or a blob from another Mac); `-8` an
  `LAError` (Touch ID or the login password was cancelled, failed or couldn't be asked). `-1` to `-5`
  keep their meanings.
- **No dialog without presence:** `interactionNotAllowed` is set whenever presence isn't required. The
  unwrap's signature carries no presence flag, so it first tries non-interactively and retries once,
  with a fresh context that may show Touch ID, only after `LAError -1004` (what a presence key gives).
  A password-only key never shows a dialog; a presence key costs one extra non-interactive attempt.
- **A stripped `TSSE` header** makes the slot look password-free, so it goes through a password-free
  unwrap, which refuses with that path's generic "Could not unlock with the Secure Enclave…" text
  instead of the TPM's stripped-header text (it can't tell the case apart). The password still
  protects the slot. Which unwrap depends on the presence choice recorded in `config.json`
  (`--with-touch` / `--no-touch`): a `--no-touch` slot uses `tswap_se_unwrap_no_interaction` (the old
  unwrap with the key restored under `interactionNotAllowed`, no credential), so a stripped password
  key fails at once instead of waiting for an application-password dialog nobody can answer (on a
  machine with no one at it, that wait never ends); a `--with-touch` slot, or one with no recorded
  choice (a slot made before the choice existed, which always had presence), keeps the old interactive `tswap_se_unwrap`, where the user at
  the machine can cancel the dialog. An older `libtswapse.dylib` without the new entry point fails
  closed for `--no-touch` slots ("update libtswapse.dylib together with tswap").
- **Copies tswap can't wipe:** the shim's Swift `Data(bytes:count:)` copy of the credential and the
  `LAContext`'s copy live until Swift and the system release them; with the interactive retry, a
  presence key has up to two of each during one unwrap. `agent start` and `broker unlock` say so on a
  Mac with a password Secure Enclave slot. tswap's own copy is zeroed after each call.
- **Tests:** `SecureEnclavePasswordTests` (every OS, through a fake shim) and
  `SecureEnclaveShimPasswordSourceTests` (the Swift source: flags, the `-6` check before the Enclave,
  no `evaluatePolicy`). `SecureEnclavePasswordRoundTripTests` run in the default and `--unit` runs:
  on **CI's macOS runner**, which has a Secure Enclave, they build the shim and run against the real
  Enclave (round trip, wrong password, flipped bit, empty credential, stripped header), and with
  `CI_REQUIRE_SE=1` they fail instead of skipping; elsewhere they return early with a "SKIPPED" line.
  `SecureEnclavePasswordHardwareTests` (`Category=SecureEnclave`, with Touch ID) is the owner's manual
  check on the Mac.

### YubiKey: the KDF only

A YubiKey password slot (blob version 2) derives
`KEK_slot = HKDF-SHA256(ikm = response ‖ stretched, salt, info = "tswap/yubikey-slot/v2" ‖ slotId)`.
The YubiKey never sees the password, so nothing rate-limits guesses by someone who holds the key:
each guess costs one Argon2id (64 MiB, t = 3). `init` says so, and the password's length is the
defence.

### Dev/test: swtpm on the build machine

Besides the container setup above, the brief T17 TPM tests ran against a local swtpm (swtpm and
tpm2-tools 5.7 installed from Fedora's packages):

```
swtpm socket --tpm2 --tpmstate dir=<temp folder> --server type=tcp,port=2321 --ctrl type=tcp,port=2322 --flags not-need-init,startup-clear
TPM2TOOLS_TCTI=swtpm:host=127.0.0.1,port=2321 ./runtests.sh --tpm
```

The tests run only when `TPM2TOOLS_TCTI` names a
simulator (`./runtests.sh --tpm` sets swtpm at 127.0.0.1:2321 when neither variable is set) or `TSWAP_TEST_REAL_TPM=1` is set (#471); the six that
fail an authorisation or read the lockout need a simulator always.

Never point these tests at the machine's real TPM: the lockout test locks the TPM it runs on.

## Adding a backend

1. **Implement `IHardwareKeyService`** in `TswapCore/Vault/` (e.g. `TpmHardwareService`).
   `Unlock` reads the backend's own fields from `config` and returns the 32-byte master key.
   Ignore `chooseSerial` (single-device backends have no serials).
2. **Add the enum value + JSON name** in `Models.cs` (`HardwareBackend` already has `Tpm`
   and `SecureEnclave` with `"tpm"` / `"secure-enclave"` string mappings).
3. **Add any backend-specific `Config` fields** (additive, optional, `JsonIgnore` when null
   so other backends' configs are unaffected). Add golden-file tests in `ModelsTests`.
4. **Register it** in `TswapCli/Program.cs` at the marked call site:
   ```csharp
   var unlocker = new VaultUnlocker(yubiKeys, overrideKey: testKey,
       additionalBackends: [ new TpmHardwareService(...) ]);
   ```
   Guard by platform (`OperatingSystem.IsWindows()` / `IsLinux()` / `IsMacOS()`) as needed.
5. **Enrolment.** A backend that wraps or seals caller-generated bytes also implements
   `IHardwareEnrolmentService` (see "The enrolment seam" above): `Enrol` generates a random
   `KEK_slot`, protects it with the hardware and returns it with the backend's blob. `init`
   calls it and never touches the backend's own primitives. A derive-style backend like
   YubiKey does not implement it; the CLI derives its `KEK_slot` itself
   (`YubiKeySlotEnrolment`), and `create`'s hardware-entropy path stays YubiKey-specific.
6. **AOT:** implementations are native P/Invoke (Security.framework, or — as the Secure Enclave
   backend shows — a small native shim in another language exposing a C ABI), managed-only CNG
   APIs (Windows TPM's `System.Security.Cryptography.Cng` — no P/Invoke needed there at all), or
   a plain CLI shellout via `System.Diagnostics.Process` (YubiKey's `ykman`, Linux TPM's
   `tpm2-tools`). No reflection in any case — it stays AOT-clean. `dotnet publish -c Release`
   (AOT) is the CI tripwire.

## Redundancy and Phase 6

The YubiKey 1-of-2 XOR redundancy of the plain vault is intrinsic to having **two removable
tokens** — it does not generalise to a TPM or Secure Enclave soldered to one machine. For those,
redundancy is achieved at the fleet level: the Phase 6 "keyring of wrapped keys" gives each
machine its own wrapped slot for a shared vault key. Since brief T4 keyring vaults use the same
answer for YubiKeys: each key is its own slot, so a spare key is a second slot, not an XOR share.

That is why `IHardwareKeyService` is the same seam Phase 6 builds on — and, per
`MULTI_MACHINE_KEYING.md`'s two-layer slot wrap design, it needs **no interface change at
all**: `Unlock` already returns exactly what that design needs — 32 bytes, in the backend's own
idiom. Today those 32 bytes *are* the vault master key directly (single machine, `k = 1`,
today's shipped behaviour). Under Phase 6's keyring, the same 32 bytes become that machine's
slot key-encryption key (`KEK_slot`), and an AEAD layer above `IHardwareKeyService` — not
inside any backend — unwraps the shared vault key with it. Every backend implementation in this
file is already Phase-6-shaped; what's missing is the keyring layer above them, not a rewrite
of any of them.

**`MULTI_MACHINE_KEYING.md`** is the settled design for that key model: the keyring of wrapped
shares, why every alternative (escrow / XOR / Shamir / config-share) collapses into it, why the
Secure Enclave forces wrap/unwrap, and why `k ≥ 2` unlock is demoted to a rationale note (no
independent zero-friction second factor exists on any target platform today — TPM PIN/PCR
policy stays on the backlog on its own merits as standalone hardening, not as a threshold
ingredient). Read it before implementing further TPM/SE/YubiKey enrolment work.
See also `REFACTORING_PLAN.md` §Phase 6 for the mergeable on-disk format and threat model.

**The "unversioned wire format" caveat is resolved for keyring vaults (issue #154, brief T2
decision 3, option (b)).** Each backend's blob is now the machine slot's `hwBlob` inside the
keyring, and `KeyringFormat.KeyringFormatVersion` went 2 → 3 for it. That version is in every
slot's AEAD associated data (`MULTI_MACHINE_KEYING.md` §AAD binding), so it cannot be rewritten
without breaking every slot, and `KeyringCodec.Decode` rejects an unknown version with "created
by a newer tswap". Version 2 keyrings (YubiKey and recovery slots only, no `hwBlob`) still
decode and unlock; a keyring keeps its version for life, because re-labelling it would
invalidate every existing slot's AEAD. Since brief T4 a new machine or key joins as a one-key
YubiKey slot with a `hwBlob`, which a version 2 keyring cannot hold, so a version 2 vault takes
no new slots (see "YubiKey keyring slots" above). The legacy single-slot fields
`Config.SecureEnclaveWrappedKey` and `Config.TpmSealedKey` stay unversioned and are only read
for vaults made before keyring vaults; there is no automatic migration (re-create and re-add
your secrets).


