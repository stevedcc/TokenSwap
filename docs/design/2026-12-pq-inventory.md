# Post-quantum inventory (issue #487)

Every public-key dependency in tswap: what it protects, where that material is stored, and what someone who copies
a vault folder today could decrypt once a large quantum computer exists ("harvest now, decrypt later"). Then a plan,
in the order the NSA advisory of 2026-12-02 (PP-26-4956, as summarised in #487; the advisory itself was not read for
this record) asks for: data at rest in synced folders first, signatures late.

Read against `main` at 1d59eab (2026-12-04); review rounds 1 to 9 of PR #494 folded in; row 4 also notes #508 (main 62b4565, 2026-12-05), and
rows 1 and 2 PR #510 (merged to main as 36e7282 on 2026-12-05; #510 claims checked there). Every row cites the lines it rests on. Related: #442 (the password pairing decision, option A, and the hybrid ML-KEM wrap), #498 (the pending slot
private key in `config.json`), #499 (the request and approve files' lifecycle); both fixed in 0.3.4 by PR #510.

## Terms

- **K_v**: the vault key, 32 random bytes; every record key comes from it through HKDF.
- **KEK_slot**: a slot's 32-byte key-encryption key. Each machine slot stores `AES-256-GCM(KEK_slot, K_v || slot X25519
  private key)` (`TswapCore/Keyring/MachineSlotWrap.cs:29-36`, `TswapCore/Keyring/SlotPayloadWrap.cs:56-73`). What
  differs between slot kinds is only how KEK_slot is recovered.
- **Vault folder** (synced, shared or backed up): `keyring`, `records/`, `vault-password`, `record-format`
  (`TswapCore/RecordVaultStore.cs:43`, `:46`, `:63`, `:56`).
- **Config folder** (machine-local, but backed up): `config.json` and the `seen-*` files, which include a full copy of
  the keyring (`TswapCore/RecordVaultStore.Seen.cs:225`; `docs/security-model.md`, "Rolled-back files"). A
  single-file vault keeps `config.json` and `secrets.json.enc` here (`TswapCore/Storage.cs:37-38`). A **legacy
  single-slot** TPM or Secure Enclave vault (made before keyring vaults) keeps its hardware wrap of the vault master key (that
  vault's equivalent of K_v) in `config.json`'s `TpmSealedKey` or `SecureEnclaveWrappedKey` (`TswapCore/Models.cs:67-82`): still read, never
  migrated.
- **Shor**: breaks RSA, finite-field and elliptic-curve discrete logs (X25519, P-256) given the public key. **Grover**
  roughly halves symmetric key strength; AES-256, HMAC-SHA256 and HKDF-SHA256 stay out of reach, AES-128 drops to a
  nominal 64 bits of serial quantum work, which is not considered practical.

The key point for the public-key rows: Shor needs **the public key**. A ciphertext made with RSA-OAEP or ephemeral
ECDH can't be opened by Shor unless the recipient's public key is also in hand. Several rows turn on whether that
public key is ever written down.

## Method: each row judged twice

Each row answers two questions.

- **Classical, today:** what must an attacker combine (which files, keys, hardware, access) to get K_v or the secret
  now, with no quantum computer? For example, up to 0.3.3 the approve file plus a copy of the joining machine's
  `config.json` from the pending window (backups kept one) gave K_v (#498; fixed in 0.3.4 by PR #510, but 0.3.3
  copies the sweep can't reach still do: see "What a harvested vault folder gives" below).
- **Post-quantum, later:** what stored or recorded material yields K_v once a quantum computer exists (harvest now,
  decrypt later)?

The first pass of this record asked only the second question, and so missed #498: a public-key wrap whose private key
sat in plain text next door. The table's "Classical today" column is the first question's short answer; the row
sections give the detail.

## The confirmed table

"Exposed" (the Verdict column, post-quantum) means: the stored material, plus a quantum computer later, yields K_v.
Details and sources per row follow.

| # | What | Algorithm | Stored where | Classical today | Verdict (post-quantum) |
|---|---|---|---|---|---|
| 1 | Enrolment approve file (`slot approve` → `slot accept`) | X25519 ephemeral-static ECDH, HKDF-SHA256, AES-256-GCM | `approve.json`, wherever the person carries it; the joining machine's enrolment folder and the host's staging folder for `slot enrol --via` | needs the approve file + that request's private key: the joining machine's `config.json` while pending, or any backup of it (#498; fixed in 0.3.4 by PR #510 for new requests; 0.3.3 copies outside the config folder, or ones the sweep only noted, keep the key) | **Exposed**: both public keys are in the file |
| 2 | Machine slots' long-term X25519 key pair | X25519 | Public key in the clear in the synced `keyring`; private key inside the slot's AES-256-GCM wrap | needs a copy of that machine's `config.json` from the pending window, or a backup of it (#498; fixed in 0.3.4 by PR #510 for new requests; 0.3.3 copies outside the config folder, or ones the sweep only noted, keep the key); K_v also needs the approve file (row 1) | **Not exposed** alone (no keyring slot is wrapped to it); the static half of row 1 |
| 3 | Recovery slot | as row 1 | Synced `keyring`: the ephemeral public key and the wrap; the recovery public key is never written | needs the recovery key + the keyring, by design; no revocation (#128) | **Not exposed**, by construction (only the recovery private key yields the public key); no test pins this yet (plan item 2) |
| 4 | Linux TPM slots | TPM sealed object under an ECC P-256 storage primary (RSA-2048 for v0.2.0 slots); child protected by AES-128-CFB, HMAC-SHA256 | Synced `keyring` (`HwBlob`), or `config.json`'s `TpmSealedKey` in a legacy vault: the sealed object's public and private areas, no public key | needs code running as the user on that machine (+ the vault password if set); before 0.3.4, a bus capture of a discrete TPM during a seal or an unseal (fixed by #508; an active interposer: #502) | **Not exposed** at rest (symmetric seed inside the TPM); since #508 a recorded bus trace rests on the P-256 (or RSA-2048) salt (and, for a password slot's unlock, on the vault password; a recorded seal of a password slot still yields the stretched password) |
| 5 | Windows TPM slots | RSA-2048 OAEP-SHA256 to a non-exportable PCP key | Synced `keyring` (`HwBlob`), or `config.json`'s `TpmSealedKey` in a legacy vault: key name and RSA ciphertext | needs code running as the user on that machine (+ the vault password if set) | **Conditionally exposed**: needs the PCP public key, which is on that machine, not in the folder; the vault password doesn't help |
| 6 | Secure Enclave slots | P-256 ephemeral-static ECDH, HKDF-SHA256, AES-256-GCM | Synced `keyring` (`HwBlob`), or `config.json`'s `SecureEnclaveWrappedKey` in a legacy vault: the key's `dataRepresentation` and the ECIES package | needs code on that Mac (no-touch: any account; with touch: Touch ID or the login password) (+ the vault password if set) | **Conditionally exposed, treat as exposed**: depends on whether `dataRepresentation` holds the public key (unverified) |
| 7 | YubiKey OTP slots, legacy YubiKey pair slots | HMAC-SHA1 challenge-response; HKDF-SHA256 or PBKDF2-SHA256 | Synced `keyring` (`HwBlob`: serial, challenge, salt); pair slots: XOR share in `config.json` | OTP: needs the key plugged in (+ touch, + password if set), and one captured response works for good; pair: both keys, or one key + the XOR share in `config.json` | **Not exposed** |
| 8 | FIDO2 hmac-secret slots | hmac-secret (HMAC-SHA256 in the authenticator), HKDF-SHA256; CTAP's PIN/UV channel is ECDH P-256 per session | Synced `keyring` (`HwBlob`): AAGUID, serial, PRF input, rp id, credential id | needs the key, its PIN and a touch (+ password if set) | **Not exposed** at rest; a USB/NFC recording of an unlock could be broken later |
| 9 | Vault password, `vault-password` file, export files | Argon2id, HKDF-SHA256, HMAC-SHA256, AES-256-GCM; export v1: PBKDF2-SHA256 | Vault folder; export files wherever written | vault password, `vault-password` file: needs K_v (the verifier is keyed to it), or a YubiKey/FIDO2 password slot's key in hand, then offline guessing; export file: only a copy, then offline guessing on its passphrase | **Not exposed** (as strong as the vault password, or for an export file its own passphrase under a cheaper KDF) |
| 10 | Records, names, fingerprints; legacy single-file vault | AES-256-GCM, HMAC-SHA256, HKDF-SHA256; legacy PBKDF2-SHA256 | `records/` (synced); `secrets.json.enc` (config folder) | needs K_v | **Not exposed** |
| 11 | Broker HTTPS forwarder | OS TLS: key exchange and the upstream's certificate signatures | Nothing stored; credentials travel in request headers | needs a certificate the system trusts for the upstream, or the broker's memory | **Exposed in transit** where a classical key exchange is negotiated |
| 12 | Broker ssh-agent: the user's keys, and the session-bind host-key check | Ed25519, ECDSA P-256/384/521, RSA | Private keys as ordinary secrets (row 10) | needs the agent socket, a session bound by an allowed host (its host key signs the bind) and that session's own userauth request | **Plan only** (signatures); post-quantum keys not yet accepted |
| 13 | Release signing, build provenance, notarisation | RSA-4096 (Authenticode), RSA-2048 (Developer ID), ECDSA P-256 (Sigstore, notary API key) | Signatures on release files | needs the CI secrets + the owner's TOTP code (Windows), the CI secrets (macOS), a run of `release.yml` (provenance) | **Plan only** |
| 14 | Agent and broker sockets, `broker forward` relay | none | — | needs code running as the user | **Not applicable** |

Also carried by hand, with nothing new in it: the `slot request` file (the requester's X25519 public key and its
hardware blob, `TswapCore/Keyring/SlotEnrolmentFile.cs:50-52`) and the `slot accept` receipt (the finished slot:
public key, wrap under the joiner's KEK_slot, hardware blob, `TswapCore/Keyring/SlotReceiptFile.cs:24-33`), which is
exactly what the keyring holds for that slot.

### What a harvested vault folder gives a future quantum attacker

From the vault folder (or its sync provider, or a backup) **alone**: nothing, as far as the code shows, provided that

- no approve file was ever left in it (row 1);
- the Secure Enclave's `dataRepresentation` does not hold its public key in the clear (row 6, unverified); and
- the attacker never also obtains a Windows TPM slot's PCP public key (row 5).

Rows 5 and 6 rest on a weak footing: their safety depends on a **public** key that is merely not written next to the
ciphertext, and nothing treats it as secret. Row 3 is different: the recovery public key exists only in the run that
creates the recovery slot (`init`, or `migrate --to-records` of a plain XOR vault, `TswapCli/RecordMigration.cs:133`,
`:376-380`) and is derivable only from the recovery private key, and whoever holds that needs no quantum computer.
Its safety is by construction. The property to keep is "tswap never writes the recovery public key"; no test pins it
yet (`TswapTests/RecoverySlotWrapTests.cs:38-49` checks only that the slot stores the ephemeral key, not the
recovery key), so a test should (plan item 2).

#442's first-pass guess ("any X25519-wrapped slot: yes") is wrong for the keyring, where no slot is X25519-wrapped
except the recovery slot, but right for the approve file, the same construction with both public keys in it.

A copy of a **config folder** holds more (the legacy XOR share `RedundancyXor`, `TswapCore/Models.cs:63`; legacy
hardware wraps; a single-file vault's `secrets.json.enc`; a `seen-keyring` copy of the keyring), but one item breaks
something with no hardware: between `slot request` and `slot accept` the joining machine's `config.json` holds the
pending slot's X25519 private key in plain text (`TswapCli/Commands/SlotCommand.cs:199`, `:302`), which opens a
matching approve file with no quantum computer at all (#498). Accept clears it from `config.json` (`:921-923`), but
copies outlive that:

- any command that backs up `config.json` while a request is pending copies the key. Always: `init` (it names the
  pending request case, `TswapCli/Commands/InitCommand.cs:136-143`; `init --vault-dir`, `:490-495`), a re-run
  `slot request` (`SlotCommand.cs:207`, `:310`), and `slot accept --vault-dir` just before it saves the cleared config
  (`SlotCommand.cs:944-945`). When the config is a record-store config with a pending request (one `slot request` on
  a machine joined with `init --vault-dir` is enough: both request paths keep the record-store fields,
  `SlotCommand.cs:202`, `:305`, `:1052-1062`), also `vault move` (`TswapCli/Commands/VaultCommand.Move.cs:151`; no
  pending check, and it refuses only non-record-store vaults, `:59`), `slot add` and `recover` (`NewSlotWrite.cs:78`,
  from `SlotCommand.cs:1344`, `:1428`, `TswapCli/Commands/RecoverCommand.cs:121`), the `slot add --yubikey` re-enrol
  path (`SlotCommand.cs:1638`, from `:1132`), `slot merge` (`:1839`) and `vault merge`
  (`TswapCli/Commands/VaultCommand.cs:141`). The pending guard (`TswapCore/Vault/VaultUnlocker.cs:170`) fires only when
  `config.Keyring` is null, and a record-store `LoadConfig` composes the keyring from the vault folder
  (`TswapCore/RecordVaultStore.cs:220-227`), so it doesn't stop them; `recover` needs no hardware. (These six were
  traced by review rounds 4 and 5, not run.) `migrate --to-records` copies nothing: it refuses a pending single-file
  config (`TswapCli/RecordMigration.cs:77-78`; that guard has the same `Keyring is null` condition), and on a
  record-store config it reaches `FinishOrRefuse` (`:259-269`), which backs up nothing of `config.json`.
  Each backup is a new dated
  `config.json.bak-<UTC>` file (0600; Windows: the user's inherited ACL) that nothing deletes
  (`TswapCore/FileOwnership.cs:581-597`, via `TswapCore/Storage.cs:82-85`), so it keeps the key until removed by hand.
  A re-run request backs up the earlier request's key, which opens that request's approve file only if it was
  approved;
- a failed `slot enrol --via` keeps `<config folder>/enrol/<id>/approve.json`, and nothing removes it if the enrolment
  is then finished by hand: only `slot enrol`'s success path and `--fresh` delete the folder
  (`TswapCli/Commands/SlotEnrol.cs:423-426`, `:547`).

So "approve file + a pending key" can be met long after the enrolment, from one backed-up config folder (#498, #499).

**Fixed in 0.3.4 by PR #510 (brief T74).** The paragraphs above describe 0.3.3 and earlier. What 0.3.4 changes
(PR #510, merged as 36e7282; its own record is `docs/security-model.md`, "Enrolment files: the pending key and expiry"):

- **The pending key is sealed.** `slot request` seals the pending slot's private key under a key derived from the
  finished slot's own KEK_slot (its hardware, plus the vault password where the slot has one; AES-256-GCM, bound to
  the slot id, the public key and the request's window), and never writes it in plain text (`PendingSlotKeySeal`;
  `Config.PendingSlotPrivateKey` is `JsonIgnore(Always)`). In #510's words, `config.json`, its backups and copies,
  together with the approve file, "give `K_v` only to someone who can also use this machine's device (and knows the
  password)".
- **The sweep of 0.3.3 plain keys, and its reach** (`TswapCore/LegacyKeySweeper.cs` on main). It runs first in the
  enrolment commands (`slot request`, `approve`, `accept`, `merge`, `add`, `slot enrol`), `init` (both paths) and
  `tswap slots`, on the config folder in use. It strips the key from the live `config.json` and from every regular
  file beside it whose name starts with `config` (case-insensitive), rewriting each as the folder's owner (0600; on Windows the
  file keeps the user's inherited ACL); every
  new config backup leaves the key out. The live `config.json` refuses the command when the key can't be removed or
  checked (a read or write failure, a file that isn't JSON but mentions the key, a symbolic link whose target holds
  it, a file that changed meanwhile); an old copy only gets a note and may keep the key (a link, a non-regular file,
  one over 1 MiB, one it can't read, one that "isn't valid JSON but mentions PendingSlotPrivateKey", one that
  "changed while tswap was checking it": `LegacyKeySweeper.cs:53-57` on main). **Not reached:** copies in other folders, under other names, or as hard links to `config.json` (its
  own notice says so); backups taken off the machine (a backup tool, a synced or copied config folder); other
  machines' config folders; any config folder where none of those commands runs; and, inside the folder, any copy that only got a note.
- **Classical exposure of 0.3.3 material, independent of quantum computers.** Every plain pending key that ever
  existed under 0.3.3 is exposed to anyone who copied the config folder (or a backup of it) while it was there: with
  that request's approve file it gives K_v today, with no hardware (#498). Expiry doesn't help: it is a refusal by
  tswap, not a revocation. What to do: finish or restart every enrolment with both machines on 0.3.4 (0.3.3 request
  and approve files, and a request pending since 0.3.3, are refused); run `tswap slots` once per config folder; delete
  config copies and backups outside the config folder, any copy the sweep only noted, and every approve file made
  before 0.3.4, as #510's notice
  says ("delete them yourself, and every approve file made for this machine before tswap 0.3.4"). Since slots can't be
  revoked yet (#128), a copy that was already taken stays a way in.
- **Expiry.** Request and approve files carry a creation time and a validity (tswap writes 7 days; a reader accepts
  1 second to 30 days, `TswapCore/Keyring/EnrolmentValidity.cs` on main). The approve file's window is bound into the K_v wrap's
  associated data. The request file has no integrity of its own: the window that counts is this machine's copy in
  `config.json`, bound into the pending key's seal.
- **Deletion.** `slot accept` deletes the approve file it read and every `approve.json` kept in
  `<config folder>/enrol/`, after the joined config is saved and, on Unix, the folder fsynced (best effort,
  `UnixDirectoryFsync.TryFsync`, a no-op on Windows; `SlotCommand.cs:1088` on main); `slot request` deletes the kept
  ones too. It is best effort: a failed delete is a note and the accept still succeeds, and an accept interrupted
  between the save and the delete leaves the file. #510 cleans no folder: the host's staging folder after a failed
  `slot enrol --via` is still left to `slot stage <id> clean`.

The post-quantum exposure of a kept approve file (row 1) is unchanged until plan item 1.

**Classical access is permanent.** tswap can't remove a slot or change K_v yet (`docs/setup.md`, "There is no
revocation and no rotation of the vault key yet"; #128, #360). So anything that once yields a slot's KEK_slot keeps
opening every copy of the folder, including secrets added later: a lost YubiKey, one captured challenge-response or
hmac-secret output (both are the same at every unlock of that slot), a leaked recovery key, a KEK_slot read off a TPM
bus (before #508). Reprogramming a YubiKey stops the key answering, not a captured response.

## Row by row, with sources

### 1. The approve file

- `slot approve` calls `RecoverySlotWrap.Wrap(vaultKey, requesterPublicKey, ...)` (`TswapCli/Commands/SlotCommand.cs:610`):
  an ephemeral X25519 key pair (`TswapCore/Keyring/RecoverySlotWrap.cs:82`), ECDH with the requester's long-term public
  key (`:89`), HKDF-SHA256 to the KEK (`TswapCore/Keyring/RecoverySlotKek.cs:37-38`), AES-256-GCM over K_v
  (`RecoverySlotWrap.cs:97`).
- What the file holds (`TswapCore/Keyring/SlotEnrolmentFile.cs:105-120`; filled at `SlotCommand.cs:618-635`): format
  versions, vault id, k; the approver's **whole slot list** (`ExistingSlots`: every slot's id, public key, wrap, kind
  and hardware blob); the new slot's id, the requester's long-term public key (`NewSlotPublicKey`), the ephemeral public
  key (`NewSlotEphemeralPublicKey`), the wrap of K_v (`NewSlotWrapped`), the new slot's hardware blob and backend; and
  the approver's **`vault-password` file** when the vault folder has one (`VaultPassword`, `SlotCommand.cs:598-604`).
- The slot list and the `vault-password` file are in the synced vault folder anyway (`TswapCore/RecordVaultStore.cs:43`,
  `:63`), so the approve file's only new exposure is the X25519 wrap of K_v. That wrap has both ends of the ECDH beside
  it: Shor on either public key gives the shared secret and K_v.
- `slot accept` unwraps with the pending private key (`SlotCommand.cs:845`), which sits in plain text in the joining
  machine's `config.json` from `slot request` until accept (`SlotCommand.cs:199`, `:302`; cleared at `:921-923`), and
  in that config's backups after it (see "What a harvested vault folder gives" above). That is a classical exposure,
  tracked as #498 and fixed in 0.3.4 by PR #510 (see the backups section for what 0.3.3 left behind).
- Lifetime, as of 1d59eab (#499, fixed in 0.3.4 by PR #510: expiry, and best-effort deletion by `slot accept`; see
  the backups section): the hand-carried file stays wherever the person put it; `slot accept` doesn't delete it. tswap
  already tells people not to carry the request or approve file through a sync folder (`SlotCommand.cs:233`, `:681`).
  `slot enrol --via` keeps the files in the joining machine's `<config folder>/enrol/<id>/`, deleted on success (kept,
  with a note, if that delete fails) and kept on any failure (`TswapCli/Commands/SlotEnrol.cs:21-28`, `:542-550`); the host's staging folder is removed by
  `slot stage <id> clean`, whose failure is only a note (`SlotEnrol.cs:485-490`; `TswapCli/Commands/SlotStage.cs:116`).
  `slot stage <id> get approve` or `slot approve - -` run by hand at a terminal puts the file in scrollback; `slot enrol`
  captures stdout in both its modes (`SlotEnrol.cs:197`, `:272`, `:317`).
- In transit over SSH the file is protected by OpenSSH's key exchange, hybrid post-quantum by default since OpenSSH
  10.0 (`mlkem768x25519-sha256`; <https://www.openssh.org/txt/release-10.0>), if both ends are that new. The file
  itself is not.

### 2. The machine slot's long-term X25519 key pair

- Generated for every machine slot (`TswapCore/Keyring/SlotKeyPair.cs:46-57`, called at `TswapCli/Commands/InitCommand.cs:650`,
  `TswapCli/Commands/NewSlotWrite.cs:25`, `TswapCli/Commands/SlotCommand.cs:175`, `:273`, `TswapCli/YubiKeySlotEnrolment.cs:71`,
  `TswapCli/Fido2SlotEnrolment.cs:184`, `TswapCli/RecordMigration.cs:367`). The public key goes into the slot in the
  clear (`TswapCore/Keyring/Keyring.cs:69`), the private key into the AES-256-GCM payload
  (`TswapCore/Keyring/MachineSlotWrap.cs:33-35`).
- Unlocking a machine slot never uses it: the payload is unwrapped with KEK_slot and the private key is discarded
  (`TswapCore/Vault/VaultUnlocker.cs:1316-1320`, `:1426-1428`). No code wraps anything to an existing machine's public
  key today (the "re-wrap for any enrolled device offline" idea in `SlotKeyPair`'s comment is not implemented). Its
  only quantum relevance is row 1: the same public key is the static half of that machine's approve file.

### 3. The recovery slot

- Same construction as row 1, to the recovery public key (`TswapCli/Commands/InitCommand.cs:675-680`,
  `TswapCli/RecordMigration.cs:376-380`). The slot stores the **ephemeral** public key as `Slot.PublicKey`
  (`InitCommand.cs:679`) and the wrap. The recovery key pair's public half (`recoveryKeyPair.PublicKey`,
  `recovery.PublicKey`) is passed only to `RecoverySlotWrap.Wrap` and dropped; nothing writes it.
- The recovery **private** key is printed once, or with `init --recovery-key-out <file>` written to a new file
  (0600; Windows: current-user ACL) that must lie outside the vault and config folders (`TswapCli/RecoveryKeyFile.cs:10-35`).
- So Shor on the stored ephemeral key yields its private scalar, but finishing the ECDH needs the recovery public key,
  which exists only for whoever holds the recovery private key. Safe by construction while tswap never writes the
  recovery public key; a future "re-wrap the recovery slot" feature must not store it.

### 4. Linux TPM slots

- New slots seal KEK_slot as a TPM sealed data object under the owner hierarchy's storage primary, rebuilt at every
  unlock from the pinned template `ecc256:null:aes128cfb`, SHA-256 name algorithm, `restricted|decrypt`
  (`TswapCore/Vault/Interop/Tpm2ToolsInterop.cs:86-90`, `:181`; `TswapCore/Vault/LinuxTpmHardwareService.cs:55-61`;
  header bit `TswapCore/Keyring/TpmSlotBlob.cs:28-29`). Slots made by v0.2.0 use `rsa2048:null:aes128cfb` (`:88`).
- What is stored: the `tpm2_create` public and private outputs, length-prefixed (`Tpm2ToolsInterop.cs:222-230`), in
  the slot's `HwBlob` in the synced keyring, or in a legacy single-slot vault's `config.json` `TpmSealedKey`
  (`TswapCore/Models.cs:75-82`), where it seals the vault master key itself. The primary is never stored (`Tpm2ToolsInterop.cs:20-28`).
- Why a quantum computer doesn't help: a child's `TPM2B_PRIVATE` is encrypted and integrity-protected with keys
  derived (KDFa, label "STORAGE") from the **parent's seed value**, a symmetric secret held in the TPM, not from the
  parent's RSA or ECC key. See the TCG TPM 2.0 Library, Part 1 (Architecture), "Protected Storage"
  (<https://trustedcomputinggroup.org/wp-content/uploads/TPM2.0-Library-Spec-1.38-Errata-1.16-PUBLISH.pdf> and the
  reference code's `ComputeProtectionKeyParms`,
  <https://android.googlesource.com/platform/external/tpm2/+/android-8.1.0_r1/Object_spt.c>). The parent's asymmetric
  key matters only for importing duplicated objects and for salted sessions, neither of which tswap used before #508. The sealed
  object's own `TPM2B_PUBLIC` is a keyed-hash object: its `unique` field is a SHA-256 digest of a random seed and the
  data, not a public key. **Public material in the folder: none that Shor applies to.** Recovering the protection key
  offline means brute force against AES-128-CFB/HMAC-SHA256: Grover's nominal 2^64 serial steps, not practical, though
  below CNSA 2.0's AES-256 bar.
- The vault password (when set) is the object's auth value, checked by the TPM (`Tpm2ToolsInterop.cs:209`, `:308`); it
  is not mixed into KEK_slot (`TswapCore/Vault/TpmHardwareServiceBase.cs:45-57`). That doesn't matter here, since the
  blob isn't Shor-exposed.
- Classical, at time of use, before #508 (code at 1d59eab; what crossed the bus as recorded by T76 in
  `TswapCore/Vault/Interop/Tpm2ToolsInterop.cs:72-75` at main 62b4565): the key crossed the TPM bus in clear on both
  paths, as `TPM2_Create`'s first parameter on seal and as `TPM2_Unseal`'s response on unlock. For a password slot,
  the 32-byte stretched vault password crossed in clear on **seal** (the new object's `userAuth`, inside that same
  first parameter); on **unseal** it is only HMAC key material, and tpm2-tools' own unsalted session made one captured
  unseal an offline guessing oracle for it (one Argon2id per guess). tswap hands the password to tpm2-tools as the
  string `hex:` plus 64 hex digits (`Tpm2ToolsInterop.cs:209`, `:308`, `:332-350` at 1d59eab); the TPM sees the 32 raw
  bytes. The stretched password is the same for every slot of the vault
  (`TswapCore/VaultPassword/StretchedPassword.cs`: "which every backend and the agent use"), so a seal capture also
  supplied the password half of the vault's YubiKey and FIDO2 password slots; those slots still need their key's
  output. It needed a physical interposer on a discrete TPM's bus (the Infineon SLB 9665 of #261 is one; a firmware
  TPM such as Intel PTT has no external bus).
- **Fixed in main by #508 (brief T76, issue #501), shipping in 0.3.4:** seal and unseal now run through a salted,
  bound HMAC session with parameter encryption (`decrypt|encrypt`, AES-128-CFB), started with
  `tpm2_startauthsession --hmac-session -c <primary>`; the salt is encrypted to the primary the operation rebuilds, and
  there is no fallback to an unencrypted session (`TswapCore/Vault/Interop/Tpm2ToolsInterop.cs:72-87` at main
  62b4565). A passive bus capture no longer yields the key or the password. Open: an **active** interposer could
  substitute the salt key; pinning the primary's name is #502 (done in 0.4.1:
  [hardware-backends.md](hardware-backends.md#linux-tpm-the-primarys-name-502)).
- Post-quantum, for a recorded bus trace (new since #508): the session's protection rests on the salt, which is
  encrypted to the storage primary, ECC P-256 (RSA-2048 for v0.2.0 slots), whose public key crosses the bus when the
  primary is rebuilt. Shor later gives the salt, and with it the session key: the session is bound to the primary,
  whose auth value is empty (`Tpm2ToolsInterop.cs:327` at main), so the salt is the whole secret. What that opens
  depends on what was recorded (TCG TPM 2.0 Library, Part 1, "Session-based encryption", which covers only a
  command's first parameter and a response's first parameter, and "HMAC computation", whose key is the session key
  plus the entity's auth value; and, for a session that also authorises the command, `sessionValue` is
  `sessionKey ∥ authValue`, from which the CFB key and IV come; Part 3, `TPM2_Create`'s `inSensitive` and
  `TPM2_Unseal`'s `outData`;
  <https://trustedcomputinggroup.org/resource/tpm-library-specification/>):
  - a recorded **unseal** (every unlock). A password-free slot: KEK_slot (in a legacy single-slot vault, the vault
    master key), from the parameter-encrypted response (`encrypt`, `Tpm2ToolsInterop.cs:79`, `:349` at main). A
    password slot: the same session authorises `TPM2_Unseal` (`:356` at main), so its `sessionValue` is
    `sessionKey ∥ authValue` and the response is keyed by the session key **and** the stretched password (tpm2-tss'
    `iesys_compute_session_value` in `esys_iutil.c`; `docs/design/hardware-backends.md`, "Encrypted sessions (#501)",
    at main: "ESYS sets `sessionValue` to the session key followed by the auth of" the entity). The salt alone gives
    an offline guessing oracle for that password (the recorded HMAC: one Argon2id per guess); KEK_slot follows only
    if the guess is right. Against a recorded **unseal**, then, a Linux TPM password slot has the property plan
    item 4 ("Option A") wants for Windows TPM and Secure Enclave **password** slots: the hardware key's break leaves
    a password guess per try. Not against a recorded **seal**, which (next bullet) still gives the stretched password
    itself. Option A's construction can be stronger: the password need only key a local KDF,
    so its property holds against a recorded seal too, provided item 4 also stops handing the password to the device
    as its usage auth (`PCP_USAGEAUTH`, `.applicationPassword`), as rows 5 and 6 do today (relevant to plan item 6,
    which would reuse the Linux construction on Windows);
  - a recorded **seal** (`init --tpm`, `slot add --tpm`, `slot request --tpm`, `recover --tpm`,
    `TswapCli/Commands/RecoverCommand.cs:24-26`, `:99`): the session authorises the parent, whose auth is empty, so
    `inSensitive` rests on the salt alone: the key being sealed and, for a
    password slot, the stretched password itself, both in `TPM2_Create`'s parameter-encrypted `inSensitive`
    (`decrypt`, `:78`, `:202-217` at main).
  Either needs a physical recording at the time, as for FIDO2 (row 8), not a copy of the folder.

### 5. Windows TPM slots

- `PlatformCryptoProviderInterop` creates a fresh, non-exportable RSA-2048 key in the Microsoft Platform Crypto
  Provider for each slot and encrypts KEK_slot to it with RSA-OAEP-SHA256
  (`TswapCore/Vault/Interop/PlatformCryptoProviderInterop.cs:60`, `:128-137`, `:364-369`, `:381-390`;
  `TswapCore/Vault/WindowsTpmHardwareService.cs:52-59`).
- Stored: a 4-byte length, the key's name, the ciphertext (`PlatformCryptoProviderInterop.cs:150-155`), in the slot's
  `HwBlob` (synced keyring), or in a legacy single-slot vault's `config.json` `TpmSealedKey` (`TswapCore/Models.cs:75-82`),
  where it wraps the vault master key itself. The RSA public key is **not** in the blob.
- Quantum exposure: Shor on the modulus gives the private key and so KEK_slot. The modulus is not in the folder, so a
  folder copy alone is not enough. But it is public material: any process running as that Windows user can open the
  key by name (the name is in the folder) and read its public half, and the machine's key store and its backups hold
  it. An attacker who once had code running as that user, or a profile backup, plus the folder, wins later.
- The vault password does not help: it is the key's `PCP_USAGEAUTH` (`WindowsTpmHardwareService.cs:57-59`;
  `docs/design/hardware-backends.md` "The vault password per backend"), enforced by the TPM on use. Shor skips the TPM.

### 6. Secure Enclave slots

- The Swift shim creates a `SecureEnclave.P256.KeyAgreement.PrivateKey`, makes an ephemeral software P-256 key, ECDH,
  HKDF-SHA256 (empty salt, info `tswap-secure-enclave-wrap-v1`), AES-256-GCM over KEK_slot
  (`TswapCore/Vault/Interop/swift/TswapSecureEnclave.swift:35-36`, `:54-77`, `:259-284`; unwrap `:152-170`).
- Stored: a 4-byte length, the Enclave key's `dataRepresentation` (about 430 bytes), then the package
  `ephemeral public key (65) || nonce || ciphertext || tag`
  (`TswapCore/Vault/Interop/AppleSecureEnclaveInterop.cs:17-18`, `:176-177`, `:260-266`), in the slot's `HwBlob`
  (synced keyring), or in a legacy single-slot vault's `config.json` `SecureEnclaveWrappedKey`
  (`TswapCore/Models.cs:67-74`), where it wraps the vault master key itself.
- Quantum exposure: Shor on the ephemeral public key gives its private scalar; finishing the ECDH needs the Enclave
  key's public key. tswap stores no separate copy. Whether Apple's `dataRepresentation` contains the public key in the
  clear is **not documented and not verified here** (no Mac in this check). If it does, the slot is exposed. The
  public key is also not a secret on the Mac (CryptoKit hands it to any caller that loads the blob there).
- The vault password, when set, is the key's `.applicationPassword`, enforced by the Enclave
  (`TswapCore/Vault/SecureEnclaveHardwareService.cs:49-57`); like row 5, Shor bypasses it.

### 7. YubiKey OTP slots and legacy pair slots

HMAC-SHA1 challenge-response to the key (`TswapCore/Keyring/YubiKeySlotKek.cs:53`), HKDF-SHA256 to KEK_slot (`:87`; a
password slot mixes the stretched password in, `:106`). The blob holds serial, challenge, salt and the touch flag
(`TswapCore/Keyring/YubiKeySlotBlob.cs`). The challenge is fixed per slot, so the response is too: a process that
once reads it (a no-touch key plugged in is enough) holds that slot's KEK input for good. A legacy pair slot (keyring version 2) derives KEK_slot from two keys'
responses with PBKDF2-SHA256 (`TswapCore/Crypto.cs:33-45`) and an XOR share kept in `config.json` (`TswapCore/Models.cs:63`,
read at `TswapCore/Vault/YubiKeyHardwareService.cs:113-114`). Symmetric
throughout.

### 8. FIDO2 hmac-secret slots

- KEK_slot = HKDF-SHA256 over the authenticator's 32-byte hmac-secret output, with the PRF input as salt; a password
  slot mixes in the stretched password (`TswapCore/Keyring/Fido2SlotKek.cs:31-55`; salt transform
  `TswapCore/Keyring/Fido2Prf.cs:20-26`).
- The blob holds AAGUID, serial, PRF input, rp id and credential id (`TswapCore/Keyring/Fido2SlotBlob.cs:11-15`). No
  credential public key and no attestation are stored by tswap. The credential id is opaque to tswap; CTAP leaves its
  content to the authenticator (some wrap the credential symmetrically, some may embed its public key). Nothing at
  rest depends on that key either way: the hmac-secret is a symmetric secret inside the authenticator.
- In transit: CTAP 2.1's PIN/UV auth protocol agrees a shared secret with ECDH P-256, and the hmac-secret salt and
  output travel encrypted under it (FIDO CTAP 2.1, "hmac-secret" extension and "PIN/UV Auth Protocol",
  <https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-errata-20220621.html>).
  tswap drives this through the Yubico SDK (`TswapCore/Vault/Fido2/SdkFido2Session.cs:181-186`), libfido2 or
  `webauthn.dll`, limited to USB and NFC (`TswapCore/Vault/Fido2/WebAuthnFido2Keys.cs:242`). A recorded exchange plus
  Shor gives the output, which is the same for every unlock of the slot, so it yields a password-free slot's
  KEK_slot. That needs a USB or NFC recording at unlock time: not a harvest-the-folder risk.

### 9-10. The symmetric parts

- Vault password: Argon2id with the parameters recorded in the `vault-password` file (`TswapCore/VaultPassword/VaultPasswordKdf.cs:10-13`,
  default 64 MiB, t = 3 at `:13`; the stretch calls `TswapCore/ExportCrypto.cs:103-117` at `:78`). The file's verifier
  and key check are HMAC-SHA256 under HKDF keys from K_v (`TswapCore/VaultPassword/VaultPasswordFile.cs:10-14`).
- Export files: PBKDF2-SHA256 for version 1 (`TswapCore/ExportCrypto.cs:128`); for versions 2 and 3, Argon2id with
  the parameters the file carries (read at `:129-130`), which tswap writes as 19 MiB, t = 2 (`:31-33`, `:103-117`), cheaper than the vault password's 64 MiB, t = 3 (`VaultPasswordKdf.cs:13`); AES-256-GCM.
- Records: per-record keys by HKDF-SHA256 from K_v (`TswapCore/Keyring/RecordKeyDerivation.cs:32`, `:51`),
  AES-256-GCM (`TswapCore/Keyring/SecretRecordCodec.cs:198-201`). Record file names: HMAC-SHA256
  (`TswapCore/Keyring/FilenameHasher.cs:50`). Fingerprints: HMAC-SHA256 (`TswapCore/Fingerprints/Fingerprinter.cs:38`).
- Classical today, item by item. The `vault-password` file's verifier and key check are keyed to K_v
  (`TswapCore/VaultPassword/VaultPasswordFile.cs:10-14`), so the file alone allows no guessing; whoever has K_v, or
  holds the key of a YubiKey or FIDO2 password slot, can guess the vault password offline at one Argon2id per try
  (the slot's wrap checks each guess: `TswapCore/Keyring/YubiKeySlotKek.cs:94-106`, `TswapCore/Keyring/Fido2SlotKek.cs:41-49`).
  An export file needs nothing else: its key comes from its passphrase alone (`TswapCore/ExportCrypto.cs:126-132`;
  PBKDF2 for version 1, Argon2id with the file's own parameters for versions 2 and 3, written as 19 MiB, t = 2, `:31-33`), so a copy of it is an offline
  guessing target on its own.
- Legacy single-file vault: PBKDF2-SHA256 and AES-256-GCM (`TswapCore/Crypto.cs:33-45`, `:62-64`). All 256-bit keys.

### 11. The broker's HTTPS forwarder

`HttpBrokerForwarder` uses `SocketsHttpHandler` with the platform TLS stack and no group settings of its own
(`TswapCore/Broker/HttpBrokerForwarder.cs:52-65`, `:83`); upstreams must be `https://` (`TswapCore/Broker/BrokerPolicy.cs:369-370`).
Two public-key uses sit in TLS: the key exchange, whose recording can be broken later (harvest now, decrypt later,
credential included), and the upstream's certificate signatures, which need a quantum computer at connection time.
Whether the key exchange is hybrid post-quantum is decided by the OS library and the upstream:

- Linux: OpenSSL 3.5's default TLS key shares are `X25519MLKEM768` and `X25519`
  (<https://openssl-library.org/news/openssl-3.5-notes/>). .NET is expected to use OpenSSL's defaults; **not verified
  with a capture**, and distribution crypto policies can change the list.
- Windows: Schannel supports `X25519MLKEM768` on Windows 11 24H2/25H2 from KB5089573, Windows 11 26H1 from KB5095091
  and Windows Server 2025 from KB5099536, **not enabled by default** (Microsoft, "Windows TLS 1.3 and post-quantum
  crypto FAQ", 2026-09-14,
  <https://techcommunity.microsoft.com/blog/post-quantum-crypto-tech-blog/windows-tls-1-3-and-post-quantum-crypto-faq/4556389>).
- macOS: **not verified** which Apple TLS path .NET's `SslStream` uses and whether it offers a hybrid group.

The broker's template client talks to the broker over a Unix socket (`TswapCore/Broker/Templates/BrokerTemplateClient.cs:22-27`), no TLS.

### 12. ssh-agent keys

- The broker's ssh-agent signs with the user's stored keys: Ed25519, ECDSA P-256/384/521, RSA
  (`TswapCore/Broker/SshAgent/SshKeys.cs:7`, `TswapCore/Broker/SshAgent/SshPublicKey.cs:53-57`), and refuses any other
  key type (`SshPublicKey.cs:7-10`).
- It also checks `session-bind@openssh.com`: the host-key signature is verified with the presented host key
  (`TswapCore/Broker/SshAgent/SshAgentSession.cs:133`), and that key's fingerprint is then matched against the
  policy's allowed host keys (`:137`).
- Both are signatures: a forgery needs a quantum computer at the time of the session. The users' public keys are
  already on the servers.
- OpenSSH now has a post-quantum user key type: experimental `mldsa44-ed25519` keys in OpenSSH 10.4 (2026-07-06), the
  `ssh-mldsa44-ed25519` signature algorithm enabled in 10.6 (2026-10-06), and allowed as a CA signature algorithm in
  10.6p2 (2026-11-05) (<https://www.openssh.org/releasenotes.html>). tswap's agent refuses such keys today, so a user
  who moves to one can't keep it in tswap (plan item 8).

### 13. Release signing (checked on the v0.3.3 release files, 2026-12-04)

- Windows: `ssign` signs `tswap.exe` with the Certum key (`.github/workflows/release.yml:478`,
  `contrib/packaging/sign-windows.sh:164`). The Authenticode blob of the released `tswap.exe`, parsed with OpenSSL:
  leaf RSA-4096 (`sha256WithRSAEncryption` from "Certum Code Signing 2021 CA", itself RSA-4096), SHA-256 message
  digest, RSA timestamp countersignature (`sha384WithRSAEncryption`).
- macOS: `codesign --options runtime --timestamp` with the Developer ID Application identity
  (`contrib/packaging/sign-macos.sh:132`). The CMS blob in the released `tswap` and `libtswapse.dylib`: leaf RSA-2048,
  `sha256WithRSAEncryption`, chain to Apple's RSA-2048 roots. The `.pkg`'s Developer ID Installer signature and the
  notarisation ticket were **not checked**. Notarisation authenticates the workflow to Apple with an App Store Connect
  API key (`.p8`, ES256 JWT; `contrib/packaging/sign-macos.sh:210-227`): a credential, protecting nothing a user holds.
- Build provenance: `actions/attest` (`.github/workflows/release.yml:653-668`, `:713`). The attestation bundle for
  `tswap-win-x64.zip` (`gh attestation download`): Sigstore bundle v0.3, DSSE, leaf certificate from
  `sigstore-intermediate` with an ECDSA P-256 key, signed `ecdsa-with-SHA384`. Sigstore's post-quantum work is under
  way (<https://blog.sigstore.dev/post-quantum-2025/>).

All are signatures or authentication: nothing in them is decrypted later, and a forgery needs a quantum computer at
the time it is checked. Plan only: follow the vendors (Certum, Apple, Sigstore) to ML-DSA or composite signatures.

### 14. Local transports

The agent listens on a Unix socket (`TswapCore/Agent/AgentServer.cs:132`) or a named pipe on Windows; `broker forward`
accepts only a literal loopback address (`TswapCore/Broker/BrokerTcpRelay.cs:35-52`). No cryptography.

## ML-KEM on the three platforms

| | .NET 11 `System.Security.Cryptography.MLKem` | Native alternative |
|---|---|---|
| Linux | OpenSSL 3.5.0 or later (ML-KEM-512/768/1024) | — |
| Windows | CNG. Microsoft's .NET table says "Windows 11 Insiders (Latest)"; Microsoft's 2025-11-18 post says generally available in Windows 11 24H2/25H2 and Windows Server 2025 with the November 2025 update (the post links KB5068861, the Windows 11 update; Server 2025's own update not checked). Windows 10: none | — |
| macOS | **Not supported** (Apple ❌ in Microsoft's table; the same page says OpenSSL support on macOS was removed in .NET 10) | CryptoKit `MLKEM768`, `MLKEM1024` and the hybrid `XWingMLKEM768X25519`, and **`SecureEnclave.MLKEM768`**, on macOS 26 and later, reachable through tswap's existing Swift shim |

Sources: "Cross-platform cryptography", Post-quantum cryptography section (updated 2026-11-25),
<https://learn.microsoft.com/dotnet/standard/security/cross-platform-cryptography>; "Post-quantum cryptography APIs now
generally available on Microsoft platforms" (2025-11-18),
<https://techcommunity.microsoft.com/blog/microsoft-security-blog/-/4469093>; Apple, `SecureEnclave.MLKEM768`
(macOS 26.0+), <https://developer.apple.com/documentation/cryptokit/secureenclave/mlkem768>; Apple, "Enhancing your
app's privacy and security with quantum-secure workflows",
<https://developer.apple.com/documentation/cryptokit/enhancing-your-app-s-privacy-and-security-with-quantum-secure-workflows>.
`MLKem.IsSupported` tells at run time.

**Fallback when the platform lacks it:** BouncyCastle.Cryptography 2.7.0, already a pinned direct dependency of
TswapCore (`TswapCore/TswapCore.csproj:51`, `TswapCore/packages.lock.json`), ships a managed ML-KEM (`MLKemKeyPairGenerator`,
`MLKemEncapsulator`, `MLKemDecapsulator`), and also HQC and Classic McEliece (`HqcKemGenerator`, `CmceKemGenerator`):
type names checked in the restored 2.7.0 assembly. That covers macOS before 26, Windows 10, and Linux with OpenSSL
older than 3.5, and gives the "diverse assumptions" option (#442: a code-based KEM beside the lattice one) on every
OS. Its costs: a managed implementation without the OS vendor's side-channel review, and NativeAOT trimming to prove
in the spike. ML-KEM is deterministic from its 64-byte seed (FIPS 203), so keys made by one provider should open
under another; the spike must pin that with a cross-provider test, as `SlotKeyPairTests` pins X25519 against Rebex.

A hybrid wrap must stay decryptable on every machine of a fleet, so it can't depend on the OS of the machine that
wrote it: either always use one implementation that runs everywhere (BouncyCastle), or the OS one where present with
BouncyCastle as the reader of last resort.

## The plan, in priority order

Rule from the inventory: a hybrid KEM helps only where tswap holds the KEM's private key under something that is
itself quantum-safe. For a hardware-bound slot whose hardware key is RSA or ECC (rows 5, 6), adding ML-KEM in software
moves the problem, since the ML-KEM private key would be wrapped by the same hardware key; there the fixes are a
post-quantum key in the hardware (Secure Enclave on macOS 26) or #442's option A (KEK_slot needs the hardware **and**
the password).

The order is by risk: what is exposed first, then what is conditionally exposed, then transit, then signatures and
hardening. Item 8 (post-quantum ssh keys) sits before the hardening items because users are moving to those keys
now and can't keep them in tswap. Item 2 comes early because it is cheap and pins a verdict this record relies on.

1. **Hybrid wrap for the approve file** (row 1, exposed). `slot request` also makes an ML-KEM-768 key pair (or
   ML-KEM-1024 per CNSA 2.0) and puts the encapsulation key in the request; `slot approve` encapsulates to it and
   combines both shared secrets in the KDF, binding the ciphertexts and public keys (an X-Wing-style combiner);
   `slot accept` decapsulates with the pending key. New request/approve format versions; an older tswap refuses them
   clearly (today's readers refuse unknown versions, `TswapCore/Keyring/SlotEnrolmentFile.cs:165-168`, `:201-205`).
   The file lifecycle is #499 and the pending private key in `config.json` is #498, both fixed in 0.3.4 by PR #510
   (approve files expire and are deleted on accept, best effort; the host's staging folder after a failed
   `slot enrol --via` is still left to `slot stage <id> clean`).
2. **A test that the recovery public key is never written** (row 3). Derive the public key from the recovery key
   `init` printed or wrote (`X25519DiffieHellman.ImportPrivateKey(...).ExportPublicKey()`), and assert that neither
   its raw bytes, its base64 nor its hex appear in `config.json`, the keyring, `seen-keyring`, stdout or the
   `--recovery-key-out` file; the same for `migrate --to-records`. Search hex in upper and lower case, and decode
   base64 fields before searching (a single-file keyring vault keeps its keyring only inside `config.json`'s base64
   `Keyring`, `TswapCore/Models.cs:91-106`). Two positive controls: the imported private key must open the
   recovery slot to the K_v the test holds (so the derived public key is the right one), and the same search must find
   the recovery slot's stored ephemeral public key in each place that holds the keyring (the keyring file,
   `seen-keyring`, or the decoded `Keyring` in `config.json`), so a search that looks in the wrong place fails.
3. **Secure Enclave check** (row 6), cheap and first among the hardware items: on a Mac, search a slot's
   `dataRepresentation` for the Enclave key's public key in each encoding (65-byte uncompressed `x963Representation`,
   64-byte raw, 33-byte compressed), and record the answer here.
4. **Option A for Windows TPM and Secure Enclave password slots** (rows 5, 6; #442). Derive KEK_slot from the
   hardware-recovered secret **and** the stretched password (HKDF over both, as the YubiKey and FIDO2 slots already
   do), so a Shor break of the hardware key leaves an Argon2id guess per try. Decide whether the password also stays
   the device's usage auth (`PCP_USAGEAUTH`, `.applicationPassword`): keeping it keeps the TPM's dictionary-attack lockout
   (and the Enclave's rate limit, if it has one: not established) but
   puts the stretched password into a device call that a recording could later expose. New blob flag bits; older
   tswap refuses. Warn about existing password-free slots of these kinds and name the repair.
5. **A post-quantum Secure Enclave key** (row 6): on macOS 26 and later, add a `SecureEnclave.MLKEM768` key beside the
   P-256 one and derive KEK_slot from both shared secrets: a true hybrid inside the Enclave, no password needed. Older
   macOS: item 4 only.
6. **Windows TPM without the RSA wrap** (row 5), only if item 4 is not enough: seal KEK_slot as a TPM2 sealed object
   through TBS (the Linux construction), whose protection is the TPM's symmetric seed. Larger work; decide after
   item 4.
7. **Broker TLS** (row 11): document which OS versions negotiate a hybrid group, and how to enable it on Windows
   (`Enable-TlsEccCurve -Name "X25519_MLKEM768" -Position 0`, per Microsoft's FAQ above, which warns that without
   `-Position 0` the hybrid group may not be negotiated). Verify Linux and macOS with a capture against a
   hybrid-capable upstream. tswap can't force the upstream.
8. **Post-quantum ssh keys in the agent** (row 12): accept `mldsa44-ed25519` keys, which sign with
   `ssh-mldsa44-ed25519` (ML-DSA-44 + Ed25519), enabled by default since OpenSSH 10.6. Signatures are not harvestable, but users moving to these keys can't keep
   them in tswap until then. ML-DSA comes from .NET (Linux, Windows) or BouncyCastle.
9. **Hybrid recovery slot** (row 3): hardening, not an exposure fixed; it shares the KEM code with item 1. Wrap to an
   X25519 + ML-KEM key pair; the recovery secret grows from 32 to 96 bytes (X25519 key plus the 64-byte ML-KEM seed),
   so `RecoveryKeyUnlock`'s reader, which takes exactly 32 bytes (`TswapCore/Keyring/RecoveryKeyUnlock.cs:70-75`),
   changes too. Existing vaults: open with the old recovery key, then print a new one. Meanwhile item 2's test
   (still to be written) pins that the recovery public key is never written.
10. **Machine slots' unused X25519 key** (row 2): when item 1 lands, the long-term key in a slot should become the
    hybrid pair (so the slot's public key in the keyring is no longer only classical), or stop being generated. Low.
11. **TPM AES-128** (row 4): a new ECC primary template with `aes256cfb` and its own flag bit (and the #508 session's
    AES-128-CFB, `Tpm2ToolsInterop.cs:78` at main, moved to AES-256), if CNSA 2.0 conformance is wanted. Not a practical quantum risk. Low. A post-quantum salt for
    the session (row 4's recorded bus trace) waits for TPMs with a post-quantum key type.
12. **Release signatures** (row 13): plan only. Watch Certum, Apple and Sigstore.

Already fine and to stay as they are: YubiKey OTP and FIDO2 slots, the vault password, records, exports, Linux TPM
slots, local sockets.

## Not verified

- Whether the Secure Enclave key's `dataRepresentation` carries its public key in the clear (row 6). Needs a Mac.
- Where exactly Windows keeps a user's PCP key files, and whether their public part is readable by other users (row
  5). The reasoning above needs only that the owning user's processes can read it.
- Which TLS groups .NET actually offers on Linux (distribution policies) and macOS (row 11).
- The macOS `.pkg` installer signature's and the notarisation ticket's algorithms (row 13).
- The NSA advisory PP-26-4956's wording: this record works from #487's summary of it.
- Windows CNG ML-KEM: Microsoft's own .NET table still says "Insiders (Latest)" while Microsoft's November 2025 post
  says generally available; the spike should check `MLKem.IsSupported` on a current Windows 11 and on Windows 10.
