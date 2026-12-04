# Post-quantum inventory (issue #487)

Every public-key dependency in tswap: what it protects, where that material is stored, and what someone who copies
a vault folder today could decrypt once a large quantum computer exists ("harvest now, decrypt later"). Then a plan,
in the order the NSA advisory of 2026-12-02 (PP-26-4956, as summarised in #487; the advisory itself was not read for
this record) asks for: data at rest in synced folders first, signatures last.

Read against `main` at 1d59eab (2026-12-04). Every row cites the lines it rests on. Related: #442 (the password
pairing decision, option A, and the hybrid ML-KEM wrap).

## Terms

- **K_v**: the vault key, 32 random bytes; every record key comes from it through HKDF.
- **KEK_slot**: a slot's 32-byte key-encryption key. Each machine slot stores `AES-256-GCM(KEK_slot, K_v || slot X25519
  private key)` (`TswapCore/Keyring/MachineSlotWrap.cs:29-36`, `TswapCore/Keyring/SlotPayloadWrap.cs:56-73`). What
  differs between slot kinds is only how KEK_slot is recovered.
- **Vault folder** (synced, shared or backed up): `keyring`, `records/`, `vault-password`, `record-format`
  (`TswapCore/RecordVaultStore.cs:43`, `:46`, `:63`, `:165`).
- **Config folder** (machine-local): `config.json` and the `seen-*` files, which include a full copy of the keyring
  (`TswapCore/RecordVaultStore.Seen.cs:225`; `docs/security-model.md`, "Rolled-back files"). A single-file vault keeps
  `config.json` and `secrets.json.enc` here (`TswapCore/Storage.cs:37-38`).
- **Shor**: breaks RSA, finite-field and elliptic-curve discrete logs (X25519, P-256) given the public key. **Grover**
  roughly halves symmetric key strength; AES-256, HMAC-SHA256 and HKDF-SHA256 stay out of reach, AES-128 drops to a
  nominal 64 bits of serial quantum work, which is not considered practical.

The key point for the public-key rows: Shor needs **the public key**. A ciphertext made with RSA-OAEP or ephemeral ECDH
cannot be opened by Shor unless the recipient's public key is also in hand. Several rows below turn on whether that
public key is in the vault folder.

## The confirmed table

"Exposed" means: a copy of the vault folder alone, plus a quantum computer later, yields K_v.

| # | What | Algorithm, size | What is stored, where | Harvest-now-decrypt-later | Verdict |
|---|---|---|---|---|---|
| 1 | Enrolment approve file (`slot approve` → `slot accept`) | X25519 ephemeral-static ECDH + HKDF-SHA256 + AES-256-GCM | `approve.json`: the requester's long-term X25519 public key, the ephemeral public key and `Wrap(K_v)`. Wherever the person puts it (hand-carried), or the host's staging folder for `slot enrol --via` | **Yes, wholly**: both public keys are in the file. Shor on either gives the shared secret, then K_v | **Exposed** (outside the vault folder, but a file people move through synced folders, USB sticks, scrollback) |
| 2 | Machine slots' long-term X25519 key pair | X25519 | Public key in the clear in each slot of the synced `keyring`; private key inside the slot's AES-256-GCM wrap | The keyring's machine slots are **not** wrapped to this key, so it opens nothing in the folder. Shor on it gives the private key, which opens any harvested approve file for that slot (row 1) | **Not exposed** alone; an aid to row 1 |
| 3 | Recovery slot | X25519 ephemeral-static ECDH + HKDF-SHA256 + AES-256-GCM | Synced `keyring`: the **ephemeral** public key and `Wrap(K_v)`. The recovery **public** key is never written | Shor on the ephemeral key needs the recovery public key to finish the ECDH; it isn't in the folder (or anywhere tswap writes) | **Not exposed** from the folder alone, but only by accident: harden (plan item 2) |
| 4 | Linux TPM slots (new, since v0.3.0) | TPM sealed data object under an ECC P-256 owner-hierarchy storage primary; child protected with AES-128-CFB + HMAC-SHA256 | Synced `keyring`, slot `HwBlob`: the sealed object's `TPM2B_PUBLIC` (keyed-hash object, no public key) and `TPM2B_PRIVATE` (encrypted). The primary is never stored | **No**: the child's protection key comes from the parent's symmetric seed inside the TPM, not from its ECC key. No public key is in the folder | **Not exposed** (AES-128 is below CNSA 2.0's AES-256, see plan item 8) |
| 4a | Linux TPM slots made by v0.2.0 | as row 4 under an RSA-2048 storage primary | as row 4 | as row 4: the RSA key never protects the child | **Not exposed** |
| 5 | Windows TPM slots | RSA-2048 OAEP-SHA256 to a non-exportable PCP (TPM) key | Synced `keyring`, slot `HwBlob`: the PCP key's name and the RSA ciphertext of KEK_slot. The RSA public key is not in the blob | Shor needs the PCP key's public modulus. It is not in the folder, but it is not a secret either (any process running as that user can read it; it sits in that machine's key store and its backups). Folder + that public key → KEK_slot → K_v, **with or without the vault password** (the password is a TPM usage auth, not mixed into KEK_slot) | **Conditionally exposed** |
| 6 | Secure Enclave slots | P-256 ephemeral-static ECDH + HKDF-SHA256 + AES-256-GCM (CryptoKit) to a Secure Enclave key | Synced `keyring`, slot `HwBlob`: the Enclave key's `dataRepresentation` (SEP-encrypted) and the package (65-byte ephemeral public key, nonce, ciphertext, tag) | Shor on the ephemeral key needs the Enclave key's public key. tswap doesn't store it separately. **Not verified** whether `dataRepresentation` carries it in the clear. If it does: exposed, with or without the vault password (an Enclave-enforced application password, not mixed into KEK_slot) | **Conditionally exposed; assume exposed** until checked on a Mac |
| 7 | YubiKey OTP slots | HMAC-SHA1 challenge-response, HKDF-SHA256 | Synced `keyring`, slot `HwBlob`: serial, challenge, salt, touch flag | Symmetric; the HMAC secret never leaves the key | **Not exposed** |
| 8 | FIDO2 hmac-secret slots | hmac-secret (HMAC-SHA-256 inside the authenticator), HKDF-SHA256; CTAP's PIN/UV protocol uses ECDH P-256 per session | Synced `keyring`, slot `HwBlob`: AAGUID, serial, PRF input (salt), rp id, credential id. No public key and no ECDH output is stored | Nothing at rest rests on a public key. A USB/NFC **capture of an unlock**, with Shor on the session's P-256 keys, would reveal the hmac-secret output (and so KEK_slot of a password-free slot). That needs recording at the time of use | **Not exposed** at rest; live capture only |
| 9 | Vault password, password-mixed slot KEKs, `vault-password` file, export files | Argon2id, HKDF-SHA256, HMAC-SHA256, AES-256-GCM | `vault-password` in the vault folder; export files wherever written | Symmetric; as strong as the password | **Not exposed** |
| 10 | Records, names, fingerprints; legacy single-file vault | HKDF-SHA256 from K_v, AES-256-GCM; legacy PBKDF2-SHA256 + AES-256-GCM | `records/` (synced); `secrets.json.enc` (config folder) | Symmetric, 256-bit keys | **Not exposed** |
| 11 | Broker HTTPS forwarder (`tswap broker`) | TLS from the OS stack via `SocketsHttpHandler` | Nothing stored; credentials travel in request headers | **In flight**: a recorded TLS session to the upstream whose key exchange was classical can be decrypted later, credential included. Depends on the OS TLS library and the upstream | **Exposed in transit** where classical TLS is negotiated |
| 12 | Broker ssh-agent keys | Ed25519, ECDSA P-256/384/521, RSA (the user's own keys) | Private keys as ordinary secrets (row 10) | Signatures: forging needs a quantum computer at the time of use. The keys' public halves sit on servers already; that is the user's exposure, not tswap's | **Plan only** |
| 13 | Release signing | Windows: Authenticode, RSA-4096 leaf (Certum), SHA-256, RSA timestamp; macOS: Developer ID Application RSA-2048; build provenance: Sigstore, ECDSA P-256 leaf | Signatures on release files | Forgery needs a quantum computer at verification time; nothing is decrypted | **Plan only** |
| 14 | Agent and broker sockets, `broker forward` relay | none (Unix sockets, Windows named pipes, loopback TCP) | — | No cryptography to break | **Not applicable** |

### What a harvested vault folder gives a future quantum attacker

From the vault folder (or its sync provider, or a backup) **alone**: nothing, as far as the code shows, provided that

- no approve file was ever left in it (row 1);
- the Secure Enclave's `dataRepresentation` does not hold its public key in the clear (row 6, unverified); and
- the attacker never also obtains a Windows TPM slot's PCP public key (row 5).

That is a weaker footing than it sounds: rows 3, 5 and 6 are safe only because a **public** key happens not to be
written next to the ciphertext. Nothing in tswap treats those public keys as secrets, and a design must not depend on
it. #442's first-pass guess ("any X25519-wrapped slot: yes") is wrong for the keyring itself, where no slot is
X25519-wrapped except the recovery slot, but right for the approve file, which is the same construction with both
public keys in it.

## Row by row, with sources

### 1. The approve file

- `slot approve` calls `RecoverySlotWrap.Wrap(vaultKey, requesterPublicKey, ...)` (`TswapCli/Commands/SlotCommand.cs:610`):
  an ephemeral X25519 key pair (`TswapCore/Keyring/RecoverySlotWrap.cs:82`), ECDH with the requester's long-term public
  key (`:89`), HKDF-SHA256 to the KEK (`TswapCore/Keyring/RecoverySlotKek.cs:37-38`), AES-256-GCM over K_v (`RecoverySlotWrap.cs:97`).
- The approve file carries `NewSlotPublicKey` (the requester's long-term public key), `NewSlotEphemeralPublicKey` and
  `NewSlotWrapped` (`TswapCore/Keyring/SlotEnrolmentFile.cs:105-120`; filled at `SlotCommand.cs:618-634`). Both ends of
  the ECDH are therefore in one file: Shor on either public key gives the shared secret and K_v.
- `slot accept` unwraps with the pending private key (`SlotCommand.cs:845`), which waits in the clear in the joining
  machine's `config.json` until then (`TswapCore/Models.cs:122-124`; a classical custody issue, not a quantum one).
- Lifetime: the hand-carried file stays wherever the person put it; `slot accept` doesn't delete it. The
  `slot enrol --via` staging folder is removed at the end (`TswapCli/Commands/SlotStage.cs:116`,
  `docs/multi-machine.md` "Why staging is safe enough"). Over SSH the file is protected in transit by OpenSSH's key
  exchange, which is hybrid post-quantum by default since OpenSSH 10.0 (`mlkem768x25519-sha256`; release notes:
  <https://www.openssh.org/txt/release-10.0>), if both ends are that new. The file itself is not.

### 2. The machine slot's long-term X25519 key pair

- Generated for every machine slot (`TswapCore/Keyring/SlotKeyPair.cs:46-57`, called at `TswapCli/Commands/InitCommand.cs:650`,
  `TswapCli/Commands/NewSlotWrite.cs:25`, `TswapCli/Commands/SlotCommand.cs:175`, `:273`, `TswapCli/YubiKeySlotEnrolment.cs:71`,
  `TswapCli/Fido2SlotEnrolment.cs:184`, `TswapCli/RecordMigration.cs:367`). The public key goes into the slot in the
  clear (`TswapCore/Keyring/Keyring.cs:69`), the private key into the AES-256-GCM payload
  (`TswapCore/Keyring/MachineSlotWrap.cs:33-35`).
- Unlocking a machine slot never uses it: the payload is unwrapped with KEK_slot and the private key is discarded
  (`TswapCore/Vault/VaultUnlocker.cs:1316-1320`, `:1426-1428`). No code wraps anything to an existing machine's public
  key today (the "re-wrap for any enrolled device offline" idea in `SlotKeyPair`'s comment is not implemented). So its
  only quantum relevance is row 1: the same public key is the static half of that machine's approve file.

### 3. The recovery slot

- Same construction as row 1, to the recovery public key (`TswapCli/Commands/InitCommand.cs:675-680`,
  `TswapCli/RecordMigration.cs:376-380`). The slot stores the **ephemeral** public key as `Slot.PublicKey`
  (`InitCommand.cs:679`) and the wrap; the recovery private key is printed once and kept by the person; the recovery
  **public** key is not written anywhere (`grep -rn recoveryPublicKey` finds only these call sites).
- So Shor on the stored ephemeral key yields the ephemeral private scalar, but the ECDH also needs the recovery public
  key, which a folder copy doesn't hold. The slot is safe from a folder copy **because a public key is withheld**,
  which is not a property to build on (a future "re-wrap the recovery slot" feature would have to store it).

### 4. Linux TPM slots

- New slots seal KEK_slot as a TPM sealed data object under the owner hierarchy's storage primary, rebuilt at every
  unlock from the pinned template `ecc256:null:aes128cfb`, SHA-256 name algorithm, `restricted|decrypt`
  (`TswapCore/Vault/Interop/Tpm2ToolsInterop.cs:86-90`, `:181`; `TswapCore/Vault/LinuxTpmHardwareService.cs:55-61`;
  header bit `TswapCore/Keyring/TpmSlotBlob.cs:28-29`). Slots made by v0.2.0 use `rsa2048:null:aes128cfb` (`:88`).
- What is stored: the `tpm2_create` public and private outputs, length-prefixed (`Tpm2ToolsInterop.cs:222-230`), in
  the slot's `HwBlob` in the synced keyring. The primary is never stored (`Tpm2ToolsInterop.cs:20-28`).
- Why a quantum computer doesn't help: a child's `TPM2B_PRIVATE` is encrypted and integrity-protected with keys
  derived (KDFa, label "STORAGE") from the **parent's seed value**, a symmetric secret held in the TPM, not from the
  parent's RSA or ECC key. See the TCG TPM 2.0 Library, Part 1 (Architecture), "Protected Storage"
  (<https://trustedcomputinggroup.org/wp-content/uploads/TPM2.0-Library-Spec-1.38-Errata-1.16-PUBLISH.pdf> and the
  reference code's `ComputeProtectionKeyParms`,
  <https://android.googlesource.com/platform/external/tpm2/+/android-8.1.0_r1/Object_spt.c>). The parent's asymmetric
  key matters only for importing duplicated objects and for salted sessions, neither of which tswap uses. The sealed
  object's own `TPM2B_PUBLIC` is a keyed-hash object: its `unique` field is a SHA-256 digest of a random seed and the
  data, not a public key. **Public material in the folder: none that Shor applies to.** Recovering the protection key
  offline means attacking AES-128-CFB/HMAC-SHA256 by brute force: Grover's nominal 2^64 serial steps, not practical,
  though below CNSA 2.0's AES-256 bar.
- The vault password (when set) is the object's auth value, checked by the TPM (`Tpm2ToolsInterop.cs:209`, `:308`); it
  is not mixed into KEK_slot (`TswapCore/Vault/TpmHardwareServiceBase.cs:45-57`). This doesn't matter for quantum,
  since the blob isn't Shor-exposed.
- At time of use: `tpm2_unseal` returns KEK_slot over the TPM interface without parameter encryption (a classical
  bus-sniffing matter, outside this inventory).

### 5. Windows TPM slots

- `PlatformCryptoProviderInterop` creates a fresh, non-exportable RSA-2048 key in the Microsoft Platform Crypto
  Provider for each slot and encrypts KEK_slot to it with RSA-OAEP-SHA256
  (`TswapCore/Vault/Interop/PlatformCryptoProviderInterop.cs:60`, `:128-137`, `:364-369`, `:381-390`;
  `TswapCore/Vault/WindowsTpmHardwareService.cs:52-59`).
- Stored in the slot's `HwBlob` (synced keyring): a 4-byte length, the key's name, the ciphertext
  (`PlatformCryptoProviderInterop.cs:150-155`). The RSA public key is **not** in the blob.
- Quantum exposure: Shor on the modulus gives the private key and so KEK_slot. The modulus is not in the folder, so a
  folder copy alone is not enough. But the modulus is public material: any process running as that Windows user can
  open the key by name (the name is in the folder) and export its public half, and the PCP key store and its backups
  hold it. An attacker who once had code running as that user, or a profile backup, plus the folder, wins later.
- The vault password does not help here: it is the key's `PCP_USAGEAUTH` (`WindowsTpmHardwareService.cs:57-59`;
  `docs/design/hardware-backends.md` "The vault password per backend"), enforced by the TPM on use. Shor skips the TPM.

### 6. Secure Enclave slots

- The Swift shim creates a `SecureEnclave.P256.KeyAgreement.PrivateKey`, makes an ephemeral software P-256 key, ECDH,
  HKDF-SHA256 (empty salt, info `tswap-secure-enclave-wrap-v1`), AES-GCM-256 over KEK_slot
  (`TswapCore/Vault/Interop/swift/TswapSecureEnclave.swift:35-36`, `:54-77`, `:259-284`; unwrap `:152-170`).
- Stored in the slot's `HwBlob` (synced keyring): a 4-byte length, the Enclave key's `dataRepresentation` (about 430
  bytes), then the package `ephemeral public key (65) || nonce || ciphertext || tag`
  (`TswapCore/Vault/Interop/AppleSecureEnclaveInterop.cs:17-18`, `:176-177`, `:260-266`).
- Quantum exposure: Shor on the ephemeral public key gives its private scalar; finishing the ECDH needs the Enclave
  key's public key. tswap stores no separate copy. Whether Apple's `dataRepresentation` contains the public key in
  the clear is **not documented and not verified here** (no Mac in this check). If it does, the slot is exposed. The
  public key is also not a secret on the Mac (CryptoKit hands it to any caller that loads the blob there).
- The vault password, when set, is the key's `.applicationPassword`, enforced by the Enclave
  (`TswapCore/Vault/SecureEnclaveHardwareService.cs:49-57`); like row 5, Shor bypasses it.

### 7. YubiKey OTP slots

HMAC-SHA1 challenge-response to the key (`TswapCore/Keyring/YubiKeySlotKek.cs:53`), HKDF-SHA256 to KEK_slot (`:87`; a
password slot mixes the stretched password in, `:106`). The blob holds serial, challenge, salt and the touch flag
(`TswapCore/Keyring/YubiKeySlotBlob.cs`). Symmetric throughout.

### 8. FIDO2 hmac-secret slots

- KEK_slot = HKDF-SHA256 over the authenticator's 32-byte hmac-secret output, with the PRF input as salt; a password
  slot mixes in the stretched password (`TswapCore/Keyring/Fido2SlotKek.cs:31-55`; salt transform
  `TswapCore/Keyring/Fido2Prf.cs:20-26`).
- The blob holds AAGUID, serial, PRF input, rp id and credential id (`TswapCore/Keyring/Fido2SlotBlob.cs:11-14`). No
  credential public key and no attestation are stored. The credential id is the authenticator's own (symmetric) wrap
  of its credential, opaque to tswap.
- In transit: CTAP 2.1's PIN/UV auth protocol agrees a shared secret with ECDH P-256, and the hmac-secret salt and
  output travel encrypted under it (FIDO CTAP 2.1, "hmac-secret" extension and "PIN/UV Auth Protocol",
  <https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-errata-20220621.html>).
  tswap drives this through the Yubico SDK (`TswapCore/Vault/Fido2/SdkFido2Session.cs:181-186`), libfido2 or
  `webauthn.dll`, limited to USB and NFC (`TswapCore/Vault/Fido2/WebAuthnFido2Keys.cs:242`). A recorded exchange plus
  Shor gives the output: that needs a USB or NFC recording at unlock time, so this is not a harvest-the-folder risk.

### 9-10. The symmetric parts

Argon2id for the vault password (`TswapCore/VaultPassword/VaultPasswordKdf.cs:17-18`; the `vault-password` file's
verifier and key check are HMAC-SHA256 under HKDF keys from K_v, `TswapCore/VaultPassword/VaultPasswordFile.cs:10-14`)
and export files (`TswapCore/ExportCrypto.cs:31-33`, `:107`). Records: per-record keys by HKDF-SHA256 from K_v
(`TswapCore/Keyring/RecordKeyDerivation.cs:32`, `:51`), AES-256-GCM (`TswapCore/Keyring/SecretRecordCodec.cs:198-201`).
Legacy single-file vault: PBKDF2-SHA256 and AES-256-GCM (`TswapCore/Crypto.cs:33-45`, `:62-64`). All 256-bit.

### 11. The broker's HTTPS forwarder

`HttpBrokerForwarder` uses `SocketsHttpHandler` with the platform TLS stack and no group settings of its own
(`TswapCore/Broker/HttpBrokerForwarder.cs:52-65`, `:83`); upstreams must be `https://` (`TswapCore/Broker/BrokerPolicy.cs:369-370`).
Whether the key exchange is hybrid post-quantum is decided by the OS library and the upstream:

- Linux: OpenSSL 3.5's default TLS key shares are `X25519MLKEM768` and `X25519`
  (<https://openssl-library.org/news/openssl-3.5-notes/>). .NET is expected to use OpenSSL's defaults; **not verified
  with a capture**, and distribution crypto policies can change the list.
- Windows: Schannel supports `X25519MLKEM768` on Windows 11 24H2/25H2 from KB5089573 and Windows Server 2025 from
  KB5099536, **not enabled by default** (Microsoft, "Windows TLS 1.3 and post-quantum crypto FAQ", 2026-09-14,
  <https://techcommunity.microsoft.com/blog/post-quantum-crypto-tech-blog/windows-tls-1-3-and-post-quantum-crypto-faq/4556389>).
- macOS: **not verified** which Apple TLS path .NET's `SslStream` uses and whether it offers a hybrid group.

The broker's template client talks to the broker over a Unix socket (`TswapCore/Broker/Templates/BrokerTemplateClient.cs:22-27`), no TLS.

### 12. ssh-agent keys

The broker's ssh-agent signs with the user's stored keys: Ed25519, ECDSA P-256/384/521, RSA
(`TswapCore/Broker/SshAgent/SshKeys.cs:7`, `TswapCore/Broker/SshAgent/SshPublicKey.cs:53-57`). A signature forgery needs
a quantum computer at the time of authentication; the public keys are already on the servers. OpenSSH has no
post-quantum user-key type yet; when it gains one, tswap's agent should accept it.

### 13. Release signing (checked on the v0.3.3 release files, 2026-12-04)

- Windows: `ssign` signs `tswap.exe` with the Certum key (`.github/workflows/release.yml:478`,
  `contrib/packaging/sign-windows.sh:164`). The Authenticode blob of the released `tswap.exe`, parsed with OpenSSL:
  leaf RSA-4096 (`sha256WithRSAEncryption` from "Certum Code Signing 2021 CA", itself RSA-4096), SHA-256 message
  digest, RSA timestamp countersignature (`sha384WithRSAEncryption`).
- macOS: `codesign --options runtime --timestamp` with the Developer ID Application identity
  (`contrib/packaging/sign-macos.sh:132`). The CMS blob in the released `tswap` and `libtswapse.dylib`: leaf RSA-2048,
  `sha256WithRSAEncryption`, chain to Apple's RSA-2048 roots. The `.pkg`'s Developer ID Installer signature and the
  notarisation ticket were **not checked**.
- Build provenance: `actions/attest` (`.github/workflows/release.yml:653-668`, `:713`). The attestation bundle for
  `tswap-win-x64.zip` (`gh attestation download`): Sigstore bundle v0.3, DSSE, leaf certificate from
  `sigstore-intermediate` with an ECDSA P-256 key, signed `ecdsa-with-SHA384`. Sigstore's post-quantum work is under
  way (<https://blog.sigstore.dev/post-quantum-2025/>).

All three are signatures: nothing in them is decrypted later, and a forgery needs a quantum computer at the time a
user verifies. Plan only: follow the vendors (Certum, Apple, Sigstore) to ML-DSA or composite signatures when they
offer them.

### 14. Local transports

The agent listens on a Unix socket (`TswapCore/Agent/AgentServer.cs:132`) or a named pipe on Windows; `broker forward`
accepts only a literal loopback address (`TswapCore/Broker/BrokerTcpRelay.cs:35-52`). No cryptography.

## ML-KEM on the three platforms

| | .NET 11 `System.Security.Cryptography.MLKem` | Native alternative |
|---|---|---|
| Linux | OpenSSL 3.5.0 or later (ML-KEM-512/768/1024) | — |
| Windows | CNG: Microsoft's table says "Windows 11 Insiders (Latest)"; Microsoft announced general availability in Windows 11 24H2/25H2 and Windows Server 2025 with the November 2025 update (KB5068861). Windows 10: none | — |
| macOS | **Not supported** (".NET uses Apple's frameworks, not OpenSSL, on macOS since .NET 10") | CryptoKit `MLKEM768`, `MLKEM1024` and the hybrid `XWingMLKEM768X25519`, and **`SecureEnclave.MLKEM768`**, on macOS 26 and later, reachable through tswap's existing Swift shim |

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

1. **Hybrid wrap for the approve file** (row 1, exposed). `slot request` also makes an ML-KEM-768 key pair (or
   ML-KEM-1024 per CNSA 2.0) and puts the encapsulation key in the request; `slot approve` encapsulates to it and
   combines both shared secrets in the KDF, binding the ciphertexts and public keys (an X-Wing-style combiner);
   `slot accept` decapsulates with the pending key. New request/approve format versions; an older tswap refuses them
   clearly. Also: `slot accept` offers to delete the approve file once the slot is written, and the docs say not to
   carry it through a synced folder. This is the "keyring slot X25519" item #442 meant, located precisely.
2. **Hybrid wrap for the recovery slot** (row 3, safe only by accident). Wrap to an X25519 + ML-KEM key pair; the
   recovery secret grows from 32 to 96 bytes (X25519 key plus the 64-byte ML-KEM seed). Shares the KEM code with item
   1. Existing vaults: `recover`/re-key with the old recovery key, then print a new one.
3. **Option A for Windows TPM and Secure Enclave password slots** (rows 5, 6; #442). Derive KEK_slot from the
   hardware-recovered secret **and** the stretched password (HKDF over both, as the YubiKey and FIDO2 slots already
   do), so a Shor break of the hardware key leaves an Argon2id guess per try. New blob flag bits; older tswap refuses.
   Warn about existing password-free slots of these kinds and name the repair.
4. **Secure Enclave: check, then a post-quantum Enclave key** (row 6). First, on a Mac, test whether
   `dataRepresentation` contains the public key (search the blob for the 65-byte `x963Representation`), and record the
   answer here. Then, on macOS 26 and later, add a `SecureEnclave.MLKEM768` key beside the P-256 one and derive
   KEK_slot from both shared secrets: a true hybrid inside the Enclave, no password needed. Older macOS: item 3 only.
5. **Windows TPM without the RSA wrap** (row 5), only if item 3 is not enough: seal KEK_slot as a TPM2 sealed object
   through TBS (the Linux construction), whose protection is the TPM's symmetric seed. Larger work; decide after
   item 3.
6. **Broker TLS** (row 11): document which OS versions negotiate a hybrid group, and how to enable it on Windows
   (`Enable-TlsEccCurve -Name "X25519_MLKEM768"`, per Microsoft's FAQ above). Verify Linux and macOS with a capture
   against a hybrid-capable upstream. tswap can't force the upstream.
7. **Machine slots' unused X25519 key** (row 2): when item 1 lands, the long-term key in a slot should become the
   hybrid pair (so the slot's public key in the keyring is no longer only classical), or stop being generated. Low.
8. **TPM child protection AES-128** (row 4): a new ECC primary template with `aes256cfb` and its own flag bit, if CNSA
   2.0 conformance is wanted. Not a practical quantum risk. Low.
9. **Signatures** (rows 12, 13): plan only. Watch Certum, Apple, Sigstore and OpenSSH; accept PQ ssh keys in the agent
   when OpenSSH defines them.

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
