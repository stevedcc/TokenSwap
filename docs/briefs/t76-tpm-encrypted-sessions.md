# Brief T76: Linux TPM uses salted, encrypted HMAC sessions (#501)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.3.4. Base: `origin/main` at 1d59eab; branch `brief/t76`; every citation is at 1d59eab. Owner, 2026-12-04,
on #501: "use a salted HMAC session with parameter encryption, so hardware sniffers see neither the auth nor the
unsealed data."

Read AGENTS.md and CLAUDE.md first, then:
- `TswapCore/Vault/Interop/Tpm2ToolsInterop.cs`, all of it: `CreatePrimary` `:96-101`, `SealCore` `:168-237` (the
  create argv `:187`, the auth memfd `:195-211`), `UnsealCore` `:253-324` (load `:290`, unseal `:301` and `:308`),
  `AuthText` `:337-356`, the RC regexes `:360-366`, `UnlockFailed` `:377-389`, `FlushTransient` `:391-399`,
  `RunOrThrow` `:417-422`, the runner seam `:431-451`, `RunProcess` `:457-478`, `Start` `:480-506`;
- `TswapCore/Vault/Interop/UnixMemfd.cs` (no `MFD_CLOEXEC` `:37`, the inheritance window `:16-19`);
- `TswapCore/Vault/LinuxTpmHardwareService.cs` (`Enrol` `:55-62`, `RecoverKey` `:76-77`);
- `TswapTests/Tpm2ArgvTests.cs` (all, including `FakeTpm2Tools` `:377-450`), `TswapTests/LinuxTpmPasswordTests.cs`,
  `TswapTests/LinuxTpmEccPrimaryTests.cs`, `TswapTests/TpmTestTools.cs`, `TswapTests/TpmFacts.cs`,
  `TswapTests/Docs/SpellingTests.cs`;
- `docs/design/hardware-backends.md`, "Linux TPM" (`:588-760`) and "Linux TPM: the auth value through tpm2-tools"
  (`:936-970`); `docs/portable.md` "Linux TPM" (`:45-52`);
- the man pages `tpm2_startauthsession(1)`, `tpm2_sessionconfig(1)`, `tpm2_flushcontext(1)`, `tpm2_create(1)`,
  `tpm2_unseal(1)` (installed with tpm2-tools 5.7 on the build machine).

**How to work.** One commit per task, test first: for each task write the test, run it and quote the failure, then
write the code. A break-it-once check per key test (name in the commit message which line you changed and which test
failed). `./runtests.sh --unit` after each task; the full `./runtests.sh` at the end, and `./runtests.sh --tpm` against
a local swtpm for Task 3 and at the end (as brief T17 did: `swtpm socket --tpm2 --tpmstate dir=<tmp> --server
type=tcp,port=2321 --ctrl type=tcp,port=2322 --flags not-need-init,startup-clear`). **Never use this machine's real
TPM:** nothing the implementer runs opens `/dev/tpm*` (`/dev/tpm0`, `/dev/tpmrm0`), sets `TSWAP_TEST_REAL_TPM`, or
leaves `TPM2TOOLS_TCTI` unset while running a tpm2-tools command or the `--tpm` suite; swtpm and the runner seam only.
The real-TPM check is a manual controller step (see "Manual checks"). No other hardware suites, no `ykman`, `sudo`,
real YubiKeys or `~/.config/tswap`. Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
Explicit-path commits; no push, merge or rebase. No message, test failure text or log line contains a secret value.
Stop and report when the brief can't be built as written. **No existing test's assertion changes except the four in
"Assertions that change"** (three tests, owner-sanctioned 2026-12-04); the commit that changes them names each test and
line in its message. If any other assertion would change, stop and list it.

## What is wrong (evidence)

Measured on 2026-12-04 with synthetic values (auth `hex:c0ffee…`, key `SECRETKEY…`), tpm2-tools 5.7 / tpm2-tss 4.1.5,
`TSS2_LOG=tcti+trace` (which hex-dumps every command and response the TCTI sends), on swtpm and on the owner's Infineon
SLB 9665 (`/dev/tpmrm0`, manufacturer `IFX`, firmware 5.63).

1. **Seal sends the stretched password and the key in clear.** `tpm2_create -p` (`:209`) is not an authorisation: it is
   the new object's `userAuth` inside `TPM2B_SENSITIVE_CREATE`, a command *parameter*, and `-i -` puts the key in the
   same structure. Without a decrypt session both appear verbatim in the `TPM2_Create` command (`0x153`): the dump shows
   `0044 0020 c0ffeec0ffee… 0020 5345435245544b4559…`. This is true for password-free slots too: their `KEK_slot`
   crosses the bus at enrolment.
2. **Unseal returns the key in clear.** `TPM2_Unseal`'s response carries `outData` unencrypted (the key bytes are in the
   response dump), for both `:301` and `:308`.
3. **Unseal's auth is not in clear, but it is an offline oracle.** #501 says the auth crosses the bus in clear. It does
   not on unseal: since tpm2-tools 4.0, `-p <password>` starts an **unsalted, unbound** HMAC session
   (`lib/tpm2_auth_util.c` `start_hmac_session`, `tpm2_session_data_new(TPM2_SE_HMAC)`; the dump shows
   `TPM2_StartAuthSession` with `tpmKey` and `bind` both `TPM_RH_NULL` 0x40000007 and an empty salt, then the unseal's
   auth area with session 0x02000001 and a 32-byte HMAC). With no salt and no bind the session key is empty, so the HMAC
   key is the auth value itself: one captured unseal lets an attacker test password guesses offline at one Argon2id per
   guess, without the TPM's dictionary-attack counter.

So a passive bus sniffer on a discrete TPM gets the stretched password and `KEK_slot` from one enrolment, and
`KEK_slot` plus an offline guessing oracle from one unlock. Firmware TPMs (Intel PTT, AMD fTPM) have no external bus.

**The fix, checked on both TPMs above.** A session started with `tpm2_startauthsession --hmac-session -c <primary.ctx>`
is salted (the salt is encrypted to the primary) and bound to the primary, with `decrypt|encrypt` set
(`tpm2_sessionconfig` prints `Session-Attributes: continuesession|decrypt|encrypt`). Its `TPM2_StartAuthSession`
command names two transient handles (the primary, loaded once as salt key and once as bind object) and carries a
non-empty encrypted salt (swtpm: 131 bytes for the ECC primary, against 59 for tpm2-tools' own unsalted session). Used
as the authorisation session of `tpm2_create` (`-P session:<ctx>`) and of `tpm2_unseal` (`-p session:<ctx>+file:-`),
the traced dumps contain neither the auth nor the key (0 matches, against 5 and 3 without it; the dumps did contain the
`0x153`/`0x15e` command codes, so the check was not vacuous). On the SLB 9665 the session was reloaded by later
processes through the kernel resource manager, the unseal returned the right bytes, and `tpm2_flushcontext <ctx>` left
no saved or loaded session.

## tpm2-tools and tpm2-tss: the rules this design relies on (parser-first)

From tpm2-tools' source at tags 5.4, 5.6, 5.7 and 5.8 (each checked for the same code), tpm2-tss 4.1.5, the kernel's
`drivers/char/tpm/tpm2-space.c`, and the 5.7 man pages:

- **`tpm2_startauthsession`** (`tools/tpm2_startauthsession.c`): `-c/--key-context` sets the salt key and the bind object
  to the same object and sets `TPMA_SESSION_DECRYPT | TPMA_SESSION_ENCRYPT` (only `-c` sets those bits); the symmetric
  default is AES-128-CFB; `--hmac-session` makes it `TPM2_SE_HMAC` (default is a trial session, which can't
  authorise). `-c` with `--tpmkey-context` or `--bind-context` is an error. `-S` is required and is the output file.
  The tool `ContextSave`s the session into that file before it exits.
- **Across processes, by device.** The 5.7 man page warns: "This will not work with resource managers (RMs) outside of
  tpm2-abrmd … as most RMs will flush session handles when a client disconnects." The kernel's RM (`/dev/tpmrm0`) does
  flush the sessions *in a client's space* when it closes (`tpm2_del_space` → `tpm2_flush_sessions`, `tpm2-space.c:18-50`),
  but a session the client has `ContextSave`d itself is no longer loaded, so the kernel's own save after the command gets
  `TPM_RC_REFERENCE_H0` and **forgets** it (`tpm2-space.c:500-509`, "handle error saving session, just forget it"); it
  then lives on the TPM as a saved session that the next process reloads from the file. Observed on the SLB 9665: after
  `tpm2_startauthsession` exited, another process listed it under `tpm2_getcap handles-saved-session`, and
  `tpm2_sessionconfig`, `tpm2_create`, `tpm2_unseal` and `tpm2_flushcontext` reloaded it. The kernel also expects
  `TPM_RC_HANDLE` when a session "was saved and loaded outside the space" (`tpm2-space.c:81-89`); that is the reload
  failure tswap must surface, not hide. Verified matrix: swtpm (no RM) and the SLB 9665 through `/dev/tpmrm0` (kernel
  7.3) by run; the router's Intel PTT through `/dev/tpmrm0` is a **mandatory** manual check before release; tpm2-abrmd
  (supported by the man page) and a raw `/dev/tpm0` were not run. If a TPM or RM can't reload the session, the first
  cross-process use is `tpm2_sessionconfig`, so the operation fails there with the checking message (Task 1), before
  any key or password is sent; there is no fallback.
- **The session file is secret, and after a password unseal it holds the stretched password.** It is written by
  `files_save_tpm_context_to_file`; `Esys_ContextSave` appends the ESYS metadata (tpm2-tss `Esys_ContextSave.c:262-276`),
  which for a session marshals `salt`, `sessionKey` and `sessionValue` (`esys_mu.c` `iesys_MU_IESYS_SESSION_Marshal`,
  `sessionValue` at `:418-423`). ESYS sets `sessionValue` to `sessionKey ‖ authValue` of the entity the session
  authorises, unless it is the bind entity (`esys_iutil.c:1120-1140`). So after `tpm2_unseal -p session:<S>+file:-`
  saves the session, the file holds the stretched password in clear; after `tpm2_create -P session:<S>` (which
  authorises the primary, the bind entity, empty auth) it holds the session key and salt. With the file and a bus capture,
  the parameters decrypt. It is reopened with `fopen(path, "rb")` by every tool that uses it and rewritten with
  `fopen(path, "w+b")` when the tool closes the session (`lib/tpm2_session.c:244`, `:368`), so it must be a path every
  child can reopen for read and truncating write: `/proc/self/fd/<n>` of an inherited memfd works (checked on swtpm: 647
  bytes after the start, 679 after `tpm2_create` rewrote it).
- **The `session:` auth syntax** (`lib/tpm2_auth_util.c` `handle_session`): after `session:`, the text is copied into a
  `PATH_MAX` buffer (longer is an error) and split at the **first** `+`. Before it: the session file path. After it, if
  not empty: a password in the usual forms (`str:`, `hex:`, `file:<path>`, `file:-` for stdin). No `+`, or nothing after
  it: an empty auth. A trial session is refused. So a path that contains `+` would be cut short; `/proc/self/fd/<n>`
  can't contain one, and tswap builds the path itself (no user or environment input reaches it).
- **Which flag is the authorisation:** `tpm2_create -P` is the parent's auth (session 1, through
  `tpm2_util_object_load_auth`); `-p` is the new object's `userAuth`, a parameter (`session:` is refused there). On seal
  the stretched password is therefore protected by the session's **decrypt** parameter encryption, not by an HMAC.
  `tpm2_unseal -p` is the object's auth (session 1), so on unseal the password's HMAC is keyed from the salted session
  key. `-S` on both adds an auxiliary session; tswap does not use `-S` on these commands, because an auxiliary encrypting
  session next to `-p <password>` would still send the auth's HMAC through tpm2-tools' own unsalted session (point 3).
- **What the encryption covers** (tpm2-tss `Tss2_Sys_Create.c`, `Tss2_Sys_Unseal.c`, `esys_iutil.c`): ESYS encrypts the
  first command parameter, AES-CFB keyed from `sessionValue`; for `TPM2_Create` that is the whole `TPM2B_SENSITIVE_CREATE`
  (`userAuth` and `data`; the size field stays in clear), and with `encrypt` the first response parameter, `outPrivate`,
  is encrypted too. For `TPM2_Unseal` the only response parameter, `outData`, is encrypted. In clear on the bus remain
  sizes, handles, public areas, nonces and HMACs.
- **`tpm2_sessionconfig <file>`** (no option) restores the session and prints exactly `Session-Handle: 0x%08x\n` then
  `Session-Attributes: ` followed by the set attributes from the fixed list `continuesession`, `auditexclusive`,
  `auditreset`, `decrypt`, `encrypt`, `audit`, joined by `|`, then `\n` (`tools/tpm2_sessionconfig.c`, identical in 5.4
  and 5.8). tswap never passes `-Q`. It reports what tpm2-tools recorded for the session (set client-side by `-c`), not
  the TPM's state, and it cannot show the symmetric algorithm or whether the session is salted; Task 3's wire tests check
  those.
- **`tpm2_flushcontext <file>`** restores the session from the file and flushes that one session. tswap never uses
  `-s`/`-l`: they flush every saved or loaded session on the TPM, including other programs'.
- **5.8's `-z/--pwd-session`** is a command-line option only; the only environment variables tpm2-tools reads are
  `TPM2TOOLS_TCTI` and `TPM2TOOLS_ENABLE_ERRATA` (`lib/tpm2_options.c`). With `-z`, a `session:` auth is refused, so it
  can't silently downgrade tswap's calls; tswap never passes it.
- **tpm2-tss logging can print secrets.** ESYS logs the plaintext parameter, the session key and the salt at debug level
  (`esys_iutil.c:753`, `:879-895`; `Esys_StartAuthSession.c:476`, `:486`) when `TSS2_LOG` asks for it, to stderr or to
  `TSS2_LOGFILE`; tswap embeds a failed call's stderr in its messages. Task 2 removes both variables from every child.

**Versions** (all ship the options above; `--hmac-session`, `tpm2_sessionconfig` and `-S` on create/unseal came in 5.1,
2021-05-24, tpm2-tools `docs/CHANGELOG.md` "5.1", "Session-support"; corroborated by the source: 5.0 has no
`tools/tpm2_sessionconfig.c` and no `--hmac-session`, 5.1 has both):

| Distribution | tpm2-tools |
|---|---|
| Fedora 44 | 5.7 |
| Fedora 45, rawhide | 5.8 |
| Fedora CoreOS stable/next (Fedora 45 base) | 5.8 |
| Debian 12 bookworm | 5.4 |
| Debian 13 trixie | 5.7 |
| Ubuntu 24.04 noble | 5.6 |
| Ubuntu 26.04 resolute | 5.7 |

No version is parsed. An older tpm2-tools (before 5.1) rejects `--hmac-session` with an options error, which is a failed
start, and tswap refuses (Task 1); the message says 5.1 or later is needed. 5.7 was run; 5.4, 5.6 and 5.8 were checked
against their source, which the owner accepted on 2026-12-04 (no container run).

## Decisions

- **Salted and bound to the primary tswap already rebuilds** (`-c <tmp>/primary.ctx`, the ECC P-256 one, or the RSA-2048
  one for a pre-#261 slot). No separate salt key: another primary would cost 0.26 s to 8.2 s more per operation (#261's
  table), and the primary is already in this operation. Measured on the SLB 9665: the salted start takes 0.9 s,
  `tpm2_sessionconfig` 0.14 s, the flush 0.12 s, so an unlock there is about 1.2 s slower, plus one more
  `tpm2_flushcontext -t` process (not measured; on `/dev/tpmrm0` it flushes nothing). Accepted by the owner, 2026-12-04.
- **All four paths get a session:** seal with and without the password (the key crosses on create either way), unseal
  with and without (the unsealed key is the secret). The session is the commands' **authorisation** session.
- **No fallback, ever.** If the session can't be started, checked, reloaded or used, the operation fails; tswap never
  retries without it. A TPM that refuses AES-128-CFB parameter encryption fails at the start.
- **Checked, not assumed:** after starting, tswap runs `tpm2_sessionconfig` and refuses unless both `decrypt` and
  `encrypt` are set. It is a net against a tool change (it reads tpm2-tools' record, not the TPM), and it is also the
  first cross-process reload of the session. The owner keeps it (2026-12-04). Salting is not visible to it; salting is
  pinned by the exact argv (invariant I2), the tpm2-tools source above, and Task 3's `Wire_Start_IsSaltedAndBound`, which
  runs in the `--tpm` suite on swtpm (not in the default `./runtests.sh` or CI).
- **The session file lives in its own memfd** (`tswap-tpm-session`, empty at creation, inherited like the auth memfd),
  open for the whole operation, **truncated to zero** after the flush on every path, then closed, in a `finally`. Never a
  file in the temp folder: it holds the session key and salt, and after a password unseal the stretched password.
  Truncation matters because a memfd lives while any process holds it: a child that inherited it in the window
  (`UnixMemfd.cs:16-19`) keeps it alive after tswap closes its copy. Truncation releases the pages; it does not overwrite
  them, and like the auth memfd today the pages are swappable shmem.
- **Flushed on every path once the start was attempted**, by `tpm2_flushcontext /proc/self/fd/<s>` in a `finally`. On a
  path that is already failing, the flush catches every exception and never replaces the original one. On the success
  path its exit code is checked like every other tpm2-tools call in this class (`:58-61`): a failed flush fails the
  operation (owner, 2026-12-04: strict), and an unseal zeroes the recovered bytes before throwing.
- **A killed tswap leaks one saved session, on every device.** Once `tpm2_startauthsession` has exited, the session is a
  saved session that no process owns (the kernel RM has forgotten it, see above), so a tswap killed before its flush
  leaves it on the TPM until the TPM restarts (`TPM2_Startup(CLEAR)`, a reboot); nothing can flush it without `-s`, which
  would flush other programs' sessions. Leaked or concurrent sessions can exhaust the TPM's session slots
  (`TPM_PT_ACTIVE_SESSIONS_MAX`, 64 on the SLB 9665; the spec's minimum of loaded sessions is 3): the start then fails
  with `TPM_RC_SESSION_MEMORY` (`0x903`) or `TPM_RC_SESSION_HANDLES` (`0x905`), and tswap gives the session-slots message
  (Task 1). Concurrent tswap processes each use their own session and flush only that one.
- **No file or slot format change: sessions change the transport only.** The sealed object (its `TPM2B_PUBLIC` and
  `TPM2B_PRIVATE`), the package layout (`len(pub) LE32 | pub | priv`), the `TSTP` header and flags, the primary
  templates and the slot format are all unchanged; no migration, no re-enrolment. The session only wraps parameters in
  transit; the TPM builds the object from the same decrypted `TPM2B_SENSITIVE_CREATE` and template. "Byte-format
  identical" means: the same public-area fields and the untouched packaging code. The private part is different for every
  creation anyway (fresh seed and encryption), and so is the public area's `unique` field (for a sealed object, a digest
  over a fresh seed and the data: two seals of the same key on swtpm gave different `keyedhash:` lines). Checked on swtpm
  while drafting: an object created through the salted session printed name-alg sha256, attributes
  `fixedtpm|fixedparent|userwithauth` (0x52), type keyedhash, scheme null; v0.2.0-style RSA-2048 packages made without
  any session, with and without auth, unsealed through `-p session:<ctx>` / `session:<ctx>+file:-`. Task 3's
  `SessionSealedObject_HasTheSameFormat` makes the side-by-side comparison.
- **Error codes keep their values.** `TPM_RC_AUTH_FAIL` carries the session number: `0x08E + TPM_RC_S (0x800) + (1 <<
  8)` = `0x98E` for session 1, and the authorising session is still session 1 on both commands (checked on swtpm: a
  wrong auth through the salted session gives `Esys_Unseal(0x98E)`, exit 3, and the session was still flushable by file
  afterwards). `TPM_RC_LOCKOUT` (`0x921`) is a warning code with no session field. `AuthFailCode`/`LockoutCode`
  (`:360-366`) stay as they are.
- **No secret-bearing logging in children:** `Start` removes `TSS2_LOG` and `TSS2_LOGFILE` from every child's
  environment.
- **Threat model:** passive capture of the TPM bus. Out of reach: an active interposer that replaces the primary's public
  key in the `TPM2_CreatePrimary` response (it would get the salt). See "Out of scope".

## Argument vectors (exact)

`<tmp>` is the operation's temp folder, `<s>` the session memfd's descriptor number, `<a>` the auth memfd's. New calls
are marked **new**; changed ones **changed**.

**Seal** (`SealCore`, both overloads):

| # | Command and arguments | stdin |
|---|---|---|
| 1 | `tpm2_getcap properties-fixed` | |
| 2 | `tpm2_flushcontext -t` | |
| 3 | `tpm2_createprimary -C o -G ecc256:null:aes128cfb -g sha256 -a <PrimaryAttributes> -c <tmp>/primary.ctx` | |
| 4 | `tpm2_flushcontext -t` **new** | |
| 5 | `tpm2_startauthsession --hmac-session -c <tmp>/primary.ctx -S /proc/self/fd/<s>` **new** | |
| 6 | `tpm2_sessionconfig /proc/self/fd/<s>` **new** | |
| 7 | `tpm2_flushcontext -t` (today's flush before create) | |
| 8 | password-free: `tpm2_create -C <tmp>/primary.ctx -P session:/proc/self/fd/<s> -u <tmp>/seal.pub -r <tmp>/seal.priv -i -` **changed** (no `-a`, no `-p`, as today); password: the same, then `-a fixedtpm\|fixedparent\|userwithauth -p file:/proc/self/fd/<a>` **changed** | the key |
| 9 | `tpm2_flushcontext /proc/self/fd/<s>` **new** | |

**Unseal** (`UnsealCore`, both overloads; `<primary template>` is the ECC or RSA one the flag picks):

| # | Command and arguments | stdin |
|---|---|---|
| 1 | `tpm2_getcap properties-fixed` | |
| 2 | `tpm2_flushcontext -t` | |
| 3 | `tpm2_createprimary -C o <primary template> -c <tmp>/primary.ctx` | |
| 4 | `tpm2_flushcontext -t` | |
| 5 | `tpm2_load -C <tmp>/primary.ctx -u <tmp>/seal.pub -r <tmp>/seal.priv -c <tmp>/loaded.ctx` | |
| 6 | `tpm2_flushcontext -t` **new** | |
| 7 | `tpm2_startauthsession --hmac-session -c <tmp>/primary.ctx -S /proc/self/fd/<s>` **new** | |
| 8 | `tpm2_sessionconfig /proc/self/fd/<s>` **new** | |
| 9 | `tpm2_flushcontext -t` | |
| 10 | password-free: `tpm2_unseal -c <tmp>/loaded.ctx -p session:/proc/self/fd/<s>` **changed**; password: `tpm2_unseal -c <tmp>/loaded.ctx -p session:/proc/self/fd/<s>+file:-` **changed** | password: `hex:<64 lowercase hex>` as today (68 bytes, zeroed after) |
| 11 | `tpm2_flushcontext /proc/self/fd/<s>` **new** | |

`tpm2_createprimary` and `tpm2_load` carry nothing secret (the private blob is already encrypted by the parent) and get
no session. The session starts after the load, so a package that doesn't load under this TPM fails before any session
exists. `tpm2_flushcontext -t` lists only transient handles, so it never touches the session; every object is addressed
through its saved context file, so it doesn't hurt a concurrent tswap either (on a raw `/dev/tpm0` with no RM it would
flush another program's transients, as it does today).

## Tasks

### Task 1: the session helper and its refusals

In `Tpm2ToolsInterop`, add:

```csharp
private const string SessionMemfdName = "tswap-tpm-session";

/// Starts a salted, bound, parameter-encrypting HMAC session on <primaryPath> into <session>, then checks its attributes.
private static void StartEncryptedSession(string primaryPath, UnixMemfd session);

/// tpm2_flushcontext <session.ChildPath>. throwOnFailure: true on the success path; false in a failing finally,
/// where it catches every exception (a session that never started gives a non-zero exit, which is fine).
private static void FlushSession(UnixMemfd session, bool throwOnFailure);

/// The check on tpm2_sessionconfig's stdout (pure, internal for tests).
internal static bool SessionEncrypts(string sessionConfigStdout);
```

In `UnixMemfd`, add `public void Truncate()` (`ftruncate(fd, 0)`, retried on `EINTR`; a failure throws a
`TswapException` without the content; a no-op after `Dispose`). `UnixMemfd.Create(SessionMemfdName,
ReadOnlySpan<byte>.Empty)` makes the session memfd; tswap writes nothing to it.

`StartEncryptedSession` runs rows 5 and 6 (seal) / 7 and 8 (unseal). Messages (`TswapException`, no secret in any; the
stderr is from a child whose environment has no `TSS2_LOG`):
- start exits non-zero and its stderr matches `\b0x0*90[35]\b` (`TPM_RC_SESSION_MEMORY`, `TPM_RC_SESSION_HANDLES`):
  `Could not start an encrypted session with the TPM: it has no free session slots. Sessions left by programs that were
  killed are freed when the machine restarts. tpm2-tools reported: <stderr trimmed>`;
- start exits non-zero otherwise: `TPM operation failed while starting an encrypted session with the TPM (tswap needs
  tpm2-tools 5.1 or later and never falls back to an unencrypted session): <stderr trimmed>`;
- `tpm2_sessionconfig` exits non-zero: `TPM operation failed while checking the encrypted TPM session: <stderr trimmed>`;
- `SessionEncrypts` false: `The TPM session tswap started does not encrypt its parameters, so tswap will not send the
  key or the vault password to the TPM.`

`SessionEncrypts(stdout)`: split on `\n`, strip one trailing `\r` per line. Exactly one line starts with the exact
prefix `Session-Attributes: `; its remainder, split on `|`, has no empty token, every token in the fixed list above, no
token twice, and both `decrypt` and `encrypt`. Anything else is false:

| stdout | result |
|---|---|
| `Session-Handle: 0x02000000\nSession-Attributes: continuesession\|decrypt\|encrypt\n` | true |
| `…Session-Attributes: decrypt\|encrypt\n` | true |
| `…Session-Attributes: continuesession\|decrypt\n` | false |
| `…Session-Attributes: continuesession\|encrypt\n` | false |
| `…Session-Attributes: \n` | false |
| no `Session-Attributes:` line | false |
| two `Session-Attributes:` lines, both with both | false |
| `…Session-Attributes: continuesession\|decryptx\|encrypt\n` | false |
| `…Session-Attributes: continuesession\|\|decrypt\|encrypt\n` | false |
| `…Session-Attributes: decrypt\|encrypt\|encrypt\n` | false |
| `…session-attributes: decrypt\|encrypt\n` (case, the only such line) | false |
| `…Session-Attributes: decrypt\|encrypt\nsession-attributes: audit\n` (a second line in another case) | true |
| `…Session-Attributes:  decrypt\|encrypt\n` (two spaces) | false |
| `…Session-Attributes: decrypt\|encrypt trailing\n` | false |
| `…Session-Attributes: continuesession\|decrypt\|encrypt\r\n` | true |
| `…Session-Attributes: continuesession\|decrypt\|encrypt\r\r\n` | false |
| empty (as `-Q` would give) | false |

Test first: `SessionEncrypts` as a theory over the table (in `Tpm2ArgvTests`, `[LinuxTheory]`), and a fact
`StartInfo_DropsTss2Logging` (below); run them and quote the failures; then write the code. Break-it-once: replace the
token check with `Contains("encrypt")` → the `decryptx`, `continuesession|decrypt` and duplicate rows fail.

**Child environment.** Extract `internal static ProcessStartInfo StartInfo(string command, IReadOnlyList<string> args,
bool redirectStdin)` from `Start` (`:480-492`), unchanged except that it removes `TSS2_LOG` and `TSS2_LOGFILE` from
`psi.Environment`; `Start` uses it. `StartInfo_DropsTss2Logging` sets `TSS2_LOG=all+debug` and `TSS2_LOGFILE=/dev/null`
in the test process (restored in a `finally`; no tpm2-tools child runs in the unit suite), calls `StartInfo`, and asserts
neither key is in `psi.Environment` while another variable set the same way is. Break-it-once: remove the two `Remove`
calls → it fails.

### Task 2: seal and unseal use it (unit level)

Change `SealCore` and `UnsealCore` to the argument vectors above. In each, the session memfd is created just before row
5/7, kept open through the use, and flushed, truncated and disposed in a `finally`. The auth memfd keeps its own life
(closed by the `started` callback of `tpm2_create`). Shape:

```csharp
var session = UnixMemfd.Create(SessionMemfdName, ReadOnlySpan<byte>.Empty);
var succeeded = false;
try
{
    StartEncryptedSession(primaryPath, session);
    FlushTransient();
    … tpm2_create / tpm2_unseal with "session:" + session.ChildPath …
    succeeded = true;   // set only after the exit code was checked and the output taken
}
finally
{
    try { FlushSession(session, throwOnFailure: succeeded); }
    finally
    {
        try { session.Truncate(); }
        finally { session.Dispose(); }
    }
}
```

A failed `Truncate` on a failing path must not replace the original exception (catch it there as `FlushSession` does);
on the success path it throws. On the success path a failed flush throws `TPM operation failed while closing the
encrypted TPM session: <stderr trimmed>`; `UnsealCore` zeroes the unsealed array before that exception leaves.

`FakeTpm2Tools` (test helper, not an assertion) learns the new commands, keeping its present behaviour for the others:
- `tpm2_startauthsession`: requires argv exactly `--hmac-session -c <path> -S <S>`, where `<path>` exists and was written
  by this fake's `tpm2_createprimary`; writes a session marker (`SESSION:<n>`) to `<S>` (in-process, so `/proc/self/fd/<n>`
  is the interop's memfd); records `<S>`'s link target (must start `/memfd:tswap-tpm-session`); knob `FailStart`
  (exit 1, stderr `StartStderr`, default `ERROR: fake start`).
- `tpm2_sessionconfig`: requires argv exactly `[<S>]` naming a live session; prints
  `Session-Handle: 0x02000000\nSession-Attributes: <SessionAttributes>\n` (default `continuesession|decrypt|encrypt`);
  knob `FailConfig`.
- `tpm2_flushcontext <S>`: marks the session flushed; a session never started (empty file) gives exit 1, `ERROR: fake
  no session`; knob `FailFlush`. `tpm2_flushcontext -t`: as today; knob `FailTransientFlushAfterStart` (exit 1 for a
  `-t` that follows a start).
- `tpm2_create`: the `-P` value must be `session:<S>` of a live, checked session, else exit 1 with `fake: no encrypting
  session`; knob `FailCreate` (exit 1, `ERROR: fake create`).
- `tpm2_unseal`: the `-p` value must be `session:<S>` (auth empty) or `session:<S>+file:-` (auth from stdin) of a live,
  checked session, else exit 1 with `fake: no encrypting session`; the sealed-auth comparison, `InLockout` and the codes
  stay as today; knob `UnsealStderr` for a forced non-zero exit with that text. As tpm2-tools does, it appends a marker
  `VALUE:<auth>` to `<S>` (the `sessionValue` stand-in), and with `HoldSessionMemfd` it opens and keeps its own handle on
  `<S>` (a second open file description, as a child that inherited it would hold); it keeps a reference to the stdout
  array it returns.
- `tpm2_load`: knob `FailLoad`.
- `Call.Normalised` also maps `/proc/self/fd/<digits>` to `<fd>`.

**The invariant test (one generated test over every entry point).** `EverySecretCarryingCall_UsesAFreshEncryptingSession`
runs six shapes through the fake: `Seal(key)`, `Seal(key, pw)`, `Unseal(pkg, true)`, `Unseal(pkg, false)`,
`Unseal(pkg, true, pw)`, `Unseal(pkg, false, pw)`. It splits the recorded calls into operations (each starts at
`tpm2_getcap properties-fixed`) and classifies each operation by its own calls (a `tpm2_create` with or without `-p`; a
`tpm2_unseal` with or without `+file:-`, under the ECC or RSA template), so the seals that make the unseal shapes'
packages count as seal operations. Per operation:

| # | Rule |
|---|---|
| I1 | Every `tpm2_create` has exactly one `-P`, value `session:<S>` (no `+`); every `tpm2_unseal` has exactly one `-p`, value `session:<S>` or `session:<S>+file:-`; `<S>` matches `^/proc/self/fd/\d+$`. Neither command has `-S`. |
| I2 | `<S>` is the `-S` of exactly one earlier `tpm2_startauthsession` in the same operation, argv exactly `--hmac-session -c <P> -S <S>`, with `<P>` the `-c` of that operation's `tpm2_createprimary`. |
| I3 | Between that start and the use: exactly one `tpm2_sessionconfig <S>`. |
| I4 | After the use: exactly one `tpm2_flushcontext <S>`, the operation's last call. No call names `<S>` after it. |
| I5 | No command other than `tpm2_create` and `tpm2_unseal` has `-p` or `-P`. Stdin only on `tpm2_create` (the key) and on a password `tpm2_unseal` (the `hex:` auth text); none elsewhere. `tpm2_create`'s own `-p` appears only in the password shape, as `file:/proc/self/fd/\d+`. |
| I6 | While the start ran, `<S>` was a memfd named `tswap-tpm-session`; after the operation it is no longer open in this process. |

Counters per operation kind (operations seen, `tpm2_create`/`tpm2_unseal` calls checked, sessions started, sessions
flushed), with floors: every kind ≥ 1 checked call, starts = flushes = checked calls. The failure message names the kind
and the rule number only.

**Failure paths** (fake knobs; each row asserts the exception type and text, which calls ran, that `tpm2_flushcontext
<S>` ran exactly once when the start was attempted (its exit is not asserted where the start failed), and that the
session memfd, and on seal with a password the auth memfd, are closed afterwards):

| # | Operation | Knob | Outcome |
|---|---|---|---|
| F1 | Seal (pw) | `FailStart` | start message (5.1 form); no `tpm2_create`; flush ran |
| F2 | Unseal (pw) | `FailStart` | start message (5.1 form); no `tpm2_unseal`; flush ran |
| F2b | Unseal (pw) | `FailStart`, `StartStderr = "ERROR: Esys_StartAuthSession(0x903) - tpm:warn(2.0): out of memory for session contexts"` | session-slots message; flush ran |
| F2c | Seal | `FailStart`, `StartStderr` with `(0x905)` | session-slots message |
| F3 | Seal (pw) | `FailConfig` | checking message; no `tpm2_create`; flush ran |
| F3b | Unseal | `FailConfig` | checking message; no `tpm2_unseal`; flush ran |
| F4 | Unseal | `SessionAttributes = "continuesession\|decrypt"` | not-encrypting message; no `tpm2_unseal`; flush ran |
| F5 | Seal (pw) | `SessionAttributes = "continuesession\|encrypt"` | not-encrypting message; no `tpm2_create`; flush ran |
| F6 | Seal (pw) | `FailCreate` | `TPM operation failed while sealing the key to the TPM: ERROR: fake create`; flush ran |
| F7 | Seal (pw) | `FailToStart = "tpm2_create"` | the not-installed message, unchanged; flush ran |
| F7b | Unseal | `FailToStart = "tpm2_sessionconfig"` | the not-installed message; no `tpm2_unseal`; flush ran |
| F8 | Unseal (pw), wrong password | — | `WrongPasswordTpm`, `WrongPassword`; one `tpm2_unseal`; flush ran |
| F9 | Unseal (pw) | `InLockout` | `TpmLockoutLinux`, `Lockout`; flush ran |
| F10 | Unseal | `UnsealStderr = "ERROR: other"` | the generic "Could not unlock with the TPM…" text; flush ran |
| F11 | Unseal (pw) | `FailLoad` | `UnlockFailed`'s generic text; **no** `tpm2_startauthsession`, no session flush |
| F12 | Seal (pw) | `FailFlush` | closing message; the package is not returned |
| F13 | Unseal (pw) | `FailFlush` | closing message; the very array instance the fake returned as stdout is all zero afterwards |
| F14 | Unseal (pw), wrong password | `FailFlush` | still `WrongPasswordTpm` (the flush failure doesn't replace it) |
| F15 | Unseal (pw) | `FailTransientFlushAfterStart` | `TPM operation failed while clearing prior TPM state: …` (today's text); no `tpm2_unseal`; flush ran |
| F16 | Unseal (pw), success | `HoldSessionMemfd` | the fake's own handle on the session memfd reads length 0 after the operation (the `VALUE:` marker is gone) |
| F17 | Unseal (pw), wrong password | `HoldSessionMemfd` | `WrongPasswordTpm`; the fake's handle reads length 0 |

Test first: write the invariant test and F1-F17, run them and quote the failures (I1 fails first today), then change the
code. Break-it-once:
- `UnsealCore`: pass `-p file:-` instead of `session:<S>+file:-` → `EverySecretCarryingCall_UsesAFreshEncryptingSession`
  fails on I1 for both password unseal kinds;
- `SealCore`: drop `-P session:<S>` → it fails on I1 for both seal kinds;
- remove `FlushSession` from the `finally` → it fails on I4, and F1-F10 fail;
- set `succeeded = true` before the exit-code check in `UnsealCore` → F14 fails (the closing message replaces the
  wrong-password one);
- make `FlushSession` ignore its `throwOnFailure` (always swallow) → F12 and F13 fail;
- remove the zeroing before the closing exception in `UnsealCore` → F13 fails;
- remove `session.Truncate()` → F16 and F17 fail;
- remove the `0x903|0x905` branch → F2b and F2c fail.

### Task 3: swtpm: nothing secret on the wire, the session is salted, old slots still open

In `LinuxTpmPasswordTests` (`Category=Tpm`, `TpmDeviceCollection`), with a new test helper
`TpmTestTools.RunTraced(command, args, stdin, started)`: `RunProcess`'s behaviour (call `started` at once after the
start, write stdin, collect stdout bytes and stderr), with `TSS2_LOG` **set** to `tcti+trace` (replacing any value) and
`TSS2_LOGFILE` removed, in the child's environment only. A runner passes `tpm2_startauthsession`, `tpm2_create` and
`tpm2_unseal` to `RunTraced` and everything else to `Tpm2ToolsInterop.RunProcess`. The wire bytes of one call are the
concatenation of every stderr line matching `^[0-9a-f]{4}: ([0-9a-f]+)` (tpm2-tss 4.1.5's `doLogBlob` format: `%04x: `
then contiguous lowercase `%02x`, checked on swtpm and on `/dev/tpmrm0`), lowercase hex.

| Test | Attribute | Steps | Asserts |
|---|---|---|---|
| `Wire_SealWithPassword_CarriesNeitherAuthNorKey` | `[TpmFact]` | stretched bytes and key with distinct non-zero patterns; `Seal(key, pw)` | `tpm2_create`'s wire contains `00000153` (floor: the dump is there); it contains neither the stretched bytes' hex nor the key's hex |
| `Wire_SealWithoutPassword_CarriesNoKey` | `[TpmFact]` | `Seal(key)` | floor `00000153`; no key hex |
| `Wire_UnsealWithPassword_ReturnsNoKeyInClear` | `[TpmFact]` | seal untraced, then traced `Unseal(pkg, true, pw)` | right key returned; floor `0000015e`; neither the key's hex nor the stretched bytes' hex |
| `Wire_UnsealWithoutPassword_ReturnsNoKeyInClear` | `[TpmFact]` | as above, no password | right key returned; floor `0000015e`; no key hex |
| `Wire_Start_IsSaltedAndBound` | `[TpmFact]` | `Seal(key, pw)` and `Unseal(pkg, true, pw)` | in each `tpm2_startauthsession`'s wire, exactly one match of `80010000[0-9a-f]{4}00000176` at an even offset (the `TPM2_StartAuthSession` command, tag `TPM_ST_NO_SESSIONS`); after it, `tpmKey` (4 bytes) and `bind` (4 bytes) both have `0x80` as first byte (transient handles, the primary; neither is `TPM_RH_NULL` `40000007`); then `nonceCaller` (a 2-byte size and that many bytes); then `encryptedSalt`'s 2-byte size is greater than 0 |
| `SessionSealedObject_HasTheSameFormat` | `[TpmFact]` | `Seal(key, pw)` through tswap and `TpmTestTools.V020Seal(key, pw)`; split both packages; `tpm2_print -t TPM2B_PUBLIC` on each public part | the two prints are equal line for line except the `keyedhash:` line (the `unique` digest, fresh per creation; see Decisions) |
| `SealUnseal_LeavesNoSession` | `[TpmSimulatorFact]` | read `tpm2_getcap handles-saved-session` and `handles-loaded-session`; seal with a password, unseal with it, unseal once with a wrong one (expect `WrongPasswordTpm`; the class clears swtpm's DA counter); read both again | both lists unchanged |

The failure text names the test's pattern by role ("the key", "the stretched password", "tpmKey"), never its value.

These existing swtpm tests must pass unchanged through the new path; they are the compatibility and error-code evidence:
`LinuxTpmEccPrimaryTests.V020RsaSlot_WithoutPassword_StillUnseals`, `V020RsaSlot_WithPassword_StillUnseals`,
`EccPackage_ThroughTheRsaPath_Fails`, `RsaPackage_ThroughTheEccPath_Fails`;
`LinuxTpmPasswordTests.WrongPassword_OneTpmAttempt_RightMessage` (`0x98E` through the salted session),
`Lockout_RightMessage` (`0x921`), `StrippedHeader_StillNeedsThePassword`,
`StrippedHeader_V020RsaSlot_StillNeedsThePassword` (empty auth through `session:<S>`), `AuthValue_IsTheRaw32Bytes`.

Test first: the four `Wire_Seal…`/`Wire_Unseal…` tests fail today (the key's hex is in the dumps) and
`Wire_Start_IsSaltedAndBound` fails (no `tpm2_startauthsession` call is made, so it finds no start); quote that.
Break-it-once:
- drop the session from unseal (as in Task 2) → `Wire_UnsealWithPassword_ReturnsNoKeyInClear` fails on the key;
- drop `-P session:` from create → `Wire_SealWithPassword_CarriesNeitherAuthNorKey` fails on both patterns;
- start the session unsalted but still encrypting: replace `-c <P>` with `--bind-context <P>` and add
  `tpm2_sessionconfig --enable-encrypt --enable-decrypt <S>` before the check → the attribute check and the wire
  "not in clear" tests still pass, and `Wire_Start_IsSaltedAndBound` fails on `tpmKey`;
- remove `FlushSession` → `SealUnseal_LeavesNoSession` fails;
- drop `userwithauth` from the password create's `-a` → `SessionSealedObject_HasTheSameFormat` fails.

### Task 4: docs

- `Tpm2ToolsInterop` class comment: a paragraph "Encrypted sessions (#501)": what is salted and bound; that on seal
  the password and key are protected by parameter encryption (decrypt), on unseal the auth by the salted HMAC and the key
  by response encryption (encrypt); why the memfd (session key, salt, and after a password unseal the stretched
  password), the truncate-and-close rule, the flush rule, no fallback. Update `Seal`/`Unseal` summaries (`:158-166`,
  `:245-251`).
- `UnixMemfd` comment: it now carries the session context too, open for a whole operation and truncated before close;
  the inheritance window grows to that operation; truncation releases the pages but doesn't overwrite them.
- `docs/design/hardware-backends.md`: rewrite "Linux TPM: the auth value through tpm2-tools" with the argument vectors
  above, and add "Encrypted sessions (#501)": the evidence, the tpm2-tools/tpm2-tss rules, the resource-manager facts and
  the verified matrix, the version table, the timing (+1.2 s per unlock on the SLB 9665), the threat model, the
  `TSS2_LOG` scrubbing, and what stays open: the active interposer (follow-up filed), the PTT and tpm2-abrmd and raw
  `/dev/tpm0` not run, a killed tswap leaking one saved session until a reboot, session-slot exhaustion.
- `docs/portable.md` "Linux TPM": one sentence that tswap needs tpm2-tools 5.1 or later (every current distribution
  release ships it; older ones are refused, never used without encryption).
- New text passes `TswapTests/Docs/SpellingTests.cs` (British spelling; quoted tool output is quoted as it is).
- No README or CHANGELOG entry here; the release notes, written at release, must say "tpm2-tools 5.1 or later" (a note
  for the controller).

## Assertions that change (owner-sanctioned 2026-12-04)

All in `TswapTests/Tpm2ArgvTests.cs`, because the argv they pin is what this brief changes:

| Test | Lines | Today | After |
|---|---|---|---|
| `PasswordSlot_Argv_HoldsNoSecret` | `:65` | every `-p` value matches `^(file:-\|file:/proc/self/fd/\d+)$` | every `-p` value matches `^(file:/proc/self/fd/\d+\|session:/proc/self/fd/\d+\+file:-)$` |
| | `:70` | unseal's `-p` equals `file:-` | unseal's `-p` matches `^session:/proc/self/fd/\d+\+file:-$` |
| `PasswordFreeSlot_Argv_EccPrimary_FlushBeforeEachStep` | `:166-180` | the 12-call list | the 20-call list from "Argument vectors" (seal rows 1-9, unseal rows 1-11 with the password-free row 10), `/proc/self/fd/<n>` normalised to `<fd>` |
| `RsaUnseal_Argv_PinnedRsaTemplate_FlushBeforeEachStep` | `:197-206` | the 7-call list | unseal rows 1-11 with the RSA template, normalised |

Everything else in those tests (`:59-64`, `:66-69`, `:71-72`, `:181-182`) keeps its assertion; `:63-64` (two `-p`
values) still holds, since `-P` is not `-p`. Both reviewers walked every other test in the file and every other user of
the runner seam (`ChipProbeTests`, `TpmLockoutWarningTests`, `LinuxTpmEccPrimaryTests`, `LinuxTpmPasswordTests`): none
changes. `FakeTpm2Tools` and `Call.Normalised` are helpers and change as Task 2 says. The Task 2 commit message names the
three tests and the lines (`:65`, `:70`, `:166-180`, `:197-206`) and says "owner-sanctioned 2026-12-04".

## Manual checks (for the controller, not the implementer; the implementer never touches a real TPM)

- **Real TPM, mandatory before release on the router's Intel PTT** (the only unrun `/dev/tpmrm0` chip that holds a
  vault), and repeated on the owner's SLB 9665: `tswap init --tpm --password` in a scratch vault, `create`, lock, read
  (unseal through the session), wrong password once (expect the wrong-password text), then `tpm2_getcap
  handles-saved-session` shows no session left by tswap. Optionally repeat one unlock with `TSS2_LOG=tcti+trace` set on a
  manual `tpm2_unseal` run of the same argv, and grep the dump for the scratch vault's key: no match (tswap itself now
  strips `TSS2_LOG`). Record the unlock time against before.
- Existing slots on the router's vault still open after the upgrade (no re-enrolment).
- Release notes: "Linux TPM now needs tpm2-tools 5.1 or later".

## Out of scope

- An active interposer that substitutes the primary's public key in the `TPM2_CreatePrimary` response (it would learn the
  salt). Pinning the primary's name in the slot at enrolment and checking it before salting: follow-up filed (0.4; a
  slot format change).
- Windows TPM (CNG Platform Crypto Provider) and its bus traffic.
- Any change to the sealed object, its attributes, the `TSTP` header, the primary templates or the slot format.
- Closing the memfds' inheritance window with close-on-exec plus explicit inheritance (needs a different process
  start than .NET's `Process`), and keeping memfd pages out of swap.
- Recovering sessions leaked by a killed tswap (impossible without flushing other programs' sessions).
- `tpm2_flushcontext -t` on a raw `/dev/tpm0` flushing other programs' transients (unchanged from today).
- `tpm2_getcap` probes and `TpmLockoutProbe` (no secrets).

## Amendment history

- 2026-12-04, owner decisions: the four `Tpm2ArgvTests` assertion changes sanctioned (gate before Task 2 removed; the
  commit names them); +1.2 s per unlock on the SLB 9665 accepted and the attribute check kept; a failed flush on the
  success path fails the operation; primary-name pinning is a filed follow-up (0.4); the source check of 5.4/5.6
  suffices (container manual check removed). Added: the explicit no-format-change statement with
  `SessionSealedObject_HasTheSameFormat`, and the rule that the implementer never uses the real TPM.
- 2026-12-04, round 2 (GLM r1, MiMo r1): the session file holds `sessionValue` (the stretched password after a password
  unseal), so the memfd is truncated before close and the rationale is corrected (GLM I1); the resource-manager text
  rewritten from the kernel source with the man-page warning and the verified matrix, the PTT check made mandatory, and
  the killed-process leak stated for every device (GLM I2, its raw-device-only claim rejected); a wire test for salting
  and binding (MiMo F-I1/F-I2, GLM M1); `TSS2_LOG`/`TSS2_LOGFILE` stripped from children (GLM M2/M3); a session-slots
  message (GLM M6, §8); failure rows F2b, F2c, F3b, F7b, F15-F17 and break-it-once rows for F12/F13; Minor wording
  (seal password protected by decrypt, not HMAC; attribute check reads tpm2-tools' record; password-free create argv;
  I5 stdin; memfd rows; wrong-password session check; `docs/portable.md` minimum version; spelling guard).
