# Brief T76: Linux TPM uses salted, encrypted HMAC sessions (#501)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.3.4. Base: `origin/main` at 1d59eab; branch `brief/t76`; every citation is at 1d59eab. Owner, 2026-12-04, on #501: "use a salted HMAC
session with parameter encryption, so hardware sniffers see neither the auth nor the unsealed data."

Read AGENTS.md and CLAUDE.md first, then:
- `TswapCore/Vault/Interop/Tpm2ToolsInterop.cs`, all of it: `CreatePrimary` `:96-101`, `SealCore` `:168-237` (the
  create argv `:187`, the auth memfd `:195-211`), `UnsealCore` `:253-324` (load `:290`, unseal `:301` and `:308`),
  `AuthText` `:337-356`, the RC regexes `:360-366`, `UnlockFailed` `:377-389`, `FlushTransient` `:391-399`,
  `RunOrThrow` `:417-422`, the runner seam `:431-451`, `RunProcess` `:457-478`;
- `TswapCore/Vault/Interop/UnixMemfd.cs` (no `MFD_CLOEXEC` `:37`, the inheritance window `:16-19`);
- `TswapCore/Vault/LinuxTpmHardwareService.cs` (`Enrol` `:55-62`, `RecoverKey` `:76-77`);
- `TswapTests/Tpm2ArgvTests.cs` (all, including `FakeTpm2Tools` `:377-450`), `TswapTests/LinuxTpmPasswordTests.cs`,
  `TswapTests/LinuxTpmEccPrimaryTests.cs`, `TswapTests/TpmTestTools.cs`, `TswapTests/TpmFacts.cs`;
- `docs/design/hardware-backends.md`, "Linux TPM" (`:588-760`) and "Linux TPM: the auth value through tpm2-tools"
  (`:936-970`);
- the man pages `tpm2_startauthsession(1)`, `tpm2_sessionconfig(1)`, `tpm2_flushcontext(1)`, `tpm2_create(1)`,
  `tpm2_unseal(1)` (installed with tpm2-tools 5.7 on the build machine).

**How to work.** One commit per task, test first: for each task write the test, run it and quote the failure, then
write the code. A break-it-once check per key test (name in the commit message which line you changed and which test
failed). `./runtests.sh --unit` after each task; the full `./runtests.sh` at the end, and `./runtests.sh --tpm` against
a local swtpm for Tasks 3 and 4 (as brief T17 did: `swtpm socket --tpm2 --tpmstate dir=<tmp> --server
type=tcp,port=2321 --ctrl type=tcp,port=2322 --flags not-need-init,startup-clear`). **Never use this machine's real
TPM:** nothing the implementer runs opens `/dev/tpm*` (`/dev/tpm0`, `/dev/tpmrm0`), sets `TSWAP_TEST_REAL_TPM`, or leaves
`TPM2TOOLS_TCTI` unset while running a tpm2-tools command or the `--tpm` suite; swtpm and the runner seam only. The
real-TPM check is a manual controller step (see "Manual checks"). No other hardware suites, no `ykman`, `sudo`, real YubiKeys or `~/.config/tswap`. Commits end
with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Explicit-path commits; no push, merge or rebase. No
message, test failure text or log line contains a secret value. Stop and report when the brief can't be built as
written. **No existing test's assertion changes except the four in "Assertions that change"** (three tests,
owner-sanctioned 2026-12-04); the commit that changes them names each test and line in its message. If any other
assertion would change, stop and list it.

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
(`tpm2_sessionconfig` prints `Session-Attributes: continuesession|decrypt|encrypt`). Used as the authorisation session
of `tpm2_create` (`-P session:<ctx>`) and of `tpm2_unseal` (`-p session:<ctx>+file:-`), the traced dumps contain
neither the auth nor the key (0 matches, against 5 and 3 without it; the dumps did contain the `0x153`/`0x15e` command
codes, so the check was not vacuous). On the SLB 9665 the session survived across processes through the kernel
resource manager, the unseal returned the right bytes, and `tpm2_flushcontext <ctx>` left no saved or loaded session.

## tpm2-tools: the rules this design relies on (parser-first)

From tpm2-tools' source at tags 5.4, 5.6, 5.7 and 5.8 (each checked for the same code) and the 5.7 man pages:

- **`tpm2_startauthsession`** (`tools/tpm2_startauthsession.c`): `-c/--key-context` sets the salt key and the bind object
  to the same object and sets `TPMA_SESSION_DECRYPT | TPMA_SESSION_ENCRYPT`; the symmetric default is AES-128-CFB;
  `--hmac-session` makes it `TPM2_SE_HMAC` (default is a trial session, which can't authorise). `-c` with
  `--tpmkey-context` or `--bind-context` is an error. `-S` is the output file. The tool saves the session with
  `ContextSave` before it exits; a saved session survives the process on tpm2-abrmd, on the kernel's `/dev/tpmrm0`
  (checked on the SLB 9665) and on swtpm.
- **The session file is secret.** It is written by `files_save_tpm_context_to_file`; `Esys_ContextSave` appends the
  ESYS metadata (tpm2-tss `Esys_ContextSave.c:262-276`), which for a session marshals its `salt` and `sessionKey`
  (`esys_mu.c` `iesys_MU_IESYS_SESSION_Marshal`). With the file and a bus capture, the parameters decrypt. It is
  reopened with `fopen(path, "rb")` by every tool that uses it and rewritten with `fopen(path, "w+b")` when the tool
  closes the session (`lib/tpm2_session.c:244`, `:368`), so it must be a path every child can reopen for read and
  truncating write: `/proc/self/fd/<n>` of an inherited memfd works (checked on swtpm: 647 bytes after the start, 679
  after `tpm2_create` rewrote it).
- **The `session:` auth syntax** (`lib/tpm2_auth_util.c` `handle_session`): after `session:`, the text is copied into a
  `PATH_MAX` buffer (longer is an error) and split at the **first** `+`. Before it: the session file path. After it, if
  not empty: a password in the usual forms (`str:`, `hex:`, `file:<path>`, `file:-` for stdin). No `+`, or nothing after
  it: an empty auth. A trial session is refused. So a path that contains `+` would be cut short; `/proc/self/fd/<n>`
  can't contain one, and tswap builds the path itself (no user or environment input reaches it).
- **Which flag is the authorisation:** `tpm2_create -P` is the parent's auth (session 1); `-p` is the new object's
  `userAuth`, a parameter. `tpm2_unseal -p` is the object's auth (session 1). `-S` on both adds an auxiliary session; tswap
  does not use `-S` on these commands, because an auxiliary encrypting session next to `-p <password>` would still send
  the auth's HMAC through tpm2-tools' own unsalted session (point 3 above).
- **`tpm2_sessionconfig <file>`** (no option) restores the session and prints exactly `Session-Handle: 0x%08x\n` then
  `Session-Attributes: ` followed by the set attributes from the fixed list `continuesession`, `auditexclusive`,
  `auditreset`, `decrypt`, `encrypt`, `audit`, joined by `|`, then `\n` (`tools/tpm2_sessionconfig.c`, identical in 5.4
  and 5.8). tswap never passes `-Q`.
- **`tpm2_flushcontext <file>`** restores the session from the file and flushes that one session. tswap never uses
  `-s`/`-l`: they flush every saved or loaded session on the TPM, including other programs'.
- **5.8's `-z/--pwd-session`** (forces password sessions) is a command-line option only, with no environment variable
  (`lib/tpm2_options.c`); tswap never passes it, and its own `session:` auth is not affected by it.

**Versions** (all ship the options above; `--hmac-session`, `tpm2_sessionconfig` and `-S` on create/unseal came in 5.1,
2021-05-24, CHANGELOG "Session-support"):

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
  table), and the primary is already loaded in this operation. Measured on the SLB 9665: the salted start takes 0.9 s,
  `tpm2_sessionconfig` 0.14 s, the flush 0.12 s, so an unlock there is about 1.2 s slower (accepted by the owner,
  2026-12-04).
- **All four paths get a session:** seal with and without the password (the key crosses on create either way), unseal
  with and without (the unsealed key is the secret). The session is the commands' **authorisation** session, so the
  stretched password's HMAC uses the salted session key.
- **No fallback, ever.** If the session can't be started, checked or used, the operation fails; tswap never retries
  without it. A TPM that refuses AES-128-CFB parameter encryption fails at the start.
- **Checked, not assumed:** after starting, tswap runs `tpm2_sessionconfig` and refuses unless both `decrypt` and
  `encrypt` are set (a safety net against a tool change; the source sets both today). The owner keeps it (2026-12-04).
- **The session file lives in its own memfd** (`tswap-tpm-session`, empty at creation, inherited like the auth memfd),
  open for the whole operation and closed in a `finally`. Never a file in the temp folder: it holds the session key.
- **Flushed on every path once the start was attempted**, by `tpm2_flushcontext /proc/self/fd/<s>` in a `finally`. On a
  path that is already failing, the flush is best-effort and never replaces the exception. On the success path its exit
  code is checked like every other tpm2-tools call in this class (`:58-61`): a failed flush fails the operation (owner,
  2026-12-04: strict), and an unseal zeroes the recovered bytes before throwing. A tswap process killed between start and flush leaves one saved
  session on the TPM until it restarts; nothing can flush it without flushing other programs' sessions.
- **No file or slot format change: sessions change the transport only.** The sealed object (its `TPM2B_PUBLIC` and
  `TPM2B_PRIVATE`), the package layout (`len(pub) LE32 | pub | priv`), the `TSTP` header and flags, the primary
  templates and the slot format are all unchanged, so existing and new sealed objects are byte-format identical; no
  migration, no re-enrolment. The session only wraps the command and response parameters in transit; the TPM builds the
  object from the same decrypted `TPM2B_SENSITIVE_CREATE` and template. Checked on swtpm while drafting: an object created
  through the salted session printed name-alg sha256, attributes `fixedtpm|fixedparent|userwithauth` (0x52), type
  keyedhash, scheme null, exactly the fields today's `-a` gives (a side-by-side print against a session-less seal was not
  made; Task 3's test makes it), and v0.2.0-style RSA-2048 packages made without
  any session, with and without auth, unsealed through `-p session:<ctx>` / `session:<ctx>+file:-`. Task 3's
  `SessionSealedObject_HasTheSameFormat` pins this.
- **Error codes keep their values.** `TPM_RC_AUTH_FAIL` carries the session number: `0x08E + TPM_RC_S (0x800) + (1 <<
  8)` = `0x98E` for session 1, and the authorising session is still session 1 on both commands (checked on swtpm: a
  wrong auth through the salted session gives `Esys_Unseal(0x98E)`, exit 3). `TPM_RC_LOCKOUT` (`0x921`) is a warning
  code with no session field. `AuthFailCode`/`LockoutCode` (`:360-366`) stay as they are.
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
| 4 | `tpm2_flushcontext -t` **new** (the existing one before create moves to row 7) | |
| 5 | `tpm2_startauthsession --hmac-session -c <tmp>/primary.ctx -S /proc/self/fd/<s>` **new** | |
| 6 | `tpm2_sessionconfig /proc/self/fd/<s>` **new** | |
| 7 | `tpm2_flushcontext -t` | |
| 8 | `tpm2_create -C <tmp>/primary.ctx -P session:/proc/self/fd/<s> -u <tmp>/seal.pub -r <tmp>/seal.priv -i -` **changed**; password slot: then `-a fixedtpm\|fixedparent\|userwithauth -p file:/proc/self/fd/<a>` as today | the key |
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
exists.

## Tasks

### Task 1: the session helper and its refusals

In `Tpm2ToolsInterop`, add:

```csharp
private const string SessionMemfdName = "tswap-tpm-session";

/// Starts a salted, bound, parameter-encrypting HMAC session on <primaryPath> into <session>, then checks its attributes.
private static void StartEncryptedSession(string primaryPath, UnixMemfd session);

/// tpm2_flushcontext <session.ChildPath>. throwOnFailure: true on the success path, false in a failing finally.
private static void FlushSession(UnixMemfd session, bool throwOnFailure);

/// The check on tpm2_sessionconfig's stdout (pure, internal for tests).
internal static bool SessionEncrypts(string sessionConfigStdout);
```

`UnixMemfd.Create(SessionMemfdName, ReadOnlySpan<byte>.Empty)` makes the memfd; nothing is written to it by tswap.

`StartEncryptedSession` runs rows 5 and 6. Messages (`TswapException`, no secret in any):
- start exits non-zero: `TPM operation failed while starting an encrypted session with the TPM (tswap needs tpm2-tools
  5.1 or later and never falls back to an unencrypted session): <stderr trimmed>`;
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
| `…session-attributes: decrypt\|encrypt\n` (case) | false |
| `…Session-Attributes:  decrypt\|encrypt\n` (two spaces) | false |
| `…Session-Attributes: decrypt\|encrypt trailing\n` | false |
| `…Session-Attributes: continuesession\|decrypt\|encrypt\r\n` | true |
| empty | false |

Test first: `SessionEncrypts` as a theory over the table (in `Tpm2ArgvTests`, `[LinuxTheory]`); run it and quote the
failure; then write it. Break-it-once: replace the token check with `Contains("encrypt")` → the `decryptx`,
`continuesession|decrypt` and duplicate rows fail.

### Task 2: seal and unseal use it (unit level)

Change `SealCore` and `UnsealCore` to the argument vectors above. In each, the session memfd is created just before row
5/7, kept open through the use, and disposed in a `finally` after the flush. The auth memfd keeps its own life (closed by
the `started` callback of `tpm2_create`). Shape:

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
    finally { session.Dispose(); }
}
```

On the success path a failed flush throws `TPM operation failed while closing the encrypted TPM session: <stderr
trimmed>`; `UnsealCore` zeroes the unsealed array before that exception leaves. On a failing path `FlushSession` swallows
only a `TswapException` or a non-zero exit (a missing tool or a failed flush); the original exception propagates.

`FakeTpm2Tools` (test helper, not an assertion) learns the new commands, keeping its present behaviour for the others:
- `tpm2_startauthsession`: requires argv exactly `--hmac-session -c <path> -S <S>`, where `<path>` exists and was written
  by this fake's `tpm2_createprimary`; writes a session marker (`SESSION:<n>`) to `<S>` (in-process, so `/proc/self/fd/<n>`
  is the interop's memfd); records `<S>`'s link target (must start `/memfd:tswap-tpm-session`); knob `FailStart`.
- `tpm2_sessionconfig`: requires argv exactly `[<S>]` naming a live session; prints
  `Session-Handle: 0x02000000\nSession-Attributes: <SessionAttributes>\n` (default `continuesession|decrypt|encrypt`);
  knob `FailConfig`.
- `tpm2_flushcontext <S>`: marks the session flushed; knob `FailFlush`. `-t` as today.
- `tpm2_create`: the `-P` value must be `session:<S>` of a live, checked session, else exit 1 with `fake: no encrypting
  session`; knob `FailCreate` (exit 1, `ERROR: fake create`).
- `tpm2_unseal`: the `-p` value must be `session:<S>` (auth empty) or `session:<S>+file:-` (auth from stdin) of a live,
  checked session, else exit 1 with `fake: no encrypting session`; the sealed-auth comparison, `InLockout` and the codes
  stay as today; knob `UnsealStderr` for a forced non-zero exit with that text.
- `tpm2_load`: knob `FailLoad`.
- `Call.Normalised` also maps `/proc/self/fd/<digits>` to `<fd>`.

**The invariant test (one generated test over every entry point).** `EverySecretCarryingCall_UsesAFreshEncryptingSession`
runs six shapes through the fake: `Seal(key)`, `Seal(key, pw)`, `Unseal(pkg, true)`, `Unseal(pkg, false)`,
`Unseal(pkg, true, pw)`, `Unseal(pkg, false, pw)`. It splits the recorded calls into operations (each starts at
`tpm2_getcap properties-fixed`) and checks, per operation:

| # | Rule |
|---|---|
| I1 | Every `tpm2_create` has exactly one `-P`, value `session:<S>` (no `+`); every `tpm2_unseal` has exactly one `-p`, value `session:<S>` or `session:<S>+file:-`; `<S>` matches `^/proc/self/fd/\d+$`. Neither command has `-S`. |
| I2 | `<S>` is the `-S` of exactly one earlier `tpm2_startauthsession` in the same operation, argv exactly `--hmac-session -c <P> -S <S>`, with `<P>` the `-c` of that operation's `tpm2_createprimary`. |
| I3 | Between that start and the use: exactly one `tpm2_sessionconfig <S>`. |
| I4 | After the use: exactly one `tpm2_flushcontext <S>`, the operation's last call. No call names `<S>` after it. |
| I5 | No other command has `-p`, `-P` or stdin. `tpm2_create`'s own `-p` appears only in the password shapes, as `file:/proc/self/fd/\d+`. |
| I6 | While the start ran, `<S>` was a memfd named `tswap-tpm-session`; after the operation it is no longer open in this process. |

Counters per shape (operations seen, `tpm2_create`/`tpm2_unseal` calls checked, sessions started, sessions flushed), with
floors: every shape ≥ 1 checked call, starts = flushes = checked calls. The failure message names the shape and the
rule number only (never argv values, which could hold a path but never a secret; keep it that way).

**Failure paths** (fake knobs; each row asserts the exception type and text, which calls ran, that `tpm2_flushcontext
<S>` ran exactly once when the start was attempted, and that both memfds are closed afterwards):

| # | Operation | Knob | Outcome |
|---|---|---|---|
| F1 | Seal (pw) | `FailStart` | start message; no `tpm2_create`; flush ran |
| F2 | Unseal (pw) | `FailStart` | start message; no `tpm2_unseal`; flush ran |
| F3 | Seal | `FailConfig` | checking message; no `tpm2_create`; flush ran |
| F4 | Unseal | `SessionAttributes = "continuesession\|decrypt"` | not-encrypting message; no `tpm2_unseal`; flush ran |
| F5 | Seal (pw) | `SessionAttributes = "continuesession\|encrypt"` | not-encrypting message; no `tpm2_create`; flush ran |
| F6 | Seal (pw) | `FailCreate` | `TPM operation failed while sealing the key to the TPM: ERROR: fake create`; flush ran |
| F7 | Seal (pw) | `FailToStart = "tpm2_create"` | the not-installed message, unchanged; flush ran; both memfds closed |
| F8 | Unseal (pw), wrong password | — | `WrongPasswordTpm`, `WrongPassword`; one `tpm2_unseal`; flush ran |
| F9 | Unseal (pw) | `InLockout` | `TpmLockoutLinux`, `Lockout`; flush ran |
| F10 | Unseal | `UnsealStderr = "ERROR: other"` | the generic "Could not unlock with the TPM…" text; flush ran |
| F11 | Unseal (pw) | `FailLoad` | `UnlockFailed`'s generic text; **no** `tpm2_startauthsession`, no session flush |
| F12 | Seal (pw) | `FailFlush` | closing message; the package is not returned |
| F13 | Unseal (pw) | `FailFlush` | closing message; the array the fake returned as stdout is all zero afterwards |
| F14 | Unseal (pw), wrong password | `FailFlush` | still `WrongPasswordTpm` (the flush failure doesn't replace it) |

Test first: write the invariant test and F1-F14, run them and quote the failures (I1 fails first today), then change the
code. Break-it-once:
- `UnsealCore`: pass `-p file:-` instead of `session:<S>+file:-` → `EverySecretCarryingCall_UsesAFreshEncryptingSession`
  fails on I1 for both password shapes;
- `SealCore`: drop `-P session:<S>` → it fails on I1 for both seal shapes;
- remove `FlushSession` from the `finally` → it fails on I4, and F1-F10 fail;
- set `succeeded = true` before the exit-code check in `UnsealCore` → F14 fails (the closing message replaces the wrong-password one).

### Task 3: swtpm: nothing secret on the wire, and old slots still open

In `LinuxTpmPasswordTests` (`Category=Tpm`, `TpmDeviceCollection`), with a new test helper
`TpmTestTools.RunTraced(command, args, stdin, started)`: `RunProcess`'s behaviour (call `started` at once after the
start, write stdin, collect stdout bytes and stderr), with `TSS2_LOG=tcti+trace` added to the child's environment only.
A runner passes `tpm2_create` and `tpm2_unseal` to `RunTraced` and everything else to `Tpm2ToolsInterop.RunProcess`.
The wire bytes are the concatenation of every stderr line matching `^[0-9a-f]{4}: ([0-9a-f]+)` (tpm2-tss 4.1.5's dump
format, checked on swtpm and on `/dev/tpmrm0`), lowercase hex.

| Test | Attribute | Steps | Asserts |
|---|---|---|---|
| `Wire_SealWithPassword_CarriesNeitherAuthNorKey` | `[TpmFact]` | stretched bytes and key with distinct non-zero patterns; `Seal(key, pw)` | wire contains `00000153` (floor: the dump is there); contains neither the stretched bytes' hex nor the key's hex |
| `Wire_SealWithoutPassword_CarriesNoKey` | `[TpmFact]` | `Seal(key)` | floor `00000153`; no key hex |
| `Wire_UnsealWithPassword_ReturnsNoKeyInClear` | `[TpmFact]` | seal untraced, then traced `Unseal(pkg, true, pw)` | right key returned; floor `0000015e`; neither the key's hex nor the stretched bytes' hex |
| `Wire_UnsealWithoutPassword_ReturnsNoKeyInClear` | `[TpmFact]` | as above, no password | same |
| `SessionSealedObject_HasTheSameFormat` | `[TpmFact]` | `Seal(key, pw)` through tswap and `TpmTestTools.V020Seal(key, pw)`; split both packages; `tpm2_print -t TPM2B_PUBLIC` on each public part | the two prints are equal line for line except the `keyedhash:` (unique) line |
| `SealUnseal_LeavesNoSession` | `[TpmSimulatorFact]` | read `tpm2_getcap handles-saved-session` and `handles-loaded-session`; seal and unseal with a password; read both again | both lists unchanged |

The failure text names the test's pattern by role ("the key", "the stretched password"), never its value.

These existing swtpm tests must pass unchanged through the new path; they are the compatibility and error-code evidence:
`LinuxTpmEccPrimaryTests.V020RsaSlot_WithoutPassword_StillUnseals`, `V020RsaSlot_WithPassword_StillUnseals`,
`EccPackage_ThroughTheRsaPath_Fails`, `RsaPackage_ThroughTheEccPath_Fails`; `LinuxTpmPasswordTests.
WrongPassword_OneTpmAttempt_RightMessage` (`0x98E` through the salted session), `Lockout_RightMessage` (`0x921`),
`StrippedHeader_StillNeedsThePassword`, `StrippedHeader_V020RsaSlot_StillNeedsThePassword` (empty auth through
`session:<S>`), `AuthValue_IsTheRaw32Bytes`.

Test first: the four wire tests fail today (the key's hex is in the dumps); quote that. Break-it-once: drop the session
from unseal (as in Task 2) → `Wire_UnsealWithPassword_ReturnsNoKeyInClear` fails on the key; drop `-P session:` from
create → `Wire_SealWithPassword_CarriesNeitherAuthNorKey` fails on both patterns; remove `FlushSession` →
`SealUnseal_LeavesNoSession` fails; drop `userwithauth` from the password create's `-a` →
`SessionSealedObject_HasTheSameFormat` fails.

### Task 4: docs

- `Tpm2ToolsInterop` class comment: a paragraph "Encrypted sessions (#501)" (what is salted, bound, encrypted, why the
  memfd, the flush rule, no fallback); update `Seal`/`Unseal` summaries (`:158-166`, `:245-251`).
- `UnixMemfd` comment: it now carries the session context too, open for a whole operation; the inheritance window grows
  to that operation.
- `docs/design/hardware-backends.md`: rewrite "Linux TPM: the auth value through tpm2-tools" with the argument vectors
  above, and add "Encrypted sessions (#501)": the evidence, the tpm2-tools rules, the version table, the timing (+1.2 s
  per unlock on the SLB 9665), the threat model and what stays open (active interposer, a killed process leaking one
  saved session).
- No README or CHANGELOG entry here (the release notes are written at release).

## Assertions that change (owner-sanctioned 2026-12-04)

All in `TswapTests/Tpm2ArgvTests.cs`, because the argv they pin is what this brief changes:

| Test | Lines | Today | After |
|---|---|---|---|
| `PasswordSlot_Argv_HoldsNoSecret` | `:65` | every `-p` value matches `^(file:-\|file:/proc/self/fd/\d+)$` | every `-p` value matches `^(file:/proc/self/fd/\d+\|session:/proc/self/fd/\d+\+file:-)$` |
| | `:70` | unseal's `-p` equals `file:-` | unseal's `-p` matches `^session:/proc/self/fd/\d+\+file:-$` |
| `PasswordFreeSlot_Argv_EccPrimary_FlushBeforeEachStep` | `:166-180` | the 12-call list | the 20-call list from "Argument vectors" (seal rows 1-9, unseal rows 1-11 with the password-free row 10), `/proc/self/fd/<n>` normalised to `<fd>` |
| `RsaUnseal_Argv_PinnedRsaTemplate_FlushBeforeEachStep` | `:197-206` | the 7-call list | unseal rows 1-11 with the RSA template, normalised |

Everything else in those tests (`:59-64`, `:66-69`, `:71-72`, `:181-182`) keeps its assertion. `FakeTpm2Tools` and
`Call.Normalised` are helpers and change as Task 2 says. The Task 2 commit message names the three tests and the lines
(`:65`, `:70`, `:166-180`, `:197-206`) and says "owner-sanctioned 2026-12-04".

## Manual checks (for the controller, not the implementer; the implementer never touches a real TPM)

- **Real TPM:** on the owner's SLB 9665 workstation and the router's PTT: `tswap init --tpm --password` in a scratch vault,
  `create`, lock, read (unseal through the session), wrong password once (expect the wrong-password text), then
  `tpm2_getcap handles-saved-session` shows no session left by tswap. Optionally repeat one unlock with
  `TSS2_LOG=tcti+trace` and grep the dump for the scratch vault's key: no match. Record the unlock time against
  before.
- Existing slots on the router's vault still open after the upgrade (no re-enrolment).

## Out of scope

- An active interposer that substitutes the primary's public key in the `TPM2_CreatePrimary` response (it would learn the
  salt). Pinning the primary's name in the slot at enrolment and checking it before salting: follow-up filed (0.4; a
  slot format change).
- Windows TPM (CNG Platform Crypto Provider) and its bus traffic.
- Any change to the sealed object, its attributes, the `TSTP` header, the primary templates or the slot format.
- Closing the memfds' inheritance window with close-on-exec plus explicit inheritance (needs a different process
  start than .NET's `Process`).
- `tpm2_getcap` probes and `TpmLockoutProbe` (no secrets).

## Amendment history

- 2026-12-04, owner decisions: the four `Tpm2ArgvTests` assertion changes sanctioned (gate before Task 2 removed; the
  commit names them); +1.2 s per unlock on the SLB 9665 accepted and the attribute check kept; a failed flush on the
  success path fails the operation; primary-name pinning is a filed follow-up (0.4); the source check of 5.4/5.6
  suffices (container manual check removed). Added: the explicit no-format-change statement with
  `SessionSealedObject_HasTheSameFormat`, and the rule that the implementer never uses the real TPM.
