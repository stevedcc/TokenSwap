# AGENTS.md

Project instructions for AI agents working in this repository.

## Project Overview

TokenSwap (tswap) is a hardware-backed secret manager that solves two problems:
1. **AI Agent Safety**: AI agents can use passwords via `{{token}}` substitution without seeing plaintext values
2. **Hardware-backed vault key**: one slot per device (YubiKey, TPM, Secure Enclave) plus an offline recovery slot; any one opens the vault (the older two-YubiKey XOR vault is migration-only since v0.2)

C# application with a single entry point:
- **`TswapCli/Program.cs`** — NativeAOT compiled binary (`dotnet publish TswapCli/TswapCli.csproj -c Release`). ~4MB, ~20ms startup, no runtime dependencies.

## Building and Running

```bash
# Once per clone, and after a pull that moves it: the SecretLocator library's source (external/SecretLocator)
git submodule update --init

# Build
dotnet publish TswapCli/TswapCli.csproj -c Release
# Linux:   cp TswapCli/bin/Release/net11.0/linux-x64/publish/tswap ~/.local/bin/
# macOS:   sudo cp TswapCli/bin/Release/net11.0/osx-arm64/publish/{tswap,libtswapse.dylib} /usr/local/bin/
#          (the Secure Enclave library stays next to the binary; the release archive packs both, contrib/packaging/package.sh)
# Windows: copy TswapCli\bin\Release\net11.0\win-x64\publish\tswap.exe to a folder on PATH

# Or generate a platform install script from the compiled binary
# Linux/macOS:
tswap installscript > installTswap.sh && bash installTswap.sh
# Windows (PowerShell):
# tswap installscript > installTswap.ps1; powershell -ExecutionPolicy Bypass -File .\installTswap.ps1   # (PowerShell 7: pwsh -ExecutionPolicy Bypass -File …, same shell that wrote it)

tswap <command>
```

**Lock files** (brief T57, #420): each project's `packages.lock.json` pins its direct and transitive packages by
version and content hash (`Directory.Build.props`). The SDK's runtime, NativeAOT runtime and apphost packs are not in
the lock files (NuGet's format has no slot for downloaded packs): they are pinned by the exact SDK version only. CI
restores locked (GitHub sets `CI=true`), so a lock file that doesn't match fails: NU1004 when the dependencies or
runtimes changed (also after an SDK change without regenerated lock files: the SDK's ILCompiler version moved), NU1403
when a package's content changed. ci.yml's `lock-files` job also fails when a fresh resolve would write a lock file
differently. After a deliberate dependency change run `dotnet restore TokenSwap.slnx` (`--force-evaluate` if nothing
else changed) on Linux x64 with the SDK `global.json` names, and commit the lock files with the project file. Never
commit a lock file change you didn't intend: look at the diff. A new `net11.0/<rid>` section means the restore ran on
a host that isn't listed (an Intel Mac, Alpine's `linux-musl-x64`), which rewrites the lock files on every restore:
discard those changes, and regenerate only on Linux x64 or take Renovate's PR. A new shipped runtime goes into
`RuntimeIdentifiers` in `Directory.Build.props` and into release.yml together (`DependencyPinningTests` holds them
equal); `dotnet restore -r <rid>` replaces that list and fails a locked restore, while
`dotnet publish --runtime <rid>` doesn't. NU1403 on a package nobody changed is a swapped package: stop and report it,
never regenerate the lock file to make it pass.

Tests live in `TswapTests/`; the `SecretLocator` library's own are in its repository and run there. On Linux/macOS use
`./runtests.sh` (`--unit` for in-process tests: 13 to 15 minutes on an idle machine, longer on a busy one, since
the suite runs on one thread; `--e2e` for the end-to-end smoke tests that spawn the built binary; no flag runs
both). ci.yml's unit tests run on an optimised Debug build; to reproduce a failure only CI shows, build
as its Build step does and test with `--no-build`. While working, run a filtered `dotnet test --filter`, and `./runtests.sh --unit` once per task. `--perf` runs `Category=Perf`, the wall-clock
budgets (the Argon2 KDFs; the redaction throughput also needs `TSWAP_PERF=1`), which every default
and CI run leaves out (#300): run it on the owner's machines before a release and after any change
to `VaultPasswordParams` or the KDFs. Or run directly:
```shell
# Linux/macOS:
TSWAP_TEST_KEY=$(openssl rand -hex 32) dotnet test ./TswapTests/TswapTests.csproj

# Windows (PowerShell):
$env:TSWAP_TEST_KEY = -join ((1..32) | ForEach-Object { '{0:x2}' -f (Get-Random -Maximum 256) }); dotnet test .\TswapTests\TswapTests.csproj
```
There is no linter configured.

**Sudo-refusal tests** (a command refuses without sudo): mark them `[NonRootFact]` or `[NonRootTheory]`
(`TswapTests/PlatformFacts.cs`), which skip with a reason in a privileged process (root, and Windows CI, which
runs elevated, so the refusal can't happen there). Don't return early on `Environment.IsPrivilegedProcess` in
a new test: that reports a test as passed that checked nothing. The same holds for any test that needs an
unprivileged process (a file root could read anyway): `[NonRootFact("why")]`, or `[UnixNonRootFact]` and
`[LinuxNonRootFact("why")]` where the platform matters too. Where only one row or case of a test needs it,
give that case a test of its own (some older tests still return early for one case, and the tests under
`TswapTests/Extract/` still carry whole-test early returns of the old kind). Assert the
platform-neutral "requires", not "sudo" (Windows says "requires an administrator prompt"). Run such commands
with the sudo bypass off (`SudoBypass: false`, or `FleetMachine.Sudo = false`).

**PTY tests**: on Linux and macOS `openpty` must exist, so the PTY harnesses in `EndToEndTests` fail (never return
early) when it is missing; ConPTY tests use `[WindowsConPtyFact]`, which skips with a reason off Windows and before
Windows 10 1809. Broker tests read the log through `ObservedLog` (thread-safe; wait for a line with `WaitForLogAsync`
before asserting on it).

**Docs and spelling guards** (`TswapTests/Docs/`): the doc-link tests and the British-spelling tests
(`SpellingTests`, allowlist `TswapTests/Docs/us-spellings-allowed.txt`) read every file git tracks *or would
track*: untracked files that `.gitignore` doesn't exclude count too. A stray local note with a US spelling or a
broken link fails the unit suite; keep such notes outside the repository or in an ignored path
(both guards already skip `wip-*.md` notes and build output).

**The skill eval** (`evals/skill/run.sh`, Linux + bubblewrap) runs agents against scenarios with
tswap and sudo shimmed; its fake agent is exercised by `SkillEvalTests` in the unit suite.
Without a usable bwrap those tests skip with a message, unless `CI_REQUIRE_BWRAP=1` (set by the
Linux CI jobs, which install bubblewrap and allow unprivileged user namespaces): then they fail. Never
point it at real secrets: every value in it is an inert marker.

## Versions and releases

- **A release** is a `vX.Y.Z` tag (or `vX.Y.Z-rc.N`) on main whose commit has the same `<Version>` in
  `TswapCli/TswapCli.csproj` (release.yml's `verify-version` refuses a mismatch). release.yml builds it with
  `-p:TswapReleaseBuild=true`, on a tag push only, so its binaries report `tswap X.Y.Z` (`tswap --version`).
- **Every other build** (local, CI on main and PRs, release.yml dispatches and dry runs) reports
  `tswap <Version>-pre-<first 7 of the commit>` (`<Version>-pre` without git): the flag is compile-time
  (`TSWAP_RELEASE_BUILD`, `VersionCommand.IsReleaseBuild`), and nothing at run time changes it. Each build leg's
  smoke checks the shipped binary's `--version` against this rule (`TSWAP_EXPECT_VERSION`).
- **After each tag, main's `<Version>` moves to the next patch** (v0.3.0 tagged: main to 0.3.1), so a development
  build reads as "pre the next release" (`0.3.1-pre-<commit>`). release.yml's last job, `bump-version`, opens that PR
  (`release/bump-<next>`, "Version <next> for development (after v<tag>)") from main's head and dispatches ci.yml on
  it; the owner merges it. A prerelease tag (`v0.3.0-rc.1`) bumps nothing, since the final release is still to come
  (`contrib/packaging/next-version.sh`). The version PR before a release changes `<Version>` only when the next
  release is a bigger step than that patch (0.3.1 to 0.4.0), and after a prerelease tag it sets the final version
  (`0.3.0-rc.1` to `0.3.0`) before that is tagged.
- **No release is tagged until `NamespaceRealKernelTests` has passed** with `TSWAP_TEST_NAMESPACE_PROOF=1` on a Linux
  6.17+ host outside any sandbox, with `strace` installed, for the commit being tagged (brief T72b): paste its summary
  line into the version PR. GitHub's hosted runners can't run it; a `workflow_dispatch` job replaces this gate once a
  6.17+ runner exists.
- **Never set a `TswapReleaseBuild` environment variable**: MSBuild reads environment variables as properties, so a
  local build would then report a plain release version. Only release.yml passes it, as `-p:`.
- **One-time owner setting** for `bump-version`: Settings > Actions > General > "Allow GitHub Actions to create and
  approve pull requests" must be on, or the job can push its branch but not open the PR (re-run the job after
  switching it on: it finds the branch and opens the PR).

## Architecture

### Privilege Boundary (sudo separation)

Commands are split by whether they require sudo (the user-facing table, subcommand by subcommand, is
[docs/commands.md](docs/commands.md#which-commands-need-sudo)):

- **No sudo**: `init` (needs a terminal for the guided setup; scripts name the slot: `init --yubikey`, `--fido2` (still needs a terminal for the key's PIN), `--tpm`, or `--secure-enclave --with-touch|--no-touch`; AI agents shouldn't run it: creating a vault is the user's work, and it prints the recovery key, #253; with stdout not a terminal it writes the key only to --recovery-key-out <file>), `agent start|serve|stop|status`, `create <name>`, `ingest <name>`, `names`, `slots`, `run <cmd>`, `totp <name>`, `burn <name>`, `burned`, `conflicts [name] [--json]`, `conflicts --ack <name>`, `check <path>`, `redact <file>`, `tocomment <file>`, `extract [--dry-run] --json <file-or-folder ...>` (agents give `--json`, or stdin from `/dev/null`: on a terminal without it, a real run may ask the user which suggested settings to store; refuses sudo and elevation; stores the secrets and rewrites YAML and JSON files with markers; opens the vault, metadata only), `extract rule list`, `prompt`, `prompt-hash`, `completion <shell>`, `installscript`, `version` (or `--version`), `migrate` — AI agents may use these, except `init` (above) and `agent start|serve` (the user's: they read the vault password at a terminal)
- **No sudo for a burned secret, sudo otherwise**: `rotate <name> [len]`, `ingest --rotate <name>` — replacing a burned (already compromised) secret is the agent's job; replacing one still in use could break the services using it, so that needs sudo. Listed with the no-sudo commands on the help screen.
- **No sudo, moving the vault folder** (brief T25, #310): `vault move <new-folder> [--yes]` copies this machine's vault folder elsewhere (e.g. out of the config folder before sharing it), checks the copy, points this machine's `config.json` at it and keeps the old folder renamed `<old>.moved-<UTC timestamp>`; it refuses root on Unix. Like `init`, it is the user's work: an AI agent never moves the vault. `--yes` is needed for a folder that isn't this machine's default (`<config folder>/vault`). On the help screen `vault` stays `[sudo]` (its `merge` and `reindex` need it), as `slot` does.
- **No sudo here, human use only, enrolling over SSH** (brief T27, #191): `slot enrol --via <user@host>` runs `slot request` and `slot accept` on this machine and `slot approve - -` and `slot merge -` on the other machine over SSH, under its `sudo -n` (`--no-remote-sudo` drops it, `--remote-tswap <path>` names tswap there). It adds a way into that vault: an AI agent never runs it (it is in the prompt's "must NEVER use" list). The `-` forms (`slot approve - -`, `slot approve - <approve-file>`, `slot approve <request-file> -`, `slot merge -`) read the file from stdin or write the approve file to stdout and need sudo as their file forms do. Brief T28: that is now `--batch`; the default is interactive (it needs a terminal here): `slot stage <id> put|get|clean` moves the files through the host's staging folder without sudo, and `sudo tswap slot approve|merge --staged <id> --expect <sha256>` run on the host over `ssh -t`, so sudo and the vault may ask there.
- **No sudo, plumbing, human use only** (brief T28): `slot stage <id> put request|receipt`, `slot stage <id> get approve`, `slot stage <id> clean` move an enrolment's files between an SSH session and `<config dir>/enrol-staged/<id>/`; refused under a sudo escalation on Unix (a root login without `SUDO_USER` may stage). `slot enrol` runs them on the host; in the prompt's "must NEVER use" list.
- **No sudo, joining a shared vault folder**: `init --vault-dir <folder>` writes this machine's own config only. `slot accept <file>` on a record-store machine, and `slot accept <file> --vault-dir <folder>`, also write the new slot into the **shared keyring** (a union with the file) without sudo: the human gate for that slot is the earlier `sudo tswap slot approve` on an enrolled machine, which produced the approve file.
- **No sudo, the broker** ([docs/BROKER.md](docs/BROKER.md)): `broker serve` runs as the vault's own user (it refuses root), and `broker forward` and `broker call` run inside a container (they need no vault). `broker unlock|lock|status` (brief T17: a broker whose slot has the vault password starts locked) run as the vault user and refuse sudo. `broker check` (brief T70) runs only as the vault user (it refuses root and any other uid) and only reads `broker.json` (and `config.json` for the vault folder): exit 0 when this tswap would load it, 1 with the first problem of each entry otherwise. `broker route add|remove`, `broker socket add|bind|remove` and `broker template add|remove` require sudo. On the help screen `broker` is listed without `[sudo]` because its main subcommands never need it.
- **No sudo, the vault-password agent** (brief T17): `agent start [--timeout <d>]`, `agent serve [--foreground]`, `agent stop`, `agent status`. `agent start|serve` refuse root; `agent stop|status` work under sudo too (they report `(as root, for <name>'s agent)`). The agent holds the stretched vault password and returns the vault key over a socket to the vault user's own commands (and root); no command prints a secret value from it. `TSWAP_AGENT_SOCK` overrides the socket path (Unix only), for clients and for `agent start|serve`; sudo drops it, and root's client then finds the owner's agent through the vault folder's owner. `agent start` and `broker unlock` read the password at a terminal: an AI agent asks the user to run them.
- **Requires sudo**: `add <name>`, `get <name>`, `list`, `delete <name>`, `export <path>`, `import <path>`, `slot approve <request-file> <approve-file>` (or `-` for either), `slot add --yubikey|--fido2|--tpm|--secure-enclave`, `slot merge <file>` (or `-`), `slot approve --staged <id> --expect <sha256>` and `slot merge --staged <id> --expect <sha256>` (brief T28: the staged file, refused unless its SHA-256 matches), `recover --yubikey|--tpm|--secure-enclave`, `migrate --to-records [--vault-dir <dir>]`, `vault merge <other-vault-dir>`, `vault reindex`, `restore <name>`, `restore <name> --discarded`, `conflicts --clear <name>`, `apply <file>`, `extract rule add|remove|set` (the operator's detection rules and attach policy, `/etc/tswap/detection-rules.json`), `extract rule add|move attach-setting` (Linux only: the value is typed on the controlling terminal, never read from stdin; refused inside a multiplexer or editor terminal unless the operator's rules allow it; see [docs/commands.md](docs/commands.md#adding-an-attach-entry-rule-add-and-rule-move)), `vault accept-rollback <name>|--file <hash>|--all`, `vault restore-slots [--yes]` — exposes secret values or changes what the vault holds

**Classic vaults are migration-only (v0.2, brief T16-S1):** on a classic single-file vault every
command that opens the store refuses (`ICliCommand.WorksOnClassicVault`, checked once when
`CommandContext.Storage` opens), except `init` (which refuses with its own message), `migrate` and
`export`. `init` makes a record vault (`<config dir>/vault` or `--folder <dir>`) with the
`record-format` marker; `vault reindex` rewrites every record in record format 3 (keyed
fingerprints in an encrypted metadata section, value sections encrypted once and copied).

`slot approve` specifically: it unlocks an *existing* vault and writes out an artifact that
decrypts that vault's master key for whoever holds the matching private key — the same
sensitivity class as `export`. `slot`'s other two subcommands, `slot request <file>` and
`slot accept <file>`, do *not* require sudo — they run on a machine with no existing usable
vault yet (mirroring `init`) and never touch an existing vault's secrets. Because
`ICliCommand.RequiresSudo` is a single per-command flag and this codebase has no "sometimes
sudo" precedent, the `slot` command as a whole is bucketed under `[sudo]` on the `--help`
screen and in this list; the runtime `RequireSudo` check itself only actually fires inside
`slot approve`, `slot add` (every backend: it unlocks this machine's vault and adds a plugged-in
YubiKey or security key, or this machine's TPM or Secure Enclave, to its keyring as a new slot, a new way to decrypt it) and `slot merge` (which unlocks
this machine's vault and adds the slots of a slot receipt, each a new way to decrypt it; another
copy of a record vault is folded in with `vault merge <its vault folder>` instead, #247). `recover` (its own command, `RequiresSudo`) opens the vault with the
recovery private key, read from stdin only, and enrols this machine's hardware as a new slot.

This enforces that AI agents can use secrets (`run`) but cannot read or enumerate values.

**Which vault sudo uses** (`CliEnvironment.ResolveConfigDir`): privileged on Unix with `SUDO_USER`
set, the home folder comes from `getpwnam(SUDO_USER)` (`TswapCore/UnixPasswd.cs`) and is used only
when `SUDO_UID` is set, numeric and equal to that entry's uid (the lookup reads `struct passwd`
on Linux and macOS only; elsewhere it finds no user); anything else refuses with a
`TswapException`. `SUDO_USER=root` or `SUDO_UID=0` is root's own folder; privileged without
`SUDO_USER` (a root service, `su`) uses HOME's folder, which with plain `su` is still the caller's
HOME; `sudo -i` keeps `SUDO_USER`, so it uses
the invoking user's vault. `TSWAP_CONFIG_DIR` overrides all of it. The config folder is resolved
lazily, at the first command that needs the vault (`ICliCommand.NeedsVault`, default true): help,
`prompt`, `prompt-hash`, `completion`, `installscript` and `version` work without a home folder.
`tswap --version` and `tswap version` alone are answered at the top of `CliHost.Run`, before startup reads
the environment (brief T18): no config folder, vault, hardware, agent or sudo check.

**Global flags**: `-v`/`--verbose` count only before the command name
(`CliEnvironment.SplitGlobalFlags`); from the command name on, every argument is the command's
(`tswap run grep -v ...`).

`names`, `burned`, `conflicts` and `check` accept `--json` for machine-readable output (exit codes
unchanged). `completion <bash|zsh|fish|powershell>` prints a shell completion script generated
from the command registry; `installscript` also installs completions for the detected shells
(writing to each shell's auto-load location, printing the one activation line for zsh/PowerShell
rather than editing rc/profile files).

### YubiKey selection (several keys plugged in)

`YubiKeySelection` (TswapCore/Vault) decides which plugged-in key an **unlock** uses, built by
`CommandContext.UnlockSelection()`:
- `TSWAP_YUBIKEY_SERIAL` set: that key only; not plugged in, without a slot (keyring) or not
  enrolled (classic), or not a number: an error.
- stdin is a terminal (`IConsole.IsInputRedirected` false): the user picks, the prompt on
  **stderr**, the default a touch-required key.
- otherwise (scripts, agents): **never prompt**. Keyring vaults try the keys that have a slot in
  the order no-touch, unknown, touch-required (the posture recorded in each slot's
  `YubiKeySlotBlob`) and the first that unwraps `K_v` wins; a classic XOR vault takes the first
  enrolled key that answers. Fail only when none can unlock.
`create`'s YubiKey-entropy key follows the same rule (`SelectEntropySerial`), except that
unattended it takes the first plugged-in key without a touch order (no slot to read it from): a
touch key first in plug order makes an unattended `create` wait for its touch. Enrolment
(`init`, `slot add`, `slot request`: `ChooseSerial`/`ChooseSerialAmong`) still prompts which key
to enrol. Tests: `TwoYubiKeysTests` (FleetMachine `RunOnTerminal` plays a terminal).

**Several tswap processes (brief T29, #273, #301).** Every call that can reach a YubiKey or security key, OTP and
FIDO2 alike, runs under one per-user cross-process lock, `YubiKeyLock` (TswapCore/Vault), through two decorators that
`CliHost` puts around the one YubiKey service and the FIDO2 device layer: `LockedYubiKeyService` (every
`IYubiKeyService` member implemented explicitly, `IsSimulated` without the lock) and `LockedFido2Keys` (`CanList` and
`OtherBrands` without it). The lock is per device call, not per command: tswap's own prompts between calls (vault
password, key choice) hold nothing, while the FIDO2 PIN prompt runs inside the call, so a second tswap shows no PIN
prompt until the first is done. The file is `<home>/.cache/tswap/yubikey.lock` (Windows
`%LOCALAPPDATA%\tswap\yubikey.lock`), the home resolved as for the config folder (the invoking user's under sudo,
`CliEnvironment.YubiKeyLockPath`) and independent of `TSWAP_CONFIG_DIR`, so `sudo tswap get` and the user's own
`tswap run` share it, and so do several vaults of one user. Unix: `UnixLockFile.TryTake` as the folder's owner
(`DirectoryOwnerMatcher.AsOwner`), the folder made 0700 when missing; Windows: a `FileShare.None` stream. Within one
process a `SemaphoreSlim` gate, tried without blocking, serialises threads (the broker's handlers). A held try writes
`YubiKeyLock.WaitingLine` once on stderr, polls every 100 ms, and gives up after 60 s (`YubiKeyLock.Timeout`) with
`OtpFailure.Busy` and `TimeoutText`; after a wait `GoingOnLine`. A timeout is remembered: the next take tries once
without waiting and fails at once while still held, or takes the lock and forgets. Every broker unlock
(its vault sources `VaultBrokerSecretSource` and `VaultSshKeySource`: routes, templates, ssh-agent signatures, the ssh
keys' load at `serve` start and after `broker unlock`) waits at most `BrokerLimits.YubiKeyWaitBudget` (`UnlockTimeout`
less 5 s, 25 s; `YubiKeyLock.WithWaitBudget`), so the wait ends as a failed unlock before the broker abandons it. When the lock can't be taken (no home, the folder can't be made, an owner switch fails) tswap prints
`YubiKeyLock.Warning` once and goes on without it. The owner switch only happens in a privileged process, and
`broker serve` and `agent serve` refuse root, so no multi-threaded process switches identity. Off in test mode
(`TSWAP_TEST_KEY`) unless `TSWAP_TEST_YUBIKEY_LOCK=1` (Debug builds only), so tests never write into the real home.
Without the lock (an older tswap, ykman, a browser), a challenge whose answer is cut short reports
`OtpFailure.Interrupted` ("...'s answer was cut short: another tswap or app used the key at the same time").

**The touch posture** is explained once where it is chosen (enrolment, `migrate`) on stderr and
acknowledged in `config.json` (`AcknowledgedTouch`); everyday commands print one line only for a
posture that changed since (`SecurityWarnings.NoticeIfChanged`); `tswap slots --ack` acknowledges.
It is detected from whether the key asked for a touch while it answered the challenge, which Yubico's
.NET SDK reports through its touch notifier (`YubicoOtpKeys.Calculate`, `UseTouchNotifier`;
`IYubiKeyService.ChallengeReportingTouch`). A configured slot's touch setting can't be read from the key
(`SdkYubiKeyService.DetectTouchRequirement` returns null). Every notice goes to stderr.

### YubiKey XOR Redundancy (classic vaults, migration only)

Classic vaults made by `init` before v0.2 work like this (v0.2 only migrates or exports them): two YubiKeys produce HMAC-SHA1 responses (K1, K2). An XOR share (K1 XOR K2) is stored in config. At unlock time, either key can derive the other key via the XOR share, then both are combined with PBKDF2 to produce the master key. The master key is never persisted.

### Cryptography

- **Encryption**: AES-256-GCM (random nonce per operation)
- **Key derivation**: PBKDF2-SHA256, 100k iterations
- **YubiKey challenge-response**: HMAC-SHA1 on slot 2 through Yubico's .NET SDK (`Yubico.YubiKey` 1.18.1, `TswapCore.csproj`), over the key's OTP (keyboard HID) interface; the challenge string is UTF-8, zero-padded or truncated to a 64-byte frame (`SdkYubiKeyService.ChallengeReportingTouch`). Slot 2 is programmed by `tswap yubikey setup` (`YubicoOtpKeys.ProgramSlot2`: HMAC-SHA1, HMAC_LT64, touch per flag, a host-RNG secret, verified by one challenge).

### Stdin Ingestion (`ingest` command)

Allows piping secrets from external sources (e.g., `kubectl`, `vault`) without the agent seeing plaintext. Reads all of stdin, trims trailing whitespace, errors if secret already exists or stdin is a terminal.

### Burn Tracking (`burn` / `burned` commands)

Agents can mark secrets as burned (compromised/seen) via `burn <name> [reason]`. The `burned` command generates a rotation report. The `names` command shows `[BURNED]` markers. Re-burning an already-burned secret is rejected — the original incident record is preserved.

### Agent Prompt (`prompt` / `prompt-hash` commands)

`prompt` outputs a complete, ready-to-use SKILL.md file (YAML frontmatter + usage instructions). Install it once so your agent loads it automatically when relevant:

```bash
mkdir -p .claude/skills/tswap
tswap prompt > .claude/skills/tswap/SKILL.md
```

The install path varies by agent — Claude Code uses `.claude/skills/`, other tools (Copilot, Cursor, Gemini CLI, Codex CLI) differ; consult your agent's documentation. `prompt-hash` outputs the SHA-256 hash of the full output for cache validation. Neither command requires YubiKey or sudo.

### Token Substitution (`run` command)

Pattern `{{secret-name}}` in commands is replaced with actual values only in the subprocess; a TOTP secret (a value holding `otpauth:`, brief T58, #374) gives its current code instead of its seed, `{{name:totp}}` also for a bare Base32 seed, and `tswap totp <name>` prints the code (docs/commands.md, "TOTP secrets"). `{{name:discarded}}` (brief T60, #312) gives the one value a merge set aside for that secret, as `{{name}}` gives its value, and is refused when the secret holds none or several (`tswap conflicts` lists them; docs/commands.md, "Values a merge set aside"). Exfiltration prevention blocks commands like `echo`, `cat`, `env` and pipe/redirect operators. With a `{{@file}}` token (below) it also refuses any word of the command that is a printer, encoder, copier, shell or interpreter (`cp`, `base64`, `sh`, `python`, `sed`, …; `install` only as the program, behind a wrapper such as `nice`, or as the command of `find -exec`, `-execdir`, `-ok` or `-okdir`, so `helm install` works; a lower-case `r` and `coffee` likewise).

### Files with secrets: `run` with `{{@file}}`

`tswap run helm upgrade --install app ./chart -f {{@values.yaml}}`: the token `{{@path}}` (a path, resolved against the current directory) names a file with `# tswap: <secret-name>` markers. `run` fills it in memory (`Apply.ApplySecrets` semantics), writes the copy into a private `0700` folder (`FilledFiles`: `$XDG_RUNTIME_DIR` when it is the user's own, else the temp folder; Windows: a current-user-only ACL), replaces the token with the copy's path, redacts every written form (plain, quoted, base64, base64url, and a multi-line value's `\r\n`, `\n`, lone-`\r` and PTY-printed forms), and zeroes and deletes the copy when the child exits (also on SIGINT/SIGTERM/SIGHUP; a sweep at the next file-token `run` removes folders a SIGKILL left). Before writing anything, it refuses a command in which any word is a printer, encoder, copier, shell or interpreter (the check also runs on what `{{name}}` tokens expand to, and that refusal names the token). It also refuses to run as root. `sudo tswap apply <file>` is the human-only form that prints the filled file to stdout; agents never use it, and nothing suggests `<(tswap apply …)`. Limits: docs/security-model.md ("Files with secrets").

### Storage

Config directory: `~/.config/tswap/`
- `config.json` — YubiKey serials + XOR share (plaintext, not secret)
- `tpm-primary.json` — on Linux, the name of the TPM's primary key for this machine's TPM slots made before 0.4.1 (`TpmPrimaryPins`, #502; not secret)
- `secrets.json.enc` — AES-256-GCM encrypted secrets database
- `seen-records-<16 hex>.json` — brief T61: the newest state of each record this machine read (hashed names and stamps), for rollback detection; 0600
- `seen-keyring-<16 hex>` — brief T61: every keyring slot this machine read (a complete keyring); 0600

A record vault's folder may also hold `vault-password` (brief T17, `VaultPasswordFile`, 130 bytes):
the vault password's Argon2id salt and parameters, a verifier and a key check, all useless without
the vault key. Whether a slot needs the password is in that slot's own hardware blob (YubiKey slot
blob v2, `TSTP` / `TSSE` headers; `SlotPassword.Classify`); the keyring format is unchanged. The
agent's socket is `agent-<16 hex of the vault id>.sock` in the vault user's run folder
(`AgentSocketPath`). See docs/vault-password-and-agent.md and docs/design/multi-machine-keying.md.

Load/save of both files sits behind `TswapCore.IVaultStore`; `Storage` is the default
single-file implementation. Commands depend on the interface, so an alternative backend
(age file, OS keychain) is a new `IVaultStore` swapped in at the composition root.

**The record store** (brief T6, `RecordVaultStore`, selected by `"Store": "records"` in
`config.json` via `VaultStores.Open`): `config.json` keeps machine fields only (`VaultDir`,
`OriginId`, `LastHlc`, `VaultId` and the backend's own); the shareable vault folder holds `keyring` and
`records/<HMAC(K_names, name) hex>`, one `SecretRecordCodec` record per secret (value, tombstone
or burned; HLC write stamp + origin id authenticated in the header; padded to 256-byte buckets).
`LoadConfig` composes `Config.Keyring` from the folder (a union with sync conflict copies);
`SaveSecrets` writes only changed records, re-reading each first (stale-write guard). Merge rules
live in `RecordMerge`. `migrate --to-records` converts a classic vault; `vault merge` folds in
another copy. Every vault-folder file goes through `DirectoryOwnerMatcher`.
Read commands decrypt only what they use (T16 Stage 2, #220): `redact`, `tocomment`, `check`, `names`,
`list` and `burned` read metadata only (`LoadMetadata`; `redact` and `tocomment` match by fingerprint
through `SecretMatcher`), and `get`, `apply` and `totp` decrypt only the records they name (`VaultView`,
`RecordVaultStore.OpenSecret`; `totp` only the current value's section).
Write commands decrypt only what they use too (T16 Stage 2b): on format 3 records `create`,
`ingest`, `burn`, `delete`, `add` and `import` decrypt no value, `rotate` only the current value, once, to refuse a
TOTP seed (brief T58), and `restore` only the previous value it puts back (`VaultWriter`,
`RecordVaultStore.OpenForWrite`), except where the written record itself can only be decided or merged by its value: `add` compares that record's
current value when its stored fingerprints are of another variant-set version or missing, a
retained version without fingerprints is fingerprinted from its own value, and a record whose
conflicted copies only plaintext can merge, like a format 2 record, is decrypted whole. Only
`export` and `migrate` (by their nature) and `vault merge` and `vault reindex` (follow-up #271)
read every value; new code never calls `LoadSecrets` or `SaveSecrets` to read or write anything
else.

<a id="code-organization-tswapcli"></a>
### Code Organisation (TswapCli)

The `TswapCli/` project is the executable (assembly name `tswap`):
1. **`Program.cs`** / **`CliHost`** — `Program.cs` hands the real console and process environment to `CliHost.Run`, the composition root: resolves the environment, wires real or test services, dispatches, and maps exceptions to exit codes (tests call `CliHost.Run` with a scripted environment)
2. **`CliEnvironment`** — config-dir resolution, lazy (TSWAP_CONFIG_DIR override, SUDO_USER mapping via passwd, XDG, legacy dir migration), invocation prefix, leading global flags, `TSWAP_YUBIKEY_SERIAL`
3. **`IConsole` / `SystemConsole`** — console seam (output, masked password input) so commands are testable in-process
4. **`CommandContext`** — services handed to every command (console, storage, YubiKey service, FIDO2 service (`Fido2`), the controlling terminal (`Terminal`), vault unlocker, sudo enforcement)
5. **`CommandRegistry`** — name → command dispatch; the help screen is generated from command metadata
6. **`Commands/`** — one class per command implementing `ICliCommand` (init, slot, recover, agent, create, ingest, rotate, restore, names, burn, burned, conflicts, prompt, prompt-hash, run, check, redact, tocomment, apply, migrate, add, get, list, delete, export, import, vault, broker, installscript, completion, slots, yubikey, version)

YubiKey hardware access is abstracted behind `TswapCore.Vault.IYubiKeyService` (`SdkYubiKeyService` implements it over `IOtpKeys`: `YubicoOtpKeys` makes the SDK calls, and `YubicoSdk.EnsureInitialized` sets the SDK's crypto creators, the Linux `libudev.so.1` resolver and silent logging; on Linux the SDK's PC/SC calls go through tswap's own loader, `TswapCli/Native/pcsc-loader.c`, which forwards to `libpcsclite.so.1` when it is present and otherwise uses a stand-in that answers `SCARD_E_NO_SERVICE` (`PcscStrategy.Describe()`); `TestKeyYubiKeyService` simulates for tests). Vault unlock goes through `IHardwareKeyService` — `YubiKeyHardwareService` holds the challenge/XOR/PBKDF2 logic of plain vaults and legacy pair keyring slots, and `VaultUnlocker` selects the backend from `Config.Backend` (null ⇒ YubiKey), then (keyring vaults) falls back to one-key YubiKey slots (`YubiKeySlotBlob`/`YubiKeySlotKek`, one key per slot; see [docs/design/hardware-backends.md, YubiKey keyring slots](docs/design/hardware-backends.md#yubikey-keyring-slots-one-key-per-slot-brief-t4-issue-184)). The TPM (Windows/Linux) and Apple Secure Enclave (macOS) backends were added at this seam; see `docs/design/hardware-backends.md`.

**FIDO2 slots (v0.3.0, issue #193; any brand since brief T19):** a security key's FIDO2 hmac-secret credential as a keyring slot (`Fido2SlotBlob`, the
`TSYK` blob's version 3; `Fido2SlotKek`; `YubiKeySlotKinds.Classify` routes every YubiKey blob). Commands and the
unlocker use `TswapCore.Vault.Fido2.IFido2Service` (`Fido2Service`), which works over the device seam `IFido2Keys`:
`CompositeFido2Keys` on Linux and macOS (key refs `sdk:`/`libfido2:`), over `SdkFido2Keys` (Yubico's SDK, raw CTAP2
commands under a PIN token, YubiKeys) and `Libfido2Fido2Keys` (every other brand, through libfido2 loaded at run time
only if installed: `TswapCore/Vault/Fido2/Libfido2/`, a function-pointer binding of 57 functions; it skips Yubico's
vendor id; under sudo `Libfido2Loader` loads only a root-owned libfido2 from an allow-list, refusing with any
`LD_*`/`DYLD_*` variable set, docs/security-model.md "libfido2 under sudo"), `WebAuthnFido2Keys` (Windows,
`webauthn.dll`, every brand; its dialog asks for the PIN) and `FakeFido2Keys`/`FakeLibfido2` (tests). The two backends
send the same CTAP2 parameters, so a slot made by one opens on the other. Every FIDO2 message lives in `Fido2Texts`;
device implementations throw only `Fido2DeviceException` and carry no user text. `CliHost` builds one service (none in
test mode) for the unlocker and `CommandContext.Fido2`; the PIN comes from `Fido2PinPrompt` over
`CommandContext.Terminal` (`/dev/tty` on Linux and macOS, never stdin; no terminal: no FIDO2, on every OS). No
automated test may create a credential or ask for a PIN on a real key; the owner's checks are in
[docs/superpowers/fido2-owner-checks.md](docs/superpowers/fido2-owner-checks.md).

`TswapCore/` holds shared library types: `Config`, `Secret`, `SecretsDb` records, `Crypto`, `Storage`, `Prompt`, `InstallScript`, and the `JsonSerializerContext` (source-generated, required for NativeAOT). The reading and detection layer below TswapCore is a library of its own, https://github.com/stevedcc/SecretLocator, as a git submodule in
`external/SecretLocator` ([docs/design/2026-12-secretlocator-plan.md](docs/design/2026-12-secretlocator-plan.md)). `SecretLocator/SecretLocator.csproj` compiles its source with
tswap's SDK and lock file. **Change the library in its own repository**, with its tests; then move the submodule to the new commit here
(`git -C external/SecretLocator fetch && git -C external/SecretLocator checkout <commit>`, then `git add external/SecretLocator`), only to a
commit on its `main` (ci.yml checks), point the docs' links at it (`SubmoduleTests` names them), and run tswap's suite. A YamlDotNet bump goes into both projects. tswap uses what is public in it. Its namespaces
are `SecretLocator` and, for `Yaml/`, `SecretLocator.Yaml`; the paths below are the library's.
`SecretLocator/Yaml/` (brief T72, #171) is the YAML layer over YamlDotNet's low-level Scanner and Parser
(`YamlSource`, `SpanRecordingScanner`): structure comes from a comments-off parse and comments from
`YamlSource.ScanComments`, a guarded second pass, because YamlDotNet's Parser with comments on fails on valid YAML or
drops a comment (YamlDotNet/YamlDotNet#1171); the reflection serialiser is never used, and tswap's own projects never name
YamlDotNet (`YamlDotNetUsageTests`). `YamlStructure.Read` is that layer for a host that rewrites a text: the marker fill reads through it.
`TswapCore/Extract/` holds the scan (`ExtractScan`), the vault's view of it (`IExtractVault`; `TswapCli/ExtractVaultView`),
the fields (`ExtractFields`), the plan, its trial fill and verification (`ExtractPlan`, over `MarkerFill.FillInserted` and `JsonMarkerFill.FillInserted`) and
the `elsewhere` scan; `TswapCli/ExtractWrite.cs` writes the vault and the files (`DirectoryOwnerMatcher.ReplaceUserFile`).
`SecretLocator/` itself holds the two readers `extract` reads files through, `YamlScalarReader` and `JsonScalarReader`, with their
model (`ScannedModel.cs`):
every scalar with its exact span, key path and position, and every comment. They never throw for anything in the
input, and no parser, reader or decoder message ever leaves them (such a message can hold the input): a failure is a
`ReadFailure` with a fixed reason (`parse-error`, `too-deep` or `internal-error`) and at most a line and column.
Beside them is the detection: `SecretScan.Judge` judges every scalar, key and comment of one text (`Detection` over
`DecisionTable`, `KeyWords`, `ValueShapes`, `CapabilityUrls`, `Exclusions`, `SettingValues`, `EnvEntries`, `EmbeddedConfig`) under
`DetectionRules`. It knows no tswap marker: tswap's rules start at `ExtractRules.BuiltIn` (`TswapCore/Extract/`), which adds
`TswapMarkers` and the vault's longest value. `RunScan.JudgeRepeats` then judges again every value equal to one the run
stores, or to one its host holds: tswap answers from the vault. Every other pass over a run or the vault is `ExtractScan`'s.
`SecretLocator/Yaml/YamlTypes.cs` is YAML's plain-scalar typing (the 1.2 core schema and the 1.1 type pages); whether a
value fits a `plain-type` when written is the fill's question (`TswapCore/Markers/PlainFit.cs`).

**The vault password (brief T17, v0.2.0):** `TswapCore/VaultPassword/` (stretching with Argon2id, the
locked-memory `StretchedPassword`, the `vault-password` codec, the refusal texts) and `TswapCore/Agent/`
(the agent's wire protocol, server, client, socket paths, peer checks). `VaultUnlocker.Unlock` runs
four passes: every password-free slot, then the agent (`UnlockSources.AskAgent`), then one terminal
prompt (`UnlockSources.Prompt`), then (pass 4) the FIDO2 slots, last because PIN tries are limited
(`UnlockSources.Fido2Pin`, null without a terminal); a vault without password slots never contacts an agent, and
one without password or FIDO2 slots never prompts. When the vault has YubiKey slots and this machine's own slot has the password and asks for no touch, the agent
comes first, and the agent and a password broker try that slot first (`UnlockSources.PasswordHeld`), so no YubiKey is listed (#484, #682).
`VaultUnlocker.UnlockWithPasswordSlots` is the proof of `agent start` and `broker unlock`: only this
machine's password slots, with a given stretched password. `agent serve` and `broker serve` never ask
an agent (they pass `AskAgent: null`).

Secret redaction of subprocess output (used by `run`) comes from the [`RedactingPty`](https://github.com/stevedcc/RedactingPty) NuGet package — runs a child process in a PTY while streaming its output through find/replace filters. It was originally an in-repo library (`ConsoleIntercept/`) and was extracted to its own repository once it proved dependency-free and independently useful.

## Working with tswap as an AI Agent

When working in this repository and tswap is initialised (YubiKey present), follow these rules:

1. **Install the skill** (one-time, per project): `mkdir -p .claude/skills/tswap && tswap prompt > .claude/skills/tswap/SKILL.md`. After installation the SKILL.md is loaded automatically by your agent when relevant — no need to run `tswap prompt` at session start.
2. **Keep it current**: Re-run the install command whenever `tswap prompt-hash` changes so your skill file stays up to date.
3. **Never use sudo commands** — they expose secret values. Use `create`, `ingest`, `names`, `run`, `totp`, `burn`, `burned`, `conflicts` (listing and `--ack`; `--clear` needs sudo), `check`, `redact`, `tocomment`, `prompt`, `prompt-hash`, and `migrate` only, plus `rotate` / `ingest --rotate` to replace a **burned** secret (rotating one that isn't burned needs sudo: ask the user). If a command says the vault needs the vault password, ask the user to run `tswap agent start` in their terminal; never handle the vault password yourself.
4. **Use `{{token}}` substitution** via `run` to pass secrets to commands without seeing them.
5. **Burn immediately** if you accidentally see a plaintext secret: `tswap burn <name> "<reason>"`.

### Prerequisites

- YubiKey access, per OS (no ykman and no `libpcsclite` needed anywhere; details in
  [docs/install.md](docs/install.md)):
  - Linux: Yubico's udev rule (access to the key's hidraw device)
  - macOS: Input Monitoring for the app that runs tswap (System Settings → Privacy & Security → Input Monitoring), for
    the OTP slot only; a FIDO2 slot needs none
- Security keys of other brands (FIDO2 slots only): libfido2 on Linux (`libfido2` on Fedora, `libfido2-1` on
  Debian/Ubuntu) and macOS (MacPorts for sudo use, or Homebrew without sudo); nothing on Windows
  ([docs/install.md](docs/install.md#libfido2-security-keys-other-than-yubikeys)). The unit tests' binding smoke test
  (`Libfido2SmokeTests`) skips without it unless `CI_REQUIRE_LIBFIDO2=1`.
- YubiKeys with slot 2 configured for HMAC-SHA1 challenge-response: the commands are in
  [docs/setup.md, "Preparing a YubiKey"](docs/setup.md#preparing-a-yubikey). Prefer the touch-required
  setting; a key without touch (less secure: no button press) is for CI/automation only.
- Exactly the .NET SDK version that `global.json` names (.NET 11, `rollForward: disable`, since the lock files pin the
  SDK's own ILCompiler packages; build time only). Distribution and Homebrew packages follow the newest patch: install
  the exact one with `dotnet-install.sh --version <version>` (Windows: `dotnet-install.ps1 -Version <version>`), the
  version being `sdk.version` in `global.json`. Without it, `dotnet` in the repository prints `A compatible .NET SDK
  was not found.`, `Requested SDK version: <version>` and `Install the [<version>] .NET SDK or update
  [<clone>/global.json] to match an installed SDK.`
- For sudo commands: copy the compiled binary to `/usr/local/bin`
