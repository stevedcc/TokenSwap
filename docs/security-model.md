# Security model

This page is for anyone deciding whether tswap fits their setup, or checking what a given vault
protects against. It covers the sudo split, the threat model and its non-goals, what each kind of
slot needs to unlock, the touch posture, what the vault password does and doesn't protect, what
a synced vault folder can't detect yet, and what a future quantum computer could break.

The broker has its own threat model: [broker-threat-model.md](broker-threat-model.md).

## The sudo split

tswap draws a privilege boundary with sudo:

- Commands that **use** secrets don't need sudo.
- Commands that **reveal** a value, remove or replace a value that is still good, or administer the
  vault need sudo.

The list of which command needs sudo, subcommand by subcommand, is in
[commands.md](commands.md#which-commands-need-sudo).

An AI agent (Claude Code, Copilot, etc.) can:

- generate strong random passwords with `create`: the value is never displayed;
- see what secrets exist with `names`: just the names, no values;
- use secrets in commands with `run`: tokens are substituted internally, and a file with `# tswap:`
  markers through `{{@file}}` ([below](#files-with-secrets-run-with-file)).

An AI agent **without sudo** (no passwordless sudo for its user, and never given the sudo
password) **cannot**:

- read a secret value (`get` requires sudo);
- set a secret to a known value (`add` requires sudo);
- enumerate secrets with metadata (`list` requires sudo);
- print a file with the values filled in (`apply` requires sudo);
- delete secrets (`delete` requires sudo), or run any other command that needs sudo;
- exfiltrate via `run` in the blocked ways: `echo`, `printf`, pipes, redirects, and inline
  shell/interpreter code (`sh -c`, `python -c`, ...) are blocked. The blocklist is shallow: a
  program such as `curl`, or a script file, can still take a value out (see
  [What tswap does not protect against](#what-tswap-does-not-protect-against)).

Agents should never run sudo. The roles that follow from this split, and an example allowlist, are
in [agent-integration.md](agent-integration.md).

### Which vault a command under sudo uses

- Under `sudo` (tswap running as root), tswap uses the vault of the user who ran sudo:
  `SUDO_USER`'s home folder from the system's user database, used only when `SUDO_UID` matches that
  user's uid (otherwise tswap refuses). That includes `sudo -i`. A tswap that isn't running as root
  ignores `SUDO_USER`, so `sudo -u <another user>` uses that user's own vault.
- `SUDO_USER=root` means root's own folder.
- Without `SUDO_USER` (a root service, or `su`) tswap uses the folder under `HOME`, which with plain
  `su` is still the caller's.
- `TSWAP_CONFIG_DIR` overrides all of this.
- **Windows:** an elevated prompt keeps your `APPDATA`, so it uses your own vault.
- **Linux:** under sudo tswap can't know your `XDG_CONFIG_HOME`, so it uses `<home>/.config/tswap`.
  If you set `XDG_CONFIG_HOME` to something else, set `TSWAP_CONFIG_DIR` to your config folder and
  keep it for sudo commands:

  ```bash
  export TSWAP_CONFIG_DIR="$XDG_CONFIG_HOME/tswap"
  sudo --preserve-env=TSWAP_CONFIG_DIR tswap get ...
  ```

  Keeping a variable this way needs the same sudoers permission as `sudo VAR=value` (implied for an
  `ALL` command); otherwise, if sudoers lets you run `env`, use
  `sudo env TSWAP_CONFIG_DIR="$TSWAP_CONFIG_DIR" tswap ...`, as the
  [broker guide](BROKER.md#setting-up-the-broker) does.

### libfido2 under sudo: root-owned only

FIDO2 slots on security keys other than YubiKeys go through libfido2 on Linux and macOS, loaded at
run time ([install.md](install.md#libfido2-security-keys-other-than-yubikeys)). The sudo split
above rests on root's code staying root's: a library you can replace, loaded into `sudo tswap` while
the vault is open, would hand code running as you root and every secret. So:

- **Under sudo** (a privileged process) tswap loads libfido2 only from an allow-list of root-owned
  folders: `/usr/lib64`, `/usr/lib` and the multiarch folder of the process's architecture
  (`/usr/lib/x86_64-linux-gnu`, `/usr/lib/aarch64-linux-gnu`) on Linux, `/opt/local/lib`
  (MacPorts) on macOS; never a bare library name, never the folder of the tswap binary, never
  Homebrew or `/usr/local/lib` (either can hold a library that loads its dependencies from the
  user's `/opt/homebrew`). Checking only the library file would not be enough: its dependencies
  (libcbor, libcrypto) load from wherever it says, and a library's initialisers run when it loads,
  so checking afterwards is too late. Hence a list of folders whose whole tree is root's.
- **Before loading**, the candidate is resolved to its real path, which must still lie in an
  allow-listed folder (a link from one to another is fine; a link anywhere else is skipped); then
  the real path and every folder above it up to `/` must be no link, owned by root (uid 0) and
  writable by neither group nor others. tswap loads the real path it checked.
- **A clean loader environment:** with any variable whose name starts with `LD_` or `DYLD_` set (on
  either OS: a prefix, not a list, so a variable a future loader honours is covered too), a
  privileged tswap loads no libfido2. sudo's default `env_reset` removes them, but a `sudo` child is
  not a secure-execution process (its real and effective uid are both 0), so one that survives
  (`env_keep`, `sudo -E`, a root shell) would be honoured when libfido2 loads libcbor.
- **What stays root's to govern:** a library's own RPATH/RUNPATH, `/etc/ld.so.conf*` and the
  loader cache. All are root-owned, so a privileged tswap trusts them as it trusts its own binary
  (which must itself be a root-owned install for sudo use to mean anything).
- **Refused, not worked around:** with only a libfido2 outside the allow-list, or an unclean
  environment, keys of other brands are left out under sudo and tswap names the root-owned way to
  install libfido2 (or another machine, or Windows). It never suggests copying a library into place.
- **Without sudo**, any libfido2 you have is used (next to the binary first): a process running as
  you that swapped it gains nothing it doesn't already have.

YubiKeys never go through libfido2 on Linux and macOS (Yubico's SDK, built into the binary, handles
them; libfido2 skips Yubico's USB vendor id), so none of this applies to them.

### Enrolling over SSH: what `slot enrol --via` trusts

`tswap slot enrol --via <user@host>` ([multi-machine.md](multi-machine.md#enrolling-over-ssh)) runs
`slot request` and `slot accept` on the new machine without sudo, and approve and merge on the host
over SSH, under the host's sudo. By default the host's approve and merge run on a terminal of their own
(`ssh -t`), so the host's sudo and vault can ask there, and the files go through a staging folder on the
host; `--batch` carries the files on the session's stdin and stdout (`slot approve - -`,
`slot merge -`) under `sudo -n`. What it relies on:

- **SSH authenticates the channel**: the host key (checked by ssh, as for any login) and your user key.
  tswap passes the destination after `--` (never an option), builds the remote command from fixed words
  and a checked program path, and handles no password: sudo's and the vault's prompts are the host's
  own, on its terminal.
- **The files are the same reviewed formats** as the hand-carried ones (request, approve file,
  receipt), so nothing new is parsed. The joining side still checks the approve file against its
  pending request (slot id, echoed public key, backend, hardware blob), and the host merges without
  asking only the slot it approved (`slot merge` never gets `--yes`). In batch mode stdin is not a
  terminal, so any other slot is refused; in the interactive mode the host's merge has a terminal and
  asks about any other slot (Yes/No) instead, and with `--expect` the receipt is the one the joining
  machine sent.
- **The staging folder and `--expect`.** In the interactive mode the request and the receipt wait in
  the SSH user's `<config folder>/enrol-staged/<id>/` on the host (0700 on Unix), written by
  `slot stage`, which runs as that user and refuses sudo. `--expect` is the SHA-256 of the file as the
  joining machine sent it: approve and merge read the staged file once, compare that buffer's hash and
  parse that buffer, so a file swapped in the folder, before or during the read, is refused or has no
  effect.
- **The approve file coming back is bound only by a fingerprint you compare.** It rests in the staging
  folder between approve and `slot stage <id> get approve`, where another process of the same user on
  the host could replace it with one it made: everything `slot accept` checks is public, so a crafted
  approve file could wrap a key of its choosing to the joining machine's public key. That gives it no
  way into the real vault, but a joining machine that then wrote secrets would write them under a key
  the attacker knows. The host prints `Approve file fingerprint: ...` over the exact bytes it wrote,
  the joining machine prints `Approve file received: ...` over the exact bytes it got, and waits for
  Enter; it writes `approve.json` only after that Enter, so a Ctrl-C (or the process ending any other
  way) before it leaves none behind. Like the requester's fingerprint, this is a human check, not a boundary (a same-user process on
  the host can also write to the session's terminal): it raises the bar from swapping a file to spoofing
  a terminal. It is the same exposure as the hand-carried flow, where `approve.json` sits in your folder
  too. In batch mode the approve file travels on the SSH session and never rests on the host.
- **The host's output is untrusted text.** In batch mode its lines (and ssh's own stderr) are shown
  labelled `[<user@host>] ` with control characters replaced; the interactive steps are the host's raw
  terminal, framed by local `On <user@host>: ...` and `Back on this machine.` lines. No failure message
  quotes what the host printed (only its `--version` line, sanitised, when the versions differ): a
  partial approve file is a way into the vault for whoever can open this machine's pending request,
  whose private key is sealed in its config (see [below](#enrolment-files-the-pending-key-and-expiry)).
- **The shared SSH connection** (Linux and macOS): during the run, and up to 60 seconds after a crash
  (`ControlPersist`), another process of the same user on the joining machine can reuse the connection
  through its socket (in a 0700 folder of that user's). That gives it the SSH login, not sudo on the
  host and no power over the staged files beyond what the `--expect` binding allows.

**The sudoers trade-off (batch mode only).** The interactive mode needs no sudoers rule: sudo asks for
your password on the host. For `--batch`, the recommended sudoers rule lets the SSH user run exactly
`tswap --version`, `tswap slot approve - -` and `tswap slot merge -` as root without a password. Any
process running as that user on the host can then approve a request, which hands out a way into the
vault: the same class of risk as `export`, and the reason `slot approve` needs sudo at all. Give the
rule only to a host account that runs nothing else untrusted.

### Enrolment files: the pending key and expiry

Brief T74 (#498, #499). What protects a machine's slot request between `slot request` and
`slot accept`, and what the approve file and its copies are worth afterwards:

- **The pending private key is sealed with the protection the finished slot will have.** `slot request`
  enrols the device and gets the slot's own `KEK_slot` (the YubiKey's answer, with the stretched vault
  password for a password slot; or the TPM's or Secure Enclave's sealed object, whose auth is the vault
  password for a password slot). The private key is kept in `config.json` only encrypted under a key
  derived from that `KEK_slot` (AES-256-GCM, bound to the slot id, the public key and the request's
  window), so `config.json`, its backups and copies, together with the approve file, give `K_v` only to
  someone who can also use this machine's device (and knows the password): the same as the finished
  slot's copy in the keyring. tswap 0.3.3 kept it in plain text.
- **Request and approve files expire after 7 days**, with 10 minutes allowed for clocks that differ.
  The approve file's window is bound into the `K_v` wrap's associated data, so an edited time fails the
  unwrap. What that doesn't bind: a crafted approve file chooses its own times, as it already chooses its
  own `K_v` (see [Enrolling over SSH](#enrolling-over-ssh-what-slot-enrol---via-trusts)). The request
  file has no integrity of its own; what counts is this machine's copy of the window in `config.json`,
  which is bound into the seal, so neither an edited request file nor an edited `config.json` stretches
  it. Expiry is a refusal by tswap, not a revocation: a copy of an approve file still holds `K_v`
  wrapped to the slot's key, for whoever can open the pending key.
- **`slot accept` deletes the approve file it read**, and every `approve.json` kept in
  `<config folder>/enrol/`, once it has joined; `slot request` deletes the kept ones too. Copies
  elsewhere are yours to delete.
- **What else the approve file carries is not bound to the wrap.** Its copy of the vault's
  `vault-password` file and its list of the vault's other slots are outside the `K_v` wrap's associated
  data. `slot accept` refuses a `vault-password` copy (in the approve file, or already in the target
  folder) whose key check doesn't match the `K_v` it unwrapped, before it writes anything. The slot
  list is taken as it comes, so `slot accept` prints how many slots this copy's keyring has now and
  warns when no recovery slot is among them: a list edited on the way could drop it.
- **The vault a request is for.** A request for a password slot names the vault whose `vault-password`
  file it read, and `slot approve` refuses it on a machine of another vault, before the unlock. A
  request without the password names none: it can be accepted into any vault's folder. `slot accept`
  refuses an approve file of another vault than its target folder's, before it uses the hardware or
  writes anything.
- **The password at accept.** A password slot's `slot accept` can no longer check the password against
  the vault's verifier before the device sees it: the verifier needs `K_v`, and `K_v` now needs the
  unsealed key. A wrong password at accept therefore counts once against a TPM's dictionary-attack
  lockout, as at every unlock of the finished slot. With a TPM, `slot accept` has it typed twice at a
  terminal, so a typo is refused before the TPM sees it.
- **0.3.3 files and keys.** Requests and approve files made by 0.3.3 (format version 2) are refused,
  and a request pending since 0.3.3 can't be finished: request again. No 0.3.4 code writes the plain
  key, and every config backup leaves it out. The enrolment commands, `init` and `tswap slots` remove it
  first from `config.json` and every file beside it whose name starts with `config` (rewritten 0600, as
  the folder's owner). The two are treated differently on purpose: the live `config.json` refuses the
  command when the key can't be removed or checked (a write or read failure, a file that isn't JSON but
  mentions it, a symbolic link whose target holds it, a file that changed meanwhile), so no later message
  claims it is gone; an old copy only gets a note, so an old backup can't block the command that would
  clean the live file. Copies in other folders, under other names, or as hard links are not found.

## Threat model and non-goals

tswap prevents **accidental leaks and casual exfiltration**. It does not attempt to confine a
determined local actor. Knowing these boundaries is how you judge whether tswap fits your
deployment.

### What tswap protects against

| Threat | How |
|--------|-----|
| AI agent sees plaintext secrets | Agents use `{{token}}` substitution via `run`; values never appear in the command the agent writes or in shell history, and `run` redacts the value from the program's output, also its base64 and base64url forms and the `\r\n` form of a multi-line value ([redaction forms](broker-threat-model.md#redaction-is-best-effort)). Since 0.3 `run` also masks every other fingerprinted value in the vault (current and previous, burned ones included) by its keyed fingerprints ([what `run` masks](#what-run-masks)) |
| Casual exfiltration via `run` | With a `{{@file}}` token, any word that is a printer, encoder, copier, shell or interpreter is refused too ([limits](#files-with-secrets-run-with-file)). Blocklist rejects `echo`, `printf`, `cat`, `env`, `printenv`, `set`, `tee` (also by path, e.g. `/bin/echo`); pipes (`\|`) and redirects (`>`) are blocked (a `\|` that is only part of an argument, such as `^(data\|stringData)$`, is allowed: `run` starts no shell that could read it as a pipe); shells and interpreters given inline code or code from stdin are refused (`sh -c`, `bash -s`, `python -c`, `perl -e`, `node -e`, `bun -e`, `deno eval`, `php -r`, `julia -e`, `Rscript -e`, `osascript -e`, `expect -c`, `luajit -e`, `raku -e`, `groovy -e`, `coffee -e`, `ts-node -e`, `tsx -e`, `irb` in any form, `pwsh -Command`, `cmd /c`, `tclsh`/`jshell` reading stdin, `deno` with no script, which starts its REPL), as is `powershell` unless `-File` comes first (Windows PowerShell 5.1 runs a plain first argument as code; the rule goes by the program's name, so a PowerShell 7 binary or image named `powershell` gets it too: use `-File`, which both accept), and `-File -` or no script at all for both `powershell` and `pwsh` (they read code from stdin); for `powershell`'s own parameters only one `-` or `/` before the full names and the short forms `-ep`, `-ex`, `-nop`, `-noni`, `-nol`, `-noe`, `-w`, `-f`, `-if`, `-of` is trusted. Refused too are `wsl` without `-e` or `--shell-type none` (wsl.exe runs its command line through the Linux shell, `$SHELL -c`, which parses a substituted value again: write `wsl -e ./deploy.sh {{secret}}`) and `wsl` with no command (a login shell reading stdin), `wslg` (`wslg.exe`, WSL's second launcher, which has no `-e`) without `--shell-type none` (write `wslg --shell-type none ./deploy.sh {{secret}}`) or with no command, `wsl` or `wslg` with an option value that is empty or holds white space or a double quote (`wsl -u "a b" -e …`: wsl.exe reads a valued option's value only up to the first space or tab and takes what follows as its command line, so `run` can't tell which words wsl runs), `awk` without `-f`, `xargs`, `busybox`, `watch`, `parallel`, `script`, `ssh host <command>`, and `find -exec` running any of these, including behind wrappers and launchers (`timeout`, `nice`, `sudo`, `uv run`, `poetry run`, `npx`, `bundle exec`, `docker run`, `kubectl exec`), since inline code can transform a value past output redaction (#105). Script files stay allowed |
| Secrets in config files / repos | `tocomment` replaces inline values with `# tswap:` markers; `redact` masks values for safe viewing |
| Single YubiKey loss | Keyring vault: every enrolled key, machine and the recovery key opens it alone. Classic vault: XOR key reconstruction — either key derives the other via the XOR share stored in `config.json` ([how the classic vault worked](upgrading-from-0.1.md#how-the-classic-vault-worked)) |
| Vault access without physical presence | Depends on the slot: a **touch-required YubiKey** needs a button press per unlock; a **`--with-touch` Secure Enclave** slot asks for Touch ID or the password per unlock, a **`--no-touch`** one never does; a **no-touch YubiKey** and a **TPM** slot without a vault password unlock for any process running as you while the key is plugged in / on that machine |
| Another local user (no root) with the hardware or a copy of the vault folder | Optional **vault password** on a slot (0.2): the TPM or Secure Enclave checks it, a YubiKey slot mixes it into the key; held by `tswap agent` or typed per command. A vault is only as strong as the weakest slot usable on that machine. See [What the vault password does and doesn't protect](#what-the-vault-password-does-and-doesnt-protect) |
| Privilege escalation by agents | sudo boundary — `get`, `add`, `list`, `apply`, `delete`, `restore`, `import`, `export`, rotating a secret that isn't burned ([rotating-and-burning.md](rotating-and-burning.md)), and vault administration require sudo; agents should never run sudo |
| Recognising a value in the vault folder | Record format 3 keeps keyed fingerprints of every value only inside AES-GCM-encrypted metadata sections (keys derived from the vault key): no cleartext hash of any value exists to test guesses against |
| A reading command decrypting values it doesn't use | Since 0.3 the reading commands and `run` decrypt only the value versions they print or substitute (`run`: its `{{name}}` / `{{name:previous}}` / `{{name:totp}}` / `{{name:discarded}}` tokens and its files' markers): `redact`, `tocomment`, `check`, `names`, `list` and `burned` decrypt none on format 3 records, `get`, `apply` and `totp` only the ones they output or compute from. The write commands do the same: `create`, `ingest`, `burn`, `delete`, `add` and `import` decrypt no value on format 3 records, `rotate` only the current value (to refuse a TOTP seed, #374) and `restore` only the one it puts back, each reading only the records of the names it is given (`import`: every exported name, to skip the ones the vault holds), except where such a record itself can only be decided or merged by its value ([what each command decrypts](#what-each-command-decrypts)) |

### What tswap does not protect against

| Non-goal | Why |
|----------|-----|
| Determined local attacker with root | Root can attach debuggers, read `/proc/*/mem`, or intercept syscalls — no userspace tool can prevent this |
| Sophisticated exfiltration via `run` | The blocklist is shallow by design. Commands like `curl`, a script file, or custom binaries (and `cp` without a file token) can still exfiltrate secrets passed through token substitution. The inline-code check knows a program by the name in the command, normalised as Windows does (`pwsh.exe.`, `pwsh.exe::$DATA` are `pwsh`); a word with a stream suffix is read by the name before its `:` (`pwsh:s`, `pwsh.:s` are `pwsh`); a version in the name is left out where the program stands (`node-22`, `perl5.42.3`, `sudo lua5.4`), but not behind a tool with subcommands (`docker run img node-22 -e …` runs unchecked), since `node-1` is also a common machine name, and behind a wrapper with an option tswap doesn't know (`strace -f`, `bwrap --ro-bind`) every later word counts as the program, a machine's name too; a Windows 8.3 short name (`POWERS~1.EXE`), a link or a copy under another name can't be matched as text, so it runs an interpreter unchecked. A script path under `/dev` or `/proc` (other than `/dev/null` and `/dev/shm`), in any spelling the system resolves (`/dev/./stdin`, `../../dev/stdin`, `/proc/self/root/dev/stdin`), or a Windows console name (`CON`, `CONIN$`, `CONOUT$`), is refused, because it can read stdin or the terminal. A symbolic link elsewhere is not followed, so an interpreter reading its script through one runs unchecked. A relative path resolved in another context (a container's working folder, `wsl --cd`, `sudo -D`, `chroot`) isn't checked, because the command line doesn't show where it resolves. Behind `docker run` and the other wrappers, an image whose name names an interpreter (`python:3.12`, `mcr.microsoft.com/powershell:7.4`, a digest such as `python@sha256:…`) is checked as that interpreter; an image whose entrypoint is an interpreter but whose name doesn't say so still runs its inline code unchecked, and an image reference given as a plain argument after the command (`docker run img skopeo inspect python:3.12`) may be refused as that interpreter. A flag built from tokens is checked again after substitution (`pwsh -{{a}} {{b}}`). On Windows `run` refuses a `bash` at a program position (its own program, and the command of a wrapper or runner such as `sudo`, `timeout`, `npx`, `uv run`, `npm exec`) unless it resolves, by Windows' search order, to a file it recognises as Git Bash or MSYS2; behind a wrapper or runner it must be an absolute path. WSL's launcher (System32's `bash.exe`, or the WSL app's `bash.exe` alias) runs its whole command line through `/bin/bash -c` and can't be recognised positively (#411). Off Windows, inside a container and in the command of `wsl -e` or `wslg --shell-type none`, a `bash.exe` at a program position is refused, since there it reaches that launcher through interop. Like every check of `run`, this reads program positions, not text that another program later parses as a command line: a runner that hands a whole argument to cmd.exe or sh (`npm exec "x&bash"`, `uv run sh -c …`), and environment or glob expansion that forms a bash name (`%X%`, `$X`, `~`, `*`), are not checked. A copy or link of the launcher (or of `wsl.exe` or `wslg.exe`) under another name, or that name's 8.3 short name, still re-parses its command line unchecked. A copy named `bash.exe` with a `msys-2.0.dll` planted beside it is refused, and so is one placed as `bin\bash.exe` in the shape of Git's launcher unless `usr\bin\bash.exe` beside it really imports `msys-2.0.dll` (#426: the program that parses the command line must load the MSYS2 runtime at startup; a program that merely calls into it is taken as MSYS2 too, the safe side for this check). Inside a container `bash` is taken to be Linux bash: the rule assumes a Linux target. Git Bash given by an absolute path behind a wrapper or runner gets the runner's quoting, not T55's MSYS2 quoting, so a value can still arrive altered there (as before). Behind a runner whose subcommand follows an option (`uv --directory /x run wsl …`), `wsl`'s or `wslg`'s shell mode is not refused: the guards can't locate that subcommand. Accepted over-refusals (the check fails closed): any `/dev` or `/proc` word (other than `/dev/null`, `/dev/shm/`) anywhere after `pwsh`, `powershell` or `deno`, or before or at an interpreter's script (`python3 --check-hash-based-pycs /dev/stderr tool.py`, `python3 /proc/self/root/tmp/tool.py`); a file named `con…` up to its first dot, and a `\\.\` path, on every OS; `deno` with no script (`deno --version`, `deno -h` included), `deno fmt -`, run options with no subcommand (`deno -A main.ts`: write `deno run -A main.ts`), `deno -- app.ts`, `deno --env=x run app.ts` and `deno -v x`; `wsl` without `-e`/`--shell-type none` (write `wsl -e ./deploy.sh {{secret}}`), `wsl ~ -e ./x.sh`, `wsl {GUID} -e ./x.sh`, `wsl --install --no-launch` and `wsl -d` or `wsl --shell-type` with a missing value (wsl.exe refuses these two itself); `wsl` or `wslg` with an option value that is empty or holds white space or a `"` (`wsl --cd "C:\My Dir" -e …`: cd in the script instead); `wslg ~ --shell-type none ./x.sh`, `wslg -d` with a missing value, `wslg` with no command (today's wslg.exe refuses it itself) and every option wslg.exe doesn't take (`-e`, `--exec`, `--system`, `--list`, …; it refuses them itself); `-e` after a `wslg` word whose stem isn't `wslg` as WSL's dispatcher reads it (`wslg.exe.`, `WSLG.EXE.`, `wslg.exe.:x`, `wslg..`, or one with a space at the end): Windows starts wslg.exe, whose dispatcher then runs wsl.exe's parser, which takes `-e`, but the check keeps wslg's grammar for every `wslg` word (write `wsl -e …`, or `wslg --shell-type none …`); on Windows, a `bash` at a program position that isn't MSYS2 (Cygwin's included) or isn't found; such a `bash` that holds `"`, white space at either end, or a trailing `.`, `\` or `/`; a relative or bare Git Bash behind a wrapper or runner (`sudo .\bash`), or a path rooted on the current drive (`\Program Files\Git\bin\bash.exe`) there: give its absolute path; a program word whose file-name part holds `:` (an NTFS stream) and names bash, wsl or wslg before it; a word naming bash that is really an untrusted wrapper's argument (`npx tool --name bash ./x.sh`), as the other guards' later-word scans already over-refuse, and behind such a wrapper a container tool's words are scanned by the Windows rule too, so `npx docker run img bash ./x.sh` is refused, with the Windows reason, although `docker run img bash ./x.sh` is allowed; after a runner with an option before its subcommand, any later bash word, even under a subcommand that runs nothing (`uv --x y pip install bash`); `wsl` or `wslg` written with quote characters, surrounding white space or a trailing dot; a wrapper or runner (`sudo`, `npx`, `uv`, `docker`, …) written that way, with a trailing `\` or `/`, or with a stream suffix (`"uv" run …`, `sudo.`, `uv/`, `docker:x`) at a program position, which would otherwise hide its command from the check; and after `taskset` with an option word util-linux's taskset doesn't accept as written (`-c0-3`, `--cpu-list=0-3`, `-x`; its options take no value), every later word is checked as a program, since its command can't be located |
| Compromised YubiKey firmware | tswap trusts Yubico's .NET SDK (built into the binary) and the YubiKey's HMAC-SHA1 implementation; firmware-level attacks are out of scope |
| Secrets in process memory | During `run`, a secret's plaintext exists in the subprocess memory, wherever `run` put it. Memory forensics or core dumps could recover it. Who else can read it while the command runs depends on the form (below): none of them hides a value from the agent's own user, which starts the child and can read all three; against the agent itself that stays the job of output masking and of running work under another user (the broker) |
| Network interception | Once a secret is passed to a legitimate program (e.g., `psql`, `rclone`), tswap has no control over how that program transmits it |
| Another process holding the YubiKey lock | The lock that makes tswap commands take turns at the key (`~/.cache/tswap/yubikey.lock`) is a courtesy between one user's tswap processes, not a boundary: any process running as you can hold it (your tswap commands then wait and time out after 60 s), another user's tswap doesn't take yours, and a program that doesn't take it (ykman, a browser, an older tswap) can still interrupt a command (then the cut-short or busy text). A lock file owned by root (only if your home is root's) is no wedge either: your tswap warns and runs without the lock, but without its protection |
| Silencing the touch notice | The acknowledged postures live in `config.json`, writable by any process running as you; the changed-posture notice is advisory. `tswap slots` shows each slot's recorded posture: a YubiKey's from its slot, a Secure Enclave's from `config.json` |
| Brute-force on encrypted vault | The key of a vault created as a record vault is random (256 bits) and wrapped per slot. A vault converted from a classic two-YubiKey XOR vault (`migrate --to-records`) keeps its derived key, wrapped per slot from then on; the config backup the conversion leaves still gives that key with either original YubiKey ([upgrading](upgrading-from-0.1.md#what-the-conversion-does)). A classic vault (`secrets.json.enc`): AES-256-GCM + PBKDF2 (100k iterations) raises the cost, but the file could be attacked offline if both the file and the XOR share (in `config.json`) are obtained without a YubiKey |

### Who can read a secret `run` hands to a command

`run` has three ways to hand a command a secret (brief T26, #71). The agent's prompt prefers them in this
order: a `{{@file}}` copy, then `--env`, then a `{{name}}` in an argument.

| Form | Linux | macOS | Windows |
|---|---|---|---|
| `{{name}}` in an argument (the child's argv) | every local user while the command runs (`/proc/<pid>/cmdline`, `ps`), unless `/proc` is mounted with `hidepid`; also process accounting and audit logs | every local user while the command runs (`ps`) | — |
| `--env NAME={{name}}` (the child's environment) | the same user and root (`/proc/<pid>/environ`) | the same user and root | anyone who can open the child process |
| `{{@file}}` (a filled copy; only its path is in argv) | the same user and root (a private `0700` folder) | the same user and root | the current user (a current-user-only access list) |

The copy is zeroed and deleted when the command ends; SIGKILL or a power loss leaves it until the next
file-token `run` sweeps it ("Files with secrets", below). On a machine with several users, mount `/proc` with
`hidepid=invisible,gid=<group>` ([commands.md, `run --env`](commands.md#run---env)).

### What each command decrypts

Since 0.3 the commands that only read (`redact`, `tocomment`, `check`, `names`, `list`, `burned`,
`get`, `apply`, and since 0.3.3 `totp`) decrypt only the values they use (owner: "unlocking all secrets is bad practice"),
and so do the write commands, which read only the records of the names they are given (the table). A format 3 record keeps its value versions in separate
encrypted sections, so a command can read a record's name, burns and fingerprints without opening
a value. A **format 2** record (written by tswap 0.1, and kept until `sudo tswap vault reindex`
rewrites it) holds name and both value versions in one encrypted block: a command that must read
it decrypts it whole, wipes the values it doesn't use at once, and prints a warning with the number
of such records and the reindex command. A record counts as format 2 when its main file or any of
its sync-conflict copies is; a copy that is damaged or of another format is skipped with a warning
and doesn't make the record format 2.

| Command | Format 3 record | Format 2 record |
|---|---|---|
| `redact`, `tocomment` | No value: metadata sections only, values recognised by their fingerprints | None: the command refuses before it opens the file, and asks for `sudo tswap vault reindex` |
| `names`, `burned`, `list` | No value | Decrypted whole to read its name and burn state; the values are wiped unused; a warning |
| `check` | No value | Only a record a marker names, decrypted whole; a warning |
| `get` | The one value it prints (the current version of that secret) | That record, decrypted whole; a warning |
| `apply` | The value versions it fills in, each once; none for a line already filled | Each record a marker names, decrypted whole; a warning |
| `run` | The value versions it substitutes (its tokens and its files' markers), each once; every other record's metadata only | Each record a token or marker names, decrypted whole; a warning after the child's output |
| `totp` | The one value it computes the code from (the current version of that secret) | That record, decrypted whole; a warning |
| `rotate` | The one current value, to refuse a TOTP seed (#374); none for a section that can't be decrypted; then as the row below | That record, decrypted whole; a warning |
| `create`, `ingest`, `ingest --rotate`, `burn`, `delete`, `add`, `import` | No value: only the records of the names given are read, their metadata (`import`: every exported name, so it can skip the ones the vault holds); a new value is encrypted, a kept one copied as it is (exceptions below) | Each format 2 record of those names, decrypted whole (`import`: each exported name the vault holds as format 2, up to the whole vault, though it writes none of them); a warning |
| `restore` | The one value it puts back (the previous version, encrypted again as the new one; exceptions below) | That record, decrypted whole; a warning |
| `field set`, `field unset`; `create`, `ingest`, `rotate`, `ingest --rotate`, `add` with `--field`/`--fields` | No value: every record's metadata, for the check that no field holds a stored value ([fields](#fields-plain-visible-data)); the value command's own value as above | None: the write is refused before anything is written, and asks for `sudo tswap vault reindex` (`field unset` sets no value and isn't refused) |
| `field show` | No value: the one record's metadata | That record, decrypted whole; a warning |
| `field adopt` | The one value it turns into a field (the current version of SECRET), and every record's metadata | None: refused as `field set` is |
| `export`, `migrate` | Every value, by their nature; no value a merge set aside (`export` leaves them out, and decrypts the metadata, not the values, of the format 3 files of records that have a format 2 file, to name them in its warning) | The same |
| `vault merge`, `vault reindex` | Every value for now (a follow-up, #271, narrows them); of the values a merge set aside, `vault merge` none and `vault reindex` only those without a current fingerprint set | The same |
| `run` with `{{x:discarded}}`, `restore --discarded` | The one value a merge set aside that it uses or puts back | None (a format 2 record holds no such value) |
| `conflicts` (every mode) | No value | Decrypted whole to read its names and states, as `names` does; the values are wiped unused; a warning |
| `vault accept-rollback` | No value; every record's metadata | Decrypted whole, as `names` does; a warning |
| `vault restore-slots` | Nothing (no unlock) | Nothing |

The write commands' save-time rollback check decodes only record files that are new or changed since the command read
them (metadata only, a format 2 file whole), so it decrypts nothing more in the usual case.

The write commands' exceptions are confined to a record of a name they are given, and decrypt only
that record's values:
`add` over a secret whose stored fingerprints are of another variant-set version (a machine of an
older or newer tswap wrote it), or missing, compares that one current value to tell "same value"
from a new one (if it can't be decrypted, `add` refuses, naming the file, and writes nothing); a
kept value version without fingerprints (only a planted record has one) is fingerprinted from its
own value, and kept without fingerprints, with a warning naming the file, if that value can't be
decrypted (per kept version: a planted record with neither version fingerprinted gets both
decrypted); and a record whose sync-conflict copies only their plaintext can merge is decrypted
whole, as before, so its copies still converge when it is written (for `restore` that is two values,
not one; `create` or `ingest` of such an existing name, and `import` skipping one, decrypt it whole to
see that it exists).

What the format 2 warning and the `redact`/`tocomment` refusal say: the count of records and the fix
only, never a secret name (a format 2 tombstone's would reveal a deleted secret), a hashed file name,
a value or its length. The count is what anyone who can list the vault folder can tell anyway: a
record's format is a cleartext byte of its file. The texts about one record that can't be read or
used (an unreadable record, `add`'s refusal above, a kept version without fingerprints) are
different: they name that record's hashed file, so the user can restore it, and never a value.

**Values a merge set aside** (0.3.3, [commands.md](commands.md#values-a-merge-set-aside)). Each is sealed under its
own version's key in the record's encrypted metadata, and no merge ever decrypts one (a merge compares them by their
sealed bytes and fingerprints only). Besides the rows above, the value writes decrypt only that record's set-aside
values that have no fingerprints yet, to fill them in; `burn`, field writes and `conflicts` decrypt none. `names`
decrypts the metadata that holds them while their values stay sealed, so its metadata decrypt cost grows with the size
of the values set aside (at most 256 KiB per record).

Limits of reading metadata only:

- `redact` and `tocomment` find what the fingerprints describe. A record whose fingerprints don't
  describe its stored value (only a write bug, or someone holding the vault key, can make one) has
  its stored value printed unmasked by `redact`, unless it matches the unknown-secret heuristic, which
  masks it as `[POSSIBLE SECRET]`, and left in place, unmarked, by `tocomment`. Detecting that needs the value, which these
  commands must not decrypt; `get` and `apply` still check it and refuse that record.
- `check`, `names`, `list` and `burned` don't open value sections, so they don't notice a damaged
  value section: they list the record as sound. The command that uses the value fails closed,
  naming the file.
- Merging a record's sync-conflict copies without the plaintext: two copies of one version with
  different ciphertexts can only be shown equal by their fingerprints. Where a copy has none, the
  record can't be read on this path: `list` and `check` refuse it, naming the file, and `names` and
  `burned` warn and leave it out, where the full load would have merged them. A write of that record
  (or `vault merge`, `vault reindex`) converges the copies.
- The write commands don't check a value they keep: a `burn`, `rotate`, `ingest --rotate`, `add`
  (a changed value, or a same value its fingerprints confirm) or `delete` of a record with a damaged
  value section, or fingerprints that don't match its value, succeeds and carries it forward byte for
  byte (a delete drops it); `create` and `ingest` refuse its name as existing. Whoever uses that value
  (`get`, `apply`, `run`, `restore` of it) still fails closed, naming the file.
- A write's time stamps follow this machine's last stamp and the written record's own, no longer
  every stamp in the folder: a machine whose clock lags another's stamps its writes with its own
  time unless that record carries a later one. Ordering within a record, the only ordering the
  merge uses, is unchanged.
- Strings are not zeroed: a value `get` or `apply` prints lives in memory as a string until the
  process exits, as before (there are just fewer of them).
- The vault key a command unlocked is zeroed when the command ends, whatever opened the vault (TPM,
  YubiKey, Secure Enclave, security key or the agent); `run` zeroes it earlier, just before its child
  starts. The buffers the unlock itself went through on the way to that key (the slot's key, its
  unwrapped payload and the slot's private key) are zeroed as soon as the vault key is out of them.
  All of this is best effort in a managed runtime, which may have moved a buffer before it was zeroed.

### What `run` masks

`run` masks its own substituted and `--env` values in every form it wrote (as before), and since 0.3 every other
value version in the vault that has fingerprints, by those fingerprints alone: during the child run
only the substituted values, the fingerprints and the fingerprint key are in memory, not the rest of
the vault, and not the vault key, which `run` zeroes just before the child starts. Records that can't be matched (format 2 records, a version without fingerprints, an
unreadable record) are counted in a warning printed before the child starts and again after it
exits; `run` keeps working (owner decision).

A value `run` substitutes into a JSON file (`{{@file}}` with `"key": "# tswap: NAME:json"`, brief B4a) is also masked
in the spellings a program that reads the file and prints it again would use: `run` masks a JSON value as these
re-serialisers print it with their default options: .NET's `System.Text.Json` (default and relaxed encoders),
Python's `json.dumps` (`ensure_ascii` on), Go's `encoding/json` (so Helm's `toJson` and kubectl), PHP's `json_encode`,
JavaScript's `JSON.stringify`, and tswap's own YAML double-quoted spelling. Since 0.3.5 `run` also decodes JSON and
YAML escapes in the output before matching, for its own values and every fingerprinted value, so another library's
or option's escaping is masked too, applied once or twice, and so are a value YAML folds over
lines or indents, and its doubled single quotes; see Limits, "Escaped output" and "YAML's plain and block text". The spellings above stay as a fast path.

| Output contains | Masked |
|---|---|
| A substituted value's forms (raw, escaped in a file, base64/base64url padded and unpadded, the `\r\n`, `\n`, lone-`\r` and PTY-printed forms of a multi-line value and their encodings, and, for a JSON file's value, the re-serialiser spellings listed above) | yes¹ |
| Any other vault value, current or previous, burned included, and since 0.3.3 a value a merge set aside (labelled `x:discarded`; one another secret also holds is labelled with that secret): verbatim, whitespace-stripped, base64 padded, base64url unpadded | yes¹ (a value made only of whitespace: when it arrives in one read, see below) |
| … base64url with padding | the unpadded core¹; the `=` stay visible |
| … JSON- or YAML-escaped (any mix of JSON's and YAML's double-quoted escapes, either hex case, surrogate pairs, YAML's escaped line breaks, `\'` and `\u{1b}`), for `run`'s own values and every fingerprinted value | yes¹ |
| … URL-encoded, once or twice (`%XX` in either case, `+` for a space, any mix of encoded and plain characters), for `run`'s own values and every fingerprinted value | yes¹ (since 0.4.1) |
| … in HTTP Basic credentials (`Authorization: Basic …`), for `run`'s own values and every fingerprinted value | yes¹ (since 0.4.1): the whole base64, the user name with it |
| … with HTML or XML entities (`&amp;`, `&#39;`, `&#x2B;`), or with each `'` quoted for a shell (`'\''`, `'"'"'`), for `run`'s own values and every fingerprinted value | yes¹ (since 0.4.1) |
| … base64 with its padding removed; wrapped base64; hex encodings; escapes applied three times or more; inside a larger base64 blob | no (a later variant-set version) |
| … multi-line, through a pipe (line breaks as stored, or all written as `\n`, `\r\n` or a lone `\r`; a value whose own breaks are all one kind is found whatever the output's mix) or a PTY (`\n` printed as `\r\n`), except a value made only of whitespace (see Limits) | yes¹ |
| Records not fully fingerprinted, or unreadable | no; warned before and after the child |
| A secret added while the child runs | no (the matcher is built at the start) |

¹ Short values (under 8 characters): only where they stand alone, see Limits.

Limits:

- **Only complete occurrences are recognised** (recognising prefixes is deliberately not done: it
  would be a prefix oracle). Text that lies in no complete occurrence is written when it leaves the
  redactor's hold window, when held output is released at a prompt, or at exit. So a secret printed
  only in part (cut short, split by an input wait, completed later by another thread or a
  background job) shows that part. The same was true before 0.3.
- **A value made only of whitespace** (spaces, tabs, line breaks) is masked when it arrives in one
  read, also through a terminal, but not when a read boundary splits it: tswap can't tell such a
  record from a single-line one by its fingerprints, and holding back every read's trailing
  whitespace for that would hold every line end. Such a value can only be stored with
  `sudo tswap add` (`ingest` trims trailing whitespace), which warns when a value ends in
  whitespace or is only whitespace. In `run` (brief T80, #686) such a value is not found where only folding, a YAML
  block's indentation or a `+` read as a space would make it out of other white space (`a`, a line break and a tab, then `b`, read as one space):
  those readings run only when the output may hold a value with other characters too.
- **Short values are matched as whole words only** (brief T30, #314). A value version shorter than 8
  characters (UTF-16 code units, `Validation.ShortValueLength`) is masked, in every form of it (plain,
  whitespace-stripped, base64, base64url, and for `run`'s own values every escaped file form and encoding,
  even where that form has 8 characters or more), only where the occurrence stands alone: at each of its
  ends that is a word character, the character beyond is not one, the start and end of the text counting
  as non-word. A word character is what `tocomment`'s `[-\w]` matches: a letter, a non-spacing mark, a
  decimal digit, connector punctuation (`_`), or `-`; an end that is not a word character constrains
  nothing (`#42` is masked in `x#42`). So `465` is masked in `port=465`, `"465"`, `:465/` and `1.465`, but
  not in `65465` or `4650`; `web` is masked in `host: web.example`, but not in `web-ngx`, `webster` or
  `/home/webster`. `name` and `name:previous` are separate versions, each by its own length.
  Values of 8 characters or more are still matched anywhere, inside longer words and numbers too:
  `run` (and the broker) redact output that may be hostile, and whole-word matching for every value
  would let a command leak a secret by gluing it to letters (`echo x{{pw}}x`). What the rule costs: a
  short secret printed inside a longer word or number, or glued to another masked value (neighbours are
  read in the original output, not in the masked one), shows unmasked, with no notice. There is none by
  design: a note that "a short value occurred inside a word" would confirm guesses (a command printing
  candidates and reading the note) and bring back the false burns the rule removes. A short value that
  stands alone (`False` in `x is False`, `465` in `"port": 465`) is still masked, since it can't be told
  from the secret itself; such a value belongs in a field. `add`, `ingest`, `ingest --rotate`, `create`
  and `rotate` warn when they store a value shorter than 8 characters ([commands](commands.md#commands)).
  `redact` follows the same rule; `tocomment` already replaced a value only between `[-\w]` boundaries,
  for every value, and still does; since 0.3.3 it also replaces one only where `apply` can fill it back. The fields guards (a field value containing a secret is refused) and
  the broker (it never emits a known form) still match every value anywhere. Streaming: a read boundary
  counts as a word boundary, and the redactor holds back the trailing word (up to 256 characters) so the
  next read starts on a word's first character; in rare cases (a run of word characters longer than 256
  split by a read with a short value at the split, output held for a long value's prefix, output
  released at a prompt in mid-word) a short value inside a word is masked anyway: extra masks, never
  fewer.
- **Escaped output** (since 0.3.5, brief T77, #528). `run` decodes JSON (RFC 8259) and YAML double-quoted escapes
  in the output, and YAML's escaped line breaks, before matching, for its own values and every fingerprinted value.
  Since 0.4.1 also `\'` (Python's `repr`, PHP's `var_export`) and `\u{1b}` (Rust's `{:?}`, JavaScript, Swift), not octal
  escapes (`\033`).
  Inside an escaped line break, a CR followed by a CR LF is read both ways: as two line breaks (a pipe), and as one
  (a terminal prints a program's CR LF that way); a value found in either reading is masked. The same goes for a line
  break that is escaped twice, below.
  Since 0.4.1 escapes applied twice (a JSON string inside a JSON string) are decoded too (#539); applied three times
  they are not. A
  malformed or unknown escape is left as it is. An escape cut off at the end of the output shows as printed, like
  any incomplete occurrence. A prompt release splits a value like any input wait: the part printed before it stays
  printed, and the rest may show too. When the release falls inside the escape that spells the value's first character,
  the rest is masked, in however many reads it arrives, unless another release splits it again after that escape (of a
  surrogate pair's two `\u` escapes, only a release inside the first counts). Output with escapes crafted to need more than 16 decoding states in
  one window stops (no emitter writes it). A value split, across reads, by an escaped line break whose run of
  white space and breaks is longer than 64 KiB stops the output (`[output truncated: redaction failed]`, then an
  error) rather than risk printing it, and so does such a run with no value near it, across reads, when the vault
  holds a value with white space in it (a passphrase, a PEM key: the one case where ordinary-looking output is cut
  off; no YAML or JSON emitter writes such a run). Output also stops when more of it than can be held back
  may begin a value: a value of several thousand characters with every one escaped twice, or, when a value holds
  hundreds of spaces or line breaks, as many folded lines with very long indentation. When a masked span covers two overlapping values, its label is
  the one whose printed spelling is longer.
- **URL-encoded output** (since 0.4.1, #690). `run` and `redact` undo URL encoding in the output before matching, and do it
  again where the result still holds some (a URL that is a parameter of another), also inside JSON or YAML escapes. `+` is read
  both ways, as itself and as a space. Bytes that aren't UTF-8 (`%E9` alone) are left as they are. What stands beside a
  short value is read decoded: `ab12` is masked in `%3Dab12%26`. Not found: URL encoding applied three times, and
  escapes or folded lines that are themselves URL-encoded. When a prompt release falls inside the encoded character just before
  a short value (`%`, then `3Dab12`), the value shows; inside a value's own first encoded character, the rest of the value shows.
- **Basic credentials** (since 0.4.1, #690). `run` and `redact` decode the base64 after the word `Basic` (any case, up to eight
  spaces or tabs between them, up to 4,096 characters of base64), also inside JSON or YAML escapes, and mask it whole when it
  holds a value; a short value has to stand alone in the decoded text (`user:ab12`). Not found: credentials that are themselves
  URL-encoded, and, when a prompt release falls between the start of `Basic` and their end, the credentials it cut.
- **HTML entities and shell quoting** (since 0.4.1, #690). `run` and `redact` undo HTML's and XML's character references (HTML 4's
  names and `&apos;`, decimal and hex numbers, up to 12 characters each) and a `'` quoted inside a shell's single quotes
  (`'\''`, `'"'"'`), each once and by itself, also inside JSON or YAML escapes. Not found: entities applied twice
  (`&amp;amp;`), a value that needs two of these encodings undone (URL-encoded inside HTML, with `&` in the value), backslash
  quoting (`p\@ss\ word`, bash's `printf %q`) and `$'…'`.
- **YAML's plain and block text** (since 0.4.1, #543). `run` also finds a value a YAML writer folded over lines (plain,
  quoted and `>` text), indented in a `|` block (a PEM key), or wrote with each `'` doubled. It reads a line break with
  indentation after it both ways: as a space (or one line break less; white space before
  it may be dropped), and as a line break; and a doubled `'` both ways too, as one and as two (what a block means by it).
  A value whose lines have indentation of their own (a config file kept as a secret) is found in a `|` block as well (#672).
  Folding and escapes in one value are found together (#671): a double-quoted value that a YAML writer folded, and JSON
  text inside a folded or quoted one. The other way round too (#675): YAML text inside a JSON string (`kubectl get
  configmap -o json`), once or twice escaped, where the line breaks and the indentation are escapes. `redact`, `check` and the broker don't read output this way. After a
  value that ends in a line break, the next line's indentation may be masked with it. Not found: a value folded
  with no indentation (YAML at the top level), more than 256 characters of white space in one place (line breaks, the
  white space before them and the indentation after them),
  indentation of the value's own in a `>` block that also folds lines, in a block whose header (`|2-`) stands on a line
  of its own, or in YAML text inside a JSON string. When a value
  holds white space, `run` keeps back more of indented output than of other output, as it can't tell where one ends.
- **A secret split between stdout and stderr** is not recognised when output is redirected
  (RedactingPty's pipe runner redacts each stream on its own).
- **Held output at a prompt.** To catch a value split across reads, the redactor holds back the end
  of the output: for single-line secrets only the trailing word, but a multi-line secret (a PEM key)
  could start anywhere, so up to its length is held on every pause. When `run` substitutes a value
  under 8 characters (in an argument, `--env` or a `{{@file}}`), the trailing run of characters other
  than whitespace is held as for a vault value (up to 255 characters), so a line that ends in a line
  break still shows at once; only when such a value contains a space, tab or line break are at least
  the last 255 characters held on every pause, whatever they are, so streamed output (`logs -f`) then
  arrives in batches. A pending point inside a word is
  moved back to the word's start, so the trailing word may be held up to 256 characters further back
  (brief T30). `run` releases held output
  (masking complete occurrences first) when the child waits for terminal input. **Linux:** when no
  thread of the terminal's foreground process group is running and one is blocked in `read` on the
  terminal (`/proc`); programs that wait in `poll`/`select` (bash's readline prompt) stay held.
  **macOS:** when the terminal's echo is off and canonical mode on (password and passphrase prompts);
  a plain `y/N` prompt stays held until more output or exit. **Windows, and redirected output:**
  never; held output waits for more output or exit. Time alone never releases held output.
- **The hold-back is observable.** A child (or the agent reading the output) can see when output
  appears, so how much is held. What is held depends on the text, on the constant 256-character word
  hold, and on figures each rounded up to a multiple of 256 characters: two vault-wide ones (the
  longest value per character class, and the largest whitespace count of a multi-line value) and, when
  `run` substitutes values under 8 characters, one bucket for their forms without whitespace and one
  for their forms with it, each saying only that such a form exists. So it reveals a 256-character
  bucket of those, whether the vault holds a secret with whitespace and whether this run substituted a
  short value, and one with whitespace, nothing finer than the vault folder's 256-byte record buckets
  already show, and nothing about a guess's prefix.
- **A guessing oracle, as `redact` already is:** a child can test a guess against every vault value
  by printing it and watching for a label; the labels show secret names, which `names` lists anyway.
- **Timing tells whether a guessed value has white space** (since 0.4.1, #686). `run` reads indented or folded output
  in more ways, which takes longer, when that output without its spaces, tabs and line breaks holds a stored value
  without its own. So a child that already knows a value's text without its white space can print it with other white
  space, time that, and learn that the stored value has white space, which masking alone doesn't say. The text without
  white space it can confirm anyway: that is a stored form, and is masked.
- **A redaction failure fails closed:** the held text and the rest of the output (of that stream, when
  output is redirected and stdout and stderr are redacted on their own) are discarded, a
  marker `[output truncated: redaction failed]` is written, and `run` ends with an error whose text
  holds no output.

### TOTP secrets

Since 0.3.3 (#374) a value holding `otpauth:` or `otpauth-migration:` (an export link, refused wherever a value or a
code is given; only `sudo tswap get` and `export` show it) is an otpauth record, and every path that gives a value
without sudo gives its current code instead, or refuses ([commands.md, TOTP secrets](commands.md#totp-secrets)):

- A code is a live credential, valid for one period (30 seconds by default): whoever sees it can use it until then.
  Seeing one needs no burn; seeing the URI or the seed does.
- The seed of a recognised otpauth record never leaves without sudo: `run`, `apply` and `totp` hand out codes, and a
  record that isn't a clean, usable TOTP URI (also a URI among other text) is refused, never passed on. Only
  `sudo tswap get` and `sudo tswap export` give the stored URI. A bare Base32 value is not recognised (any random value
  may be Base32), so `{{name}}` still hands it out: store seeds as URIs, or give a bare seed only as `{{name:totp}}`.
- `run` masks the code, the stored value and the spellings of the seed listed in
  [commands.md](commands.md#totp-secrets); another spelling of the same key (grouped, re-cased, hex, base64 of the key
  bytes, a re-encoded URI) is not masked. A 6-digit code is masked only where it stands as a whole word or number, an
  8-digit code anywhere. Other records' seeds inside URIs are masked only as whole values.
- The broker refuses otpauth records on routes, templates and the ssh-agent, and zeroes the value: it hands out
  neither seeds nor codes ([BROKER.md](BROKER.md)).
- `rotate` refuses a TOTP seed, decided from the decrypted value; the issuer's new seed goes in with
  `ingest --rotate`. The `[TOTP]` mark `names` shows is display only and never decides anything.
- `sudo tswap field adopt NAME FIELD --from <TOTP secret>` turns the URI into a visible field, which `field show`
  prints without sudo: adopt only what is meant to be visible.
- The Certum signing flow (#368) keeps its YubiKey code: CI signing doesn't read a TOTP secret from tswap.

### Files with secrets: `run` with `{{@file}}`

`tswap run helm upgrade --install app ./chart -f {{@values.yaml}}` fills the file's `# tswap:`
markers into a private copy and runs the command with the copy's path. The copy lives in a folder
only your account can open (`0700`, in `$XDG_RUNTIME_DIR` when that is a folder of yours, not a
symlink and not writable by others, else the temporary folder; on Windows an access list for the current user only). tswap
redacts every form it wrote (plain, quoted, base64 and base64url, and for a multi-line value its
`\r\n`, `\n` and lone-`\r` forms and the form a terminal prints), and, since 0.3.5, any of them JSON- or
YAML-escaped as a program re-serialising the file prints it (since 0.4.1 also with escapes applied twice, folded over lines or indented), from the output, overwrites the copy with zeros and deletes the folder when the
command ends, also after Ctrl+C, and removes stale folders of crashed runs at the next `run` with a
file token. Only a copy that is still a plain file with its one name is overwritten: one the command
replaced with a link (symbolic or hard) or gave a second name is only removed, so tswap never
writes zeros over another file through it (and a second name the command made keeps the filled content).
That holds on Linux and macOS, where the check is made on the opened file; on Windows only a reparse point
(a symbolic link or junction) is left alone, checked just before the open, and a hard link is not detected. Before anything is written, `run` refuses a command with a printer, encoder, copier,
shell or interpreter as any word (`cat`, `cp`, `base64`, `sh`, `python`, … see the blocklist in
`Validation.cs`); `install` is refused only as the program (also behind a wrapper such as `nice`,
or as the command of `find -exec`, `-execdir`, `-ok` or `-okdir`), so `helm install` works, and so are a
lower-case `r` (R's own name, `R`, is refused as any word) and `coffee`. After a wrapper such as `strace` or `npx` with an
option tswap doesn't know, which may take the next word as its value, every later word counts as the program
(since 0.4.1). The check runs again on what the
`{{name}}` tokens expand to, before anything is written; that refusal names the token, not the
word. A refusal can be a false one, for a file named like a refused word: rename the file, or pass
the secret with a plain `{{name}}` token.

A multi-line value (a PEM key, a JSON document) or one with another control character is written as
an escaped double-quoted string (`\n`, `\r`, `\t`, `\uXXXX`, besides `\\` and `\"`), which YAML and
JSON both read back byte for byte; a `''` marker line is written with double quotes for such a value.
A `KEY=` line (`.env` style: `KEY=""`, `KEY=''`, `KEY=`) refuses it, naming the line and the marker,
before anything is written: `.env` parsers disagree on escapes (Docker's `--env-file` reads the quotes
literally), so pass such a value with a `{{name}}` token or use a YAML file.
A filled file is written literally, so if a shell sources it (`source .env`, `. ./.env`), a value
containing `$(...)`, a backtick or another `$` runs a command or expands there (the `\"` and `\\` of a
double-quoted line read back correctly). A shell-sourced file therefore needs single-quoted values
(`KEY=''`), and a value containing `'` breaks even that: the `''` a single-quoted line gets for it
reads back as nothing.

**Marker words** (`# tswap: NAME:plain`, `# tswap: NAME:single`, `# tswap: NAME:env`; [commands.md](commands.md#marker-words-json-plain-single-and-env))
change only how a value is written: unquoted, or single-quoted. `run` redacts the form it wrote (the value itself, or
its single-quoted text with `''` for each `'`), as it does a double-quoted one. A file with marker words is read as YAML,
and the filled copy is read again and compared with the original: its structure, every other value, every comment and
the text outside the placeholders. Anything that differs (a value that would end the scalar early, start a comment,
change the structure or read back as another value or type) refuses the whole file, and nothing is written. A
`plain` fill also refuses a value whose type, under YAML 1.2 and 1.1, isn't the secret's `plain-type`. That field is
visible metadata, like every field: it says a secret's scalar type (that the value is a number, say), which anyone who
can run `field show` reads without sudo. This is a second deliberate disclosure beside the fields themselves, and since
`field set NAME plain-type=…` needs no sudo, an agent can probe a value's type with repeated `:plain` fills: it learns
the type, never the value.

This replaces `apply` for agents, which now needs sudo. What it does not do:

- **A process running as the same user can read the copy while the child runs.** An agent that
  starts a second command to read the file in that time gets the values. The folder keeps out other
  users, not you.
- **The word check is a shallow guard.** It refuses the obvious one-step printers and copiers, as
  the `run` blocklist does. A program that sends the file over the network (`curl -F f=@{{@f}}`,
  `wget --post-file`, `git`, cloud CLIs), and any transformation beyond the redacted forms (a value
  inside a larger base64 blob, a custom encoding), still gets the values out. So does an image's interpreter
  entrypoint given the copy as its script (`docker run -v {{@f}}:/x.py python:3.12 /x.py`): the word check sees an
  image and a path, not a printer.
- **A passwordless sudo grant for tswap voids the sudo gate on `apply`**, as it does on `get`.
- **SIGKILL or a power loss leaves the copy** until the next `run` with a file token sweeps it
  (folders older than an hour whose lock is free). The zeroing is best effort: a RAM disk or an SSD
  may keep other copies.
- **Windows cannot pass Ctrl+C to a ConPTY child.** tswap waits 10 seconds for it to end, then ends
  the child's process tree.
- **A `kill -INT` sent to tswap alone** while it is in the terminal's foreground, with a child that
  shares its process group and has no pseudo-terminal, reaches the child only through the same
  10-second grace kill.
- **`run` with a file token refuses to run as root**, so root never creates a secret file in a
  user's folder.

### Detection rules for `extract`

`extract` applies extra detection rules only from `/etc/tswap/detection-rules.json`, a file
root owns: every folder above it and the file itself must be root's and not writable by group or others, it is opened
without following a symbolic link, and on Linux it is read only when tswap proves, from a pidfd of its own process,
that it runs in the system's own user and mount namespaces (Linux 6.17 or later). Inside a container, a sandbox or an
`unshare` namespace, where file ownership can be faked, the file is never opened; `extract` says so and uses its
built-in rules. The guarantee is conditional: the harness launches tswap without instrumentation, and
`ptrace_scope` is at least 1 or the agent is another user. Windows has no rules file yet (tswap can't check that only
administrators can change one). A repository's `.tswap/detection.json`, which an agent can write, only adds key words:
it can make `extract` find more, never less. Attach entries hold no value, only a MAC of one, and `extract rule list`
never prints that MAC. The same file holds the operator's policy for `rule add|move attach-setting`
(`attach_ptrace_check` and the three terminal lists, see below): only root sets it, it is read through the same
trusted read, and an untrusted, ignored or invalid file refuses the command rather than giving a default policy; a
missing file gives the default (`warn`, nothing allowed, nothing added), which only root can bring about. No
environment variable or argument sets any part of it, and the repository file can't hold it.

### Settings attached at fill time

An operator's `attach_settings` entry lets a real `extract` keep one setting (a `token_url`, a `password_length`)
in place and write it as a field on the secret beside it, instead of storing it as a secret. The entry holds the
location and `value_mac`, `HMAC-SHA256(K_attach, id || 0x00 || NFC(value))`. `K_attach` is derived from the vault
key (`HKDF`, label `tswap-extract-attach-v1`), and only a real run derives it; a dry run never checks a MAC.
- **The online test.** Anyone who can run `extract` over a file they write, with the vault unlocked, learns from a
  real run whether a value they chose gives an entry's MAC (it attaches or it doesn't). That is a test of one guess at
  a time against a value the operator typed for a setting, which is not a secret. Never-suggest (below) keeps a value
  that may be a secret from ever attaching.
- **What a field discloses.** The field is visible metadata: `tswap field show` prints it without sudo. It holds only
  the value that was in the file in plaintext, under a label `extract:<id>`.
- **Never-suggest wins over the MAC.** A value that may be a secret never attaches, even with the right MAC. That
  covers a value holding a stored value, or a value this run stores, as written, once percent-decoded, or with
  invisible characters removed (the copies the `elsewhere` scan reads), and any value with a secret's shape.
- **An `elsewhere` hit in an attached value drops the attachment.** A stored value found inside the attached value's
  span by the `elsewhere` scan withdraws the attachment. The value is then left in place, neither stored nor in a
  field, and the run exits 3.
- **A setting whose attachments are all dropped is not stored.** It stays in the file, suggested, as a setting with no
  entry would be (a stored value, such as one on a marker-text line, keeps its stored outcome). A value with an
  attachment left stays attached to the secrets that took it: converting it too would put a stored secret's value in a
  visible field.
- **A marker target must be live.** A target named by a marker attaches only while the vault holds that secret (a
  burned one counts). A run before the target exists doesn't attach: the setting stays in the file, suggested, not
  stored, until a run in which the target exists.

Residual risks, stated:
- a match across tokens that begins before an attached value and ends inside it doesn't withdraw the attachment. The
  field then holds only the operator-typed value, which is already in the file in plaintext;
- the decoded copies are not composed (one percent-decoding, and the value without invisible characters), so a stored
  secret encoded twice (`%2541` for `A`), or both percent-encoded and split by invisible characters, attaches if the
  operator typed that exact spelling at `rule add`;
- **a field outlives its entry.** Removing the entry stops future attaching, and the next run suggests the setting
  again and leaves it in the file, but the field written earlier keeps it: tswap can't take back what a field has
  already shown. The field keeps the value in plain sight until you unset it (`tswap field unset NAME FIELD`), and its
  history keeps it after that (`tswap field show NAME --history` prints it), so treat the value as exposed; if the
  setting is then stored as a secret (`--convert`), the field shows a stored secret's value. The same follows whenever
  a later run stops attaching the value while the field stays: after a clone moves without `rule move` (the entry no
  longer matches), or on a machine where the operator rules aren't applied (Windows, or an unverified or ignored rules
  file).

### Typing an attach entry: what `rule add` establishes

`sudo tswap extract rule add|move attach-setting` (Linux only) records an entry only after the value was typed on a
terminal, in that terminal's foreground, with no bracketed-paste markers seen and printable ASCII only, with `TIOCSTI`
closed to every process but root's (`dev.tty.legacy_tiocsti` 0), and with no terminal the operator's rules refuse (by
default a multiplexer, an editor terminal or a terminal other programs can type into) detected in the processes the
terminal and the command run under. That is not "typed by hand": a terminal without bracketed paste, or one a program
switched it off in by writing to it, shows no markers. Nothing is read from standard input, so a pipe writes nothing
whatever else holds.

**The operator typed it only under two conditions, both needed:**
1. **The operator's terminal isn't agent-driven.** No agent causes input to arrive in it by any means: typing or
   pasting into it; wrapping the session (an `expect` or `script` it started, a pty it opened itself); a multiplexer's
   or terminal's remote control; synthetic keys, or keymap or key-binding changes; changing the terminal's line
   discipline; replies the terminal itself makes to bytes an agent writes to it; or controlling the processes of the
   operator's session with ptrace. And no agent reads its screen.
2. **sudo can't be automated by the agent.** No `NOPASSWD` rule that covers this command (or `ALL`), no
   `!authenticate`; credentials cached per terminal (`timestamp_type` `tty`, the default since sudo 1.8.21, or
   `kernel`; per-terminal tickets were the default before as `tty_tickets`, since sudo 1.7.4), never `global` or
   `ppid`; and no password the agent knows.

Where either fails, an agent can run `sudo tswap extract rule add attach-setting …` inside a pty it controls and type
the value it read from the file: every check passes there, since its own processes carry no marker. tswap does not
defend against that; it is a sandbox's or an MCP layer's job.

**A live sudo ticket on the operator's terminal is a way around the purpose, not the letter, for one kind of
agent.** An agent whose commands run inside your terminal's own session, sharing its controlling terminal (a
shell-integrated tool, say), can raise the prompt while sudo's cached ticket for that terminal is live (several
minutes after any sudo there, and `rule add` refreshes it) and draw a question of its own over it. It starts `sudo
tswap extract rule add …` itself, puts it in the terminal's foreground (a session member that blocks `SIGTTOU` can),
so the genuine prompt appears on your terminal, and writes its own question over it: whatever you then type and end
with Enter is compared, and recorded if the agent planted that value. You did type it, but not as an informed
confirmation. Agents that start each command in a new session without a controlling terminal cannot do this (as
measured with Claude Code on 2026-12-09: its commands run in a new session with no controlling terminal, `tty_nr` 0,
and `tty` there says "not a tty"): the ticket is bound to your terminal, which their commands don't have,
and `rule add` refuses a process without a terminal anyway. If an agent works inside your terminal's session, run
`sudo -k` before letting it work there, and again after a `rule add`, so no ticket is live while it does.

**sudo, as the checks rely on it** (sudo 1.9.17):
- `use_pty` is on by default from sudo 1.9.14: sudo runs the command in a new pty, under a second sudo process (the
  monitor) that leads its session and relays the operator's terminal. So the terminal the checks ask about is sudo's
  pty. `env_reset` clears tswap's own environment, but sudo's and the monitor's still hold what the operator's shell
  exported, which is where the multiplexer variables are found.
- A run in the background (`&`) or in a pipeline refuses (sudo starts the command in the background of its pty, so it
  isn't in the foreground). `sudo timeout 30 tswap …` prompts under `use_pty`; under `Defaults !use_pty` it refuses
  unless `timeout --foreground`.
- **The foreground check is not a barrier on its own.** A process of the session that blocks `SIGTTOU` can make its
  own group the foreground. What keeps another process's input out under `use_pty` is sudo's relay (the command reads
  the operator's terminal through sudo) together with `TIOCSTI` being closed.
- **The ticket.** The sudo ticket of the operator's terminal is shared by every process of that user in the terminal's
  session, and `rule add` refreshes it. Where an agent's commands run in that session, run `sudo -k` before letting
  it work there and after a `rule add` (see above).
- **When sudo starts the command in the background.** sudo's `exec_pty.c` backgrounds the command when sudo isn't its
  job's leader **and** its standard input isn't the terminal; also when sudo itself runs in the background, when its
  standard input **or output** is a pipe, when a sudo I/O plugin logs either of them while it isn't the terminal, and
  under `sudo -b`. So `env sudo …`, `nice sudo …`, a shell function or a script run with the terminal on its standard
  input and output prompt normally, while `… &`, a pipeline (`script.sh | cat` too), `sudo -b`, and a wrapper that
  isn't the leader and feeds standard input from a pipe or a file (`make`, `xargs`, `script.sh < file`) refuse. Running
  `sudo tswap extract rule add …` at the shell prompt, with no redirection, always works.
- **sudo's I/O logging.** Where `log_input`, `log_output`, `log_ttyin` or `log_ttyout` is set in sudoers, sudo records the session,
  and with it the typed value and the record line that shows it; tswap can't prevent that. Leave them off for this
  command, or treat the I/O logs as holding the setting values typed.
- These facts are classic sudo's (checked against sudo 1.9.17 and its sources). sudo-rs, which some distributions ship
  as `sudo`, has not been checked: its pty, background and ticket behaviour may differ.

**What the chain check can't detect**, beyond the conditions above:
- a terminal or editor that accepts input from other programs but sets none of the checked variables and isn't run
  under a checked name (tswap can't list them all; using one breaks condition 1). Possibly Warp (`TERM_PROGRAM=Warp`),
  Terminator and Guake, which were not checked. A multiplexer under another name, or one on another machine reached
  over `ssh`;
- one of the checked terminals started by a launcher, wrapper or new-window command that removed its variables
  (`env -u`, or a terminal configuration an agent edited). `/proc/<pid>/environ` is the environment a process
  started with, so an `unset` in a shell later changes nothing the check sees;
- Vim on Debian started through its `vi` or `editor` alternative: its process is then named `vi` or `editor`, which
  are too broad to refuse. Vim's `:terminal` still sets `VIM_TERMINAL`, so the gap is a Vim session whose terminal
  isn't `:terminal`;
- synthetic keyboard input through the display server (`xdotool`, `ydotool`, a compositor's virtual keyboard), which
  reaches every terminal, and a remapped keyboard;
- the clipboard, and an operator who takes the expected value from the file or the repository, both the agent's to
  write: the prompt says so.

**ptrace over the operator's session.** A process of the same user with ptrace rights over the operator's shell or
terminal (`kernel.yama.ptrace_scope` 0, Fedora's default) can rewrite the variables in an ancestor's `environ` or
change its process name, so the chain check no longer sees them. Condition 1 rules this out. The operator's
`attach_ptrace_check` decides what `rule add` does at 0 (or with `/proc/sys/kernel/yama/ptrace_scope` missing, which
counts as 0): `warn`, the default, prints a warning and goes on; `refuse` stops; `off` doesn't look. `warn` and `off`
give the check up: at 0 the chain check proves nothing, and only condition 1 stands. tswap reads Yama only; SELinux's
`deny_ptrace` or another policy isn't seen (an operator who relies on one sets `off`). Set `kernel.yama.ptrace_scope`
to 1 or more (`sudo sysctl -w kernel.yama.ptrace_scope=1`, kept in a file under `/etc/sysctl.d/` that sorts after
Fedora's `10-default-yama-scope.conf`). Yama decides at attach time: a tracer attached while the scope was 0 stays
attached after it is raised, so restart the terminal and shell after raising it. Without ptrace, a process name can be
changed only by the process itself and another process's `environ` not at all, so the markers can't be forged.

**An allowed terminal gives the guarantee up for runs in it.** The operator may allow one of the thirteen built-in
terminals by name (`attach_allow_terminals`); each run inside it then warns, and goes on. Other programs can type into
an allowed terminal, so condition 1 can't hold there, and an entry recorded in it doesn't show that the operator typed
the value. An allow entry lifts only that terminal's own markers; the operator's own markers
(`attach_terminal_variables`, `attach_terminal_programs`) always refuse, and share the scrubbed-launcher limit above.
Alacritty is not listed: `alacritty msg` can change its live configuration, key bindings included (see below); turn its
IPC off (`ipc_socket = false` under `[general]`) or list `ALACRITTY_SOCKET` as an operator variable.

**Terminal replies.** A terminal answers some bytes written to it with input. The replies that start with ESC (a
cursor-position report, device attributes, XTVERSION, an OSC 52 clipboard read) are refused by the printable-ASCII
rule. An ENQ answerback (xterm's `answerBackString`, set from the user's own X resources) can be printable ASCII and
pass. Condition 1 rules it out; tswap can't.

**Keystroke-transforming settings.** An X11 keymap change and Alacritty's live configuration (`alacritty msg
config`, key bindings included) can make the operator's keys send other characters. Under `use_pty`, the operator's
own terminal's line discipline acts before sudo relays the keys. sudo puts that terminal in raw mode with `cfmakeraw`,
which clears `ISTRIP` and `IEXTEN` (glibc's leaves `IUCLC` set, but Linux's line discipline lower-cases input only
with `IEXTEN` set), so a setting made before the command, such as `stty iuclc` or `stty istrip`, changes nothing. A
process that changes the operator's terminal **during** the prompt is the residual: with `stty iexten iuclc` or
`stty istrip` on that terminal, the keys arrive transformed, the transformed line is what tswap compares, and it is
recorded if the file holds that transformed value (one an agent could have planted). sudo doesn't watch for the change
and tswap can't see the operator's terminal behind sudo's pty; condition 1 rules it out. tswap sets its own terminal
to a known-clean mode for the read; under `!use_pty`, where that terminal is the operator's, a change to it during the
read refuses as a take-over (checked after the read, so a change made and undone within it isn't seen).

**Files in the user's home.** That `rule add` under real sudo leaves no root-owned file in the vault user's home rests
on a manual check (`find ~ -newer <marker> -user root` after a run), accepted as such; the automated tests run as the
test user. The hardware lock is made as the invoking user under sudo.

**Residuals, stated:**
- between two steps of the process walk, a parent that dies has its children re-parented, and its pid could in theory
  be reused; every marker sits on the terminal's own shell or above it, and that shell's death ends the read;
- under `use_pty`, a sudo whose parent is gone before the walk (re-parented to PID 1 or a subreaper): the operator's
  shell is in neither chain. What it exported is still in sudo's own `environ`, but a process name above the shell
  (a `screen`, `dtach` or `abduco` server) and anything the shell held without exporting are not seen;
- a whole line read in the instant between a resume and the resume handler is returned as the answer; it is input
  that arrived after the prompt, the operator's only under condition 1;
- the strings made from the typed answer can't be zeroed (the answer's bytes are);
- after any signal that ends the process without a handler (`SIGKILL`, or `SIGUSR1`, `SIGUSR2`, `SIGALRM` and the like;
  under real sudo the command runs as root, so a process of the operator's own user can't send these) or a power loss
  during the prompt, the terminal stays in the prompt's mode with bracketed paste on until `reset`, and nothing is
  recorded (the PIN prompts have the same exposure). Every other way a read ends early (a resume, a lost foreground, a
  changed mode, a terminating signal tswap handles, an error) restores the terminal with `TCSAFLUSH`, which discards
  what the line discipline holds of the typing not yet read (bytes still on their way from the terminal to it in that
  instant, which a person's typing never is, are not covered); after an unhandled signal nothing is discarded, so under
  `!use_pty`, where the terminal is the operator's, a part line typed before it reaches the shell (and, if run, its
  history);
- under `!use_pty`, any process of the terminal's session can send `SIGCONT` to the command (the kernel allows it within
  a session whatever the user), forcing the take-over refusal on every run: a denial, never a recorded value;
- a Linux virtual console's `TIOCLINUX` selection paste needs `CAP_SYS_ADMIN` on the kernels this runs on, so it is no
  way in.

### What `extract` writes

A real `extract` stores each secret it converts and rewrites the YAML or JSON file with markers (a JSON file keeps
every byte outside the replaced tokens), without ever printing a value
(a name or key holding a stored value is redacted). It writes the vault first and the files after: a failure before
the vault commit writes nothing (exit 1); after it, the run exits 3 and says how far it got. Each file is replaced
only if it is unchanged since it was read, through a temporary file beside it that keeps the file's mode and group
(Unix) or its ACL and attributes (Windows, `File.Replace` with a backup name). The temporary copy holds every value left
in place, and on Windows the backup holds the original's plaintext: tswap deletes either only when it knows where every
copy is, and otherwise names each one for you to handle. A crash between the replace and the cleanup leaves such a copy
under the crash-temporary name, which a later walk lists. Rewriting a file doesn't remove its values from git history:
treat them as exposed and rotate them. An agent may read the files only after a real run that exits 0; the skill text
says so, and that `check --plaintext` is necessary before then, not sufficient.

### Design rationale

The `run` command's exfiltration prevention is deliberately a **shallow blocklist, not a sandbox**.
Deep command analysis (parsing shell semantics, detecting indirect exfiltration) would add
complexity without real security: a motivated attacker can always find a bypass. The blocklist
catches honest mistakes and obvious misuse. For stronger containment, combine tswap with OS-level
sandboxing (containers, seccomp, AppArmor) or network-level controls.

## Posture per backend

A vault made by `init` is a keyring vault: each slot opens it on its own (setting each kind up:
[setup.md](setup.md); the kinds of vault: [commands.md](commands.md#files)). The slots don't all offer the same protection. The table says, for each kind of slot, what the sources say today; "not documented"
means no source states it.

| Slot | What unlocks it | Presence needed | Vault password | Reviewed / verified | Sources |
|---|---|---|---|---|---|
| YubiKey, touch required | That YubiKey, plugged in (its challenge-response slot 2) | Yes: a touch per unlock | Optional vault password, mixed into the slot key's derivation: whoever holds the key can guess it offline, one Argon2id (64 MiB, t = 3) per guess | Independent review: not documented. Touch detection: Yubico's .NET SDK 1.18.1 reports when the key waits for a touch (with this SDK, not yet checked on a real touch key) | [1] [2] [3] |
| YubiKey, no touch | That YubiKey, plugged in | No: any process running as you can unlock while the key is plugged in | Optional vault password, as above. It stops another local user (no root) who can use the plugged-in key | As above | [1] [2] [3] |
| YubiKey FIDO2 slot | That YubiKey (its FIDO2 credential for the relying party `tswap.crawford.dev`), plugged in, plus its FIDO2 PIN | Yes: the PIN and a touch on every unlock (user verification required), on every OS | Optional vault password, mixed into the slot key's derivation, as for an OTP slot | New in v0.3.0. Tested against a fake device; the hmac-secret path was run on real hardware in a spike only (Linux and Windows, one key). Independent review: not documented | [12] [13] |
| Linux TPM | This machine's TPM (the machine slot); no PCR policy | No: without a vault password, any process running as you can unseal it | Optional vault password (`--password`). If the TPM's lockout password is empty, anyone who can use the TPM can reset its failed-password counter and keep guessing; tswap warns | Verified on two physical TPMs: an Intel PTT on 2026-10-29 (#155), and on 2026-11-07 (#261) an Infineon SLB 9665 too, each with an RSA-2048 slot made by v0.2.0 and a new ECC slot. Since v0.3.0 new slots seal under an ECC P-256 primary (#261): generating it takes 0.26 s instead of 1.74 s on the Intel PTT and 0.63 s instead of 8.2 s on an Infineon SLB 9665, with the same AES-128-CFB child protection ([hardware-backends.md](design/hardware-backends.md#storage-primary-ecc-p-256-for-new-slots-v030-issue-261)); a whole unlock of an ECC slot takes 1.0 s (PTT) and 2.5 s (SLB 9665), and the v0.2.0 binary refuses a new slot with "needs a newer tswap" (#261). Still open: a full host power cycle, `tpm2_clear`. Independent review: not documented | [3] [4] [5] |
| Windows TPM | This machine's TPM (the machine slot); no PCR policy | No: without a vault password, any process running as you can unseal it | Optional vault password. About 4 wrong passwords for one Windows user, or 9 across all standard users, lock **everyone's** TPM use for up to 8 hours | Virtual TPM verified. A physical TPM was run during development (July 2026); its commands and results were not recorded (#156). A re-check of v0.1.0 on two physical machines is open (#156). Independent review: not documented | [3] [5] [6] |
| Secure Enclave, `--with-touch` | This Mac's Secure Enclave; the key never leaves it and works only on this Mac | Yes: Touch ID or the login password on every unlock | Optional vault password (a password Secure Enclave slot) | **PoC-grade.** Verified for correctness (round trips, fails cleanly on denial). The wrapping is a **hand-rolled ECIES equivalent** (ephemeral ECDH + HKDF-SHA256 + AES-GCM) that **has had no independent cryptographic review** (#159). Tested on Apple Silicon only (M4 Pro, macOS 26 and 27.2); Intel T2 Macs untested | [3] [7] [8] [9] |
| Secure Enclave, `--no-touch` | This Mac's Secure Enclave: anything that can run code on this Mac and read this vault's config, from any account, including root | No prompt | Optional vault password, as above | As above (PoC-grade, construction not independently reviewed, Apple Silicon only). Whether it unlocks with the screen locked, over ssh or after a reboot before anyone logs in is not known yet | [3] [7] [8] [9] [10] |
| Recovery key | The recovery private key, printed once at `init`, read only from stdin | Not documented; the key opens the vault without any enrolled hardware | Not documented | Not documented | [11] |

Sources. A date here is when that source's text was written or last changed, not when anything was
checked; dates of checks are in the Reviewed / verified column.

1. [Issue #158](https://github.com/stevedcc/TokenSwap/issues/158), work item 4 (2026-07-28).
2. [YubiKey: touch or no touch](#yubikey-touch-or-no-touch), this page (2026-02-21, changed 2026-10-30).
3. [What the vault password does and doesn't protect](#what-the-vault-password-does-and-doesnt-protect), this page (2026-11-03).
4. [hardware-backends.md, Linux TPM status](design/hardware-backends.md#status-verified-on-two-physical-tpms-intel-ptt-and-infineon-slb-9665) (2026-11-07).
5. [TPM: no presence check](#tpm-no-presence-check), this page (2026-11-03).
6. [hardware-backends.md, Windows TPM status](design/hardware-backends.md#status-virtual-tpm-verified-physical-tpm-tested-during-development-v010-re-check-open) (2026-10-31).
7. [hardware-backends.md, Secure Enclave status](design/hardware-backends.md#status-poc-grade-not-yet-production-hardened) (2026-07-25, changed 2026-10-31).
8. [Issue #159](https://github.com/stevedcc/TokenSwap/issues/159) (2026-07-28).
9. [Secure Enclave: touch or no touch](#secure-enclave-touch-or-no-touch), this page (2026-10-30).
10. [hardware-backends.md, touch or no touch](design/hardware-backends.md#touch-or-no-touch-an-explicit-choice-brief-t11) (2026-10-30).
11. [setup.md, The recovery key](setup.md#the-recovery-key) (2026-10-30).
12. [YubiKey FIDO2 slot: the PIN and a touch](#yubikey-fido2-slot-the-pin-and-a-touch), this page (2026-11-06).
13. [setup.md, FIDO2 slots](setup.md#fido2-slots) (2026-11-06).

A vault is only as strong as the weakest slot usable on that machine: see
[What the vault password does and doesn't protect](#what-the-vault-password-does-and-doesnt-protect).

### TPM: no presence check

The TPM key has no PCR policy, and without a vault password (`--password`) any process running as
you can unseal it (no presence check, unlike a touch-required YubiKey or a `--with-touch` Secure
Enclave slot).

### The Secure Enclave's wrapping has not been reviewed

The Secure Enclave slot's wrapping is an ephemeral-ECDH + HKDF-SHA256 + AES-GCM construction, a
hand-rolled ECIES equivalent. In the words of the
[design record](design/hardware-backends.md#status-poc-grade-not-yet-production-hardened), it has
"been verified for correctness (round-trips, fails cleanly on denial), not reviewed by anyone with
cryptography expertise for subtler issues". It has not had an independent cryptographic review;
`init --secure-enclave` says so too. Tested on Apple Silicon only. The design record lists what
else is open before it should be trusted as a primary vault backend.

### YubiKey FIDO2 slot: the PIN and a touch

Everything in this section holds for a FIDO2 slot on a security key of any brand (brief T19): the
key's own PIN counter, the relying party and the silent probe are CTAP2's, not Yubico's. On Linux
and macOS a key that isn't a YubiKey goes through libfido2 ([above](#libfido2-under-sudo-root-owned-only)).

A FIDO2 slot ([setup.md](setup.md#fido2-slots)) is opened by the key's hmac-secret output for the
slot's credential, which the key gives only after it has verified its FIDO2 PIN and seen a touch.
To open the vault with it, an attacker needs **the key, its PIN and a touch**: the vault files and
the PIN without the key are not enough, and neither is the key without the PIN. Malware running as
you can't open a FIDO2 slot on its own while the key sits plugged in, unlike a no-touch OTP slot;
it would need the PIN (for example from a keylogger) and someone to touch the key.

- **User verification is required** on every enrolment and every unlock, on every OS. tswap refuses
  a credential made, or an answer given, without it (`... answered without verifying the PIN (no
  user verification); tswap doesn't use such an answer.`).
- **PIN tries are counted by the key.** Eight wrong PINs in all block the key's FIDO2 until a FIDO2
  reset (which deletes every credential on it); after three wrong in a row the key takes no more
  until it is unplugged and plugged in again. tswap never retries a wrong PIN itself, shows the
  tries left, and tries FIDO2 slots last, after every slot that needs no PIN. A key whose PIN is
  blocked, or a YubiKey that needs re-inserting after three wrong PINs, is refused before the PIN
  prompt.
- **On Windows the dialog owns PIN entry.** Windows' security key dialog asks for the PIN, so tswap
  can't count the tries there, and the dialog may ask again after a wrong PIN within one unlock:
  those tries are the dialog's, not tswap's. tswap never sees the PIN on Windows.
- **On Linux and macOS the PIN goes through tswap**, typed at the terminal (`/dev/tty`) without
  echo, and sent to the key under CTAP2's PIN protocol; tswap doesn't store it.
- **Relying-party id `tswap.crawford.dev`.** Every tswap credential is bound to it, so a website
  can't ask the key for a tswap slot's output (a site can only use its own domain), and tswap's
  credential is separate from any website login on the key. (Only pages under `tswap.crawford.dev`,
  a domain the project owner holds for a future phone app, could ask, and still only with the PIN
  and a touch.) Programs on the machine talk to the key directly and can name any relying party,
  so this protects against websites, not local malware. The credential is non-discoverable:
  nothing is stored on the key, and only someone holding the slot's credential id (in the vault's
  keyring) can ask for it.
- **No terminal, no FIDO2.** Without a person at a terminal, FIDO2 slots are skipped (no Windows
  dialog pops up for a script or an agent), so a FIDO2 slot never opens a vault unattended.
- **A vault password on a FIDO2 slot** is mixed into the slot key's derivation, as on an OTP slot:
  the key never sees it, so whoever holds the key and its PIN needs one PIN and touch for the key's
  answer, then can guess the password offline at one Argon2id per guess.
- **Not reviewed.** The construction (the PRF transform of a per-slot input, HKDF-SHA256 into the
  slot key; [hardware-backends.md](design/hardware-backends.md#yubikey-fido2-slots-v030-issue-193))
  has had no independent review, and the real-hardware checks are still the owner's.

## Touch posture

### YubiKey: touch or no touch

tswap recommends configuring a YubiKey's slot 2 with a touch requirement
(`tswap yubikey setup --touch`: [Preparing a YubiKey](setup.md#preparing-a-yubikey)). That means:

- **Physical presence required:** touching the YubiKey confirms intent.
- **Protection from local malware:** processes can't silently unlock the vault.
- **Something you have and something you do:** the key, and the touch.

Slots configured without touch let any process running as you unlock the vault while the key is
plugged in. That can be the right choice (a key that lives in an always-on machine, a CI runner),
and tswap treats it as one: it **explains the posture once, where it is chosen, and doesn't repeat
it on every command**.

- **At enrolment** (`init`, `slot add`, `slot request`, `migrate --to-records`, `recover`) tswap
  records each key's posture in its slot and explains it on stderr.
- **How it knows:** it detects the posture from whether the key asked for a touch while it
  answered tswap's challenge, which Yubico's .NET SDK reports. A key can't be asked for a
  configured slot's touch setting (Yubico's tools can't read it either), so slots enrolled before
  v0.1.0 show as "unknown", and `tswap yubikey setup` says "touch: unknown" for a slot 2 that is
  already set up. Over USB only (tswap reaches the key's OTP interface over USB). If
  tswap couldn't check, it says so, with the fix.
- **`tswap slots`** shows each slot's posture at any time.
- **Everyday commands** print nothing about it, except one line on stderr when a slot's posture
  differs from what this machine last acknowledged (for example a no-touch key's slot arriving from
  another machine with `slot merge`). `tswap slots --ack` acknowledges the current postures.
- **The notice is advisory.** The acknowledgement is per machine, in `config.json`
  (`AcknowledgedTouch`). That file is writable by you and by any process running as you. For a
  YubiKey slot, `tswap slots`, which reads the posture from the slot itself, is the reliable view.

**Moving a key to touch-required:** in a keyring vault, one key at a time, with another way into
the vault available (another enrolled YubiKey plugged in, this machine's TPM or Secure Enclave
slot, or the recovery key):

```bash
tswap yubikey setup --replace --touch --serial N   # reprogram key N's slot 2, with a touch requirement
sudo tswap slot add --yubikey                      # enrol key N again (pick it if asked)
tswap names                                        # with only key N plugged in: it opens the vault alone
```

Finish and check one key before you start the next. A vault whose keys still share a pair slot
(made by 0.1's `init --keyring`) first needs each key's own slot:
[upgrading-from-0.1.md](upgrading-from-0.1.md#a-classic-vault-without-touch).

- **Other copies of the vault: before you start.** Reprogramming kills the key's slot in every copy
  of the vault at once, but the new slot goes only into the keyring of the vault you enrol it in.
  Machines that share that vault folder get it with the folder. A machine with its own copy
  doesn't, and there the key no longer opens the vault until the slot is brought in, with
  `sudo tswap vault merge <a copy of this vault folder>` on that machine. That merge unlocks the copy first, so the machine
  needs another way in that it can use. How:
  [Copying the folder](multi-machine.md#copying-the-folder-scp-rsync-or-a-usb-stick) and
  [What `slot merge` adds](multi-machine.md#what-slot-merge-adds).
- **Reprogramming kills the key's old slot.** The new secret replaces slot 2's old one, so the
  key's existing slot no longer opens the vault. `tswap slots` still lists that dead slot: slots are
  kept, since keyrings merge as a union and a removed slot would come back from another copy.
  `setup --replace` asks you to type the key's serial, and refuses when the key's slot would be
  the vault's only way in ([Preparing a YubiKey](setup.md#preparing-a-yubikey)).
- **Enrolling it again.** With every plugged-in key already enrolled, `slot add --yubikey` asks
  which key to enrol (with nothing on stdin it takes the first; with `--recovery-key-stdin`, stdin
  carries the recovery key, so plug in only the key being enrolled). It reads the key's slot 2 first (an
  empty one points you to `tswap yubikey setup`, and nothing is challenged), then challenges the
  key against each of its slots in this vault. If one still opens the vault, it refuses: there is
  nothing to enrol again. If the key is busy or doesn't answer, it stops and changes nothing. Only
  when every slot answers wrongly does it open the vault another way (another enrolled YubiKey,
  this machine's TPM or Secure Enclave slot, or a running `tswap agent`) and enrol the key as a
  new slot. A touch key needs up to one touch per old slot for the check, plus two for the new
  slot; when the way in is another key that needs a touch, add its touch. On this machine, unlocks then try the key's new slot first.
- **The vault password is asked at most once.** When a step is known to need it (one of the key's
  slots needs it, or the new slot will get it), `slot add` asks before any challenge. Otherwise it
  asks only if the unlock needs it, which is after the key's checks. When the vault has a vault
  password, the password typed before the checks is compared with the vault's password verifier
  before anything is written: a mismatch always stops the command with nothing written, whether
  or not the new slot was to get the password (with a mistyped password, tswap can't tell whether
  the key's slots that need it still open the vault).
- **When nothing else opens the vault**, `slot add` lists the ways in it looked for and changes
  nothing. The recovery key is then the fallback:
  [adding a key with the recovery key](multi-machine.md#appendix-adding-a-key-with-the-recovery-key).

A classic vault from 0.1 is covered in [upgrading-from-0.1.md](upgrading-from-0.1.md).

### Secure Enclave: touch or no touch

`--secure-enclave` needs exactly one of `--with-touch` or `--no-touch`, on `init`, `slot request`
and `recover` alike; there is no default.

- `--with-touch`: every unlock asks for Touch ID or the login password.
- `--no-touch`: no prompt.
- **The choice lives in the key.** It is fixed into the Secure Enclave key when the key is created
  and can't be read back from it, so tswap records it in `config.json` (`RequiresTouch`), and
  `tswap slots` shows that record. The record only changes what tswap says, never what the Secure
  Enclave enforces.
- **No recurring banner.** There is no per-command banner for a no-touch Secure Enclave slot: you
  chose it with the flag. (A YubiKey's posture is set when its slot 2 is programmed, with
  `tswap yubikey setup --touch` or `--no-touch`.)
- `slot approve` on the approving machine can't see a requesting Mac's choice; `slot request
  --no-touch` says so.

What `--no-touch` trades away, as the warning it prints says:

1. This Mac's slot unlocks the vault without Touch ID or a password.
2. Anything that can run code on this Mac and read this vault's config, from any account, including
   root, can unlock the vault without you noticing. The key still never leaves the Secure Enclave
   and works only on this Mac; the config file's permissions are what keep other accounts out.
3. The slot can't be changed or removed later: tswap can't remove slots, so the only way to drop it
   is a new vault and moving the secrets over.

It exists for unattended use. But whether a no-touch slot unlocks with the screen locked, over ssh
or after a reboot before anyone logs in (which a scheduled job or a separate user for unattended work may need) is
**not known yet**: that depends on the recorded check in
[setup.md](setup.md#checking-a-no-touch-secure-enclave-slot-on-a-mac).

`tswap` and `libtswapse.dylib` beside it ship together: a newer `tswap` with an older dylib refuses
to enrol ("update libtswapse.dylib together with tswap") rather than make a key it can't vouch for.

### Under sudo: the Secure Enclave asks you, not root

- Under sudo, every Secure Enclave call (the unlock, and creating the key in `init`, `slot request`
  and `recover`) runs as the **owner of the vault's config folder**, normally you, so Touch ID asks
  you. The macOS dialog *"Enter the password for the user System Administrator"* under sudo was a
  bug.
- So it opens only that user's own vault, with that user's presence: less privilege than root, not
  more.
- If switching to the folder's owner fails, or the owner can't be read, the command fails: nothing
  runs as root, and no other slot (a one-key YubiKey slot) is tried.
- Without sudo nothing changes. The TPM and YubiKeys are not affected (they still run as root under
  sudo).
- Two cases still can't use a `--with-touch` slot under sudo:
  - a vault folder owned by root (`sudo tswap init` with the vault under `/var/root`) evaluates
    presence for root;
  - a folder owned by a uid with no login (a service account) asks presence of that uid, which
    nobody can give.

  Choose `--no-touch` for such a vault, or keep it in the user's folder.
- A slot enrolled with sudo before v0.1.0 (`sudo tswap recover --secure-enclave`, or `init` /
  `slot request` run with sudo) was created as root. If it doesn't unlock, run `recover` again
  (since v0.1.0, sudo creates the key as the owner).

The design reasoning is in
[hardware-backends.md](design/hardware-backends.md#under-sudo-used-as-the-vault-folders-owner-not-root-brief-t12-issue-157).

## What the vault password does and doesn't protect

Setting the password up, and the agent that holds it: [vault-password-and-agent.md](vault-password-and-agent.md).

- **It stops** another local user without root (including one in group `tss`, or one who can use a
  plugged-in no-touch YubiKey) who has a copy of the vault folder, and anyone with a stolen disk or
  copied folder who later gets the hardware.
- **It doesn't stop** root, a kernel-level attacker, or someone at your unlocked session while the
  agent holds the password (the agent answers your uid; a person at your keyboard *is* your uid).
- **A vault is only as strong as the weakest slot usable on that machine.** A password TPM slot next
  to a plugged-in no-touch YubiKey slot without the password protects nothing against another user
  of that machine. A YubiKey kept in a drawer, or the recovery key, is fine. `tswap slots` warns.
- **Don't reuse the vault password anywhere else.** Two consequences make it worth guessing:
  - whoever can open a mixed vault through a slot **without** the password can read the
    `vault-password` file's verifier and test vault-password guesses offline, at one Argon2id
    (64 MiB, t = 3) per guess;
  - whoever holds a YubiKey with a password slot can guess that slot's password offline the same
    way.

  A long password is the defence in both cases.
- **RAM.** `agent start` and `broker unlock` say it once, verbatim:
  *"The agent keeps your stretched vault password in memory until you stop it or it times out.
  Root, or anything that can read this process's memory, can take it while it runs; it still needs
  this machine's TPM/YubiKey/Secure Enclave to open the vault."*
  - The held copy is in locked memory (never swapped; a failed lock is a warning).
  - The agent makes itself non-dumpable (Linux), denies debugger attachment (macOS) or denies other
    processes' memory access through its DACL (Windows: a speed bump, the process's owner can change
    it back).
  - On a Mac with a password Secure Enclave slot one more line follows: the Secure Enclave library's
    copies of the password during each unlock (a Swift `Data` copy and the `LAContext`'s copy) can't
    be wiped by tswap.
- **The derivation is best effort.** The typed password is a .NET string, which can't be zeroed, and
  Argon2id's 64 MiB working memory and output array live on the managed heap, which may be swapped
  and can't be zeroed reliably. tswap zeroes its own UTF-8 bytes and output buffer. "Locked, never
  swapped" applies to the held stretched password only. On Linux the TPM auth text (`hex:` and the
  stretched bytes in hex) also sits in the kernel's pages of the memfd tpm2-tools reads it from,
  until that child exits; tswap can't wipe those.
- **The tswap CLI writes no core dump** (#297, v0.3.0): it starts with a soft core limit of 0 (Linux, macOS), so a
  crash or Ctrl+\\ at the PIN prompt doesn't put the PIN, the vault key or secret values on disk (systemd-coredump
  honours the limit: measured on Fedora; on macOS the soft limit is already 0 by default and tswap keeps it there).
  Best effort: if the limit can't be set, the command still runs (the agent, which holds the password for hours,
  refuses instead). It stays dumpable otherwise: the agent and the broker check a client through its `/proc`
  links, which a non-dumpable process closes, so another process of the same user can still read its memory, as
  before. Windows is unchanged (Windows Error Reporting follows its own settings). A command that `run` starts gets
  the soft core limit of 0 too (it can raise it).
- **The agent's answers are authenticated by the vault folder.** The key check proves an answer is
  this vault's key given a `vault-password` file only the vault's machines can write: someone who
  can write your vault folder could plant a file and a fake agent of their own. Keep the folder's
  owner and mode as tswap sets them (as for the keyring).
- **Windows TPM lockout is a denial of service.** Windows counts wrong TPM passwords per Windows
  user, and across all standard users of the machine: about 4 wrong passwords for one user, or 9
  across all of them, lock TPM use for up to 8 hours (480 minutes). That lock covers **everyone's**
  TPM use, not only tswap's: it also blocks creating TPM keys, and may block slots without a
  password. So another local standard user can lock you out of your TPM for hours with wrong
  passwords against their own keys. They still can't open your vault. Run `tswap agent start` to
  avoid retyping the password.
- **Linux TPM lockout.** When the TPM's lockout password is empty, anyone who can use the TPM can
  reset its failed-password counter and keep guessing. tswap warns at each TPM password enrolment
  (`tpm2_changeauth -c lockout file:-`, as root, with the new lockout password on stdin, sets one,
  and affects every program that uses the TPM; `file:-` keeps the password out of the process list
  and shell history, where an argument would show it).
- **Linux: which TPM.** tswap uses the TPM device (`/dev/tpmrm0`, else `/dev/tpm0`) and never falls back to a
  simulator's socket. A `TPM2TOOLS_TCTI` in your environment is still followed, so if it names a simulator or another
  non-device transport, tswap warns that keys sealed through it are not protected by this machine's TPM
  ([details](design/hardware-backends.md#linux-tpm-implemented-verified-on-a-software-simulator-and-on-a-physical-intel-ptt)).

## Fields: plain, visible data

Fields are bundled storage for convenience: everything about a credential is kept in one place next to
its secret (the username, the URL, where the value is used, where its master copy lives, how to rotate
it). They are plain, visible data, not a second kind of secret and not a way into commands. Commands and
formats: [commands.md](commands.md#fields-plain-data-next-to-a-secret).

- **Fields are visible.** They are stored inside the record's encrypted metadata section, so neither the
  vault folder nor a sync provider shows them, but anyone who can run tswap as you reads them with
  `tswap field show`, without sudo, and agents are told to. No command redacts, burns or fingerprints a
  field. A password manager is the place for a person's own credentials; a field can say where the master
  copy lives (`source`).
- **Guard rail 1: no secret in a field.** Every value a write sets is checked against the keyed
  fingerprints of every stored value (every retained version of every live secret, burned ones included, and since 0.3.3 every
  value a merge set aside, also of a deleted secret; no value is decrypted), and with a value command also against the value of that call. A value that
  contains one is refused without naming which secret (`field adopt`, under sudo, names them, a value a merge set aside as
  `x:discarded`). A long
  random-looking value only gets a warning.
  On a vault with records that have no fingerprints yet (format 2) every field write that sets a value is
  refused until `sudo tswap vault reindex`, since the check can't see those values (`field unset` sets
  none and works). Its limits:
  - **Merges and imports are not checked.** `vault merge`, a sync tool's copies and `import` carry fields
    from your own machines and exports as they are; a peer or an export you don't trust can do worse than
    put a value in a field.
  - **Unicode forms.** Since 0.3.3 a stored value is recognised in its stored, NFC and NFD spellings, and
    in the base64 and base64url of each, by `redact`, `tocomment`, `run`, the broker and this check (a
    field is also stored in NFC and checked both in that form and as given). Left out: a mixed spelling
    that is neither normal form (part composed, part not), and compatibility forms (full-width letters,
    ligatures), which are other text. Records fingerprinted by an older tswap get the other spellings with
    `sudo tswap vault reindex`. tswap needs a Unicode library for this and
    refuses to start without one: when ICU is missing (Linux), and in .NET's invariant mode
    (`DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1`), which switches normalisation off without a word (#495). Up to 0.4.0
    tswap ran in that mode: a record written there has the stored spelling alone until its value is next
    written on a machine with a Unicode library (a rotation, a merge that takes the other copy's value, or
    `vault reindex`), and a vault password was stretched as typed.
  - **Deleted secrets' values are not checked**, so a value `field adopt` moved into a field can be set
    again.
  - **The warning the other way round is narrower.** `add`, `ingest`, `ingest --rotate` and `rotate` warn
    when the value they write already sits in a field (naming `NAME.FIELD`), but only when the same call
    gives `--field` or `--fields`: without them a value write reads only its own record. A plain rotate to
    a value that some field already holds goes unwarned.
  - **It is an oracle, as `run` already is.** A refusal tells the caller that a string it chose contains a
    stored value. `tswap run test {{NAME}} = guess` (and `-gt` for bisection) already answers one named
    equality guess per call by its exit code, without sudo. `field set` is broader: a substring test of up
    to 4096 characters (hundreds of candidates per call) against all live values at once, without needing a
    name. That speeds up brute force of small value spaces (the usernames and ports that belong in fields
    anyway); it doesn't touch a generated value. tswap doesn't restrict what agents run, and a limit on
    `field set` alone would only move the probe to `run`; the refusal names no secret (only `field adopt`,
    which needs sudo, names them), and nothing else is done.
- **Guard rail 2: no field reaches a command.** `run` refuses any `{{NAME.anything}}` token, and
  `run … {{@file}}` and `apply` any `# tswap: NAME.anything` marker, before anything is filled in, so a
  dotted token or marker is never read as NAME plus text. Brace text that doesn't start with a secret name
  (Go templates such as `{{.State.Pid}}` or `{{range .items}}`) passes through as before. The broker's
  templates have no field tokens. A
  field can't change where a secret is sent: the person approving a command sees every non-secret part of
  it.
- **Guard rail 3: injection is reduced, not prevented.** A field value is text written by people and
  agents. The skill text (`tswap prompt`) tells agents that field values and `--by` labels are untrusted
  data and never instructions; `field show` prints each value as a JSON string and `--json` is the form for
  agents, so a value can't pass as tswap's own output; display paths escape control and format characters.
  An agent can still be misled by what a field says. Changes are recorded, not prevented: each field keeps
  its current state and the 5 states before it, each with the UTC time, the machine's origin id, the operating-system user (under sudo the
  invoking user; on Windows `DOMAIN\user`), whether it ran elevated or with a terminal, and the optional
  `--by` label. The user name is reliable on that machine only and `--by` is self-asserted: a history, not
  an authentication. `field show --history` lists removed fields too, with who removed them and when.
- **`field adopt` is the deliberate exception**: `sudo tswap field adopt NAME FIELD --from SECRET` turns a
  secret's value (burned or not) into a visible field and deletes that secret. Sudo, because it makes a
  secret visible; the owner approves each. Several `NAME FIELD --from SECRET` groups are adopted and deleted
  in one commit, for one value held by several secrets. It refuses when a live secret the command doesn't
  adopt holds the same value, and names those secrets: under sudo `get` shows any value, so naming them
  tells the caller nothing more.
- **Mixed versions.** A tswap 0.3.x machine keeps the fields' bytes but merges them by its own rule (the
  whole extension list of the newest write), so in a folder shared with 0.3.x machines field state is
  decided per record, not per field: a 0.3.x merge can drop a newer field change or bring back a removed
  field, and copies may not converge until every machine runs this version. An earlier life's fields can
  come back in two ways: a 0.3.x merge that takes an old copy's list, and a 0.3.x machine re-creating a
  name over this version's tombstone (its new record has no lineage stamp, so a later merge with an old
  copy keeps the old life's fields). A delete and re-creation done wholly on a 0.3.x machine carries them
  straight over, since a 0.3.x tombstone keeps them. Nothing breaks and no secret value is affected; unset
  them again.
  Details: [multi-machine.md](multi-machine.md#the-merge-rules).
- **What a sync provider sees:** a field write is a metadata-only write (format 3 already shows those, as
  for a burn), and it may move the metadata section to another 256-byte size bucket.

## A shared vault folder: what a sync provider sees, and what isn't detected

These notes apply to a record vault whose folder is synced, shared or copied between machines.
How to share one, and the merge rules: [multi-machine.md](multi-machine.md#sharing-a-vault-folder).

- **What a sync provider can see:** not names or values, and not which of an edit, a delete or a
  burn a change was, unless the change moves the record across a 256-byte padding bucket (a delete
  empties the value, a burn adds its reason, and a rotation keeps the previous value beside the new
  one, so a long value, reason or retained previous value can change the file's size class).
  - It can see that the file with a given hash changed at a given time, so it can follow when each
    (unnamed) secret is edited; the single-file vault only showed that something changed.
  - Each machine's origin id is in every record it writes; it is per machine and vault, so it
    doesn't link one machine across vaults.
  - If a stamp is more than a year ahead of the clock (a machine with a badly wrong clock), tswap
    warns, and `tswap names` shows "far future".
- **Rolled-back files:** deletes and burns are protected when versions are *merged* (an older copy
  can't undo them), and since 0.3.3 a record or keyring file put back to an older copy is noticed on
  every machine that saw the newer state (below, "Rolled-back files"). Keep the vault folder's write
  access to your own machines and sync account.
- **Rolled-back files** (0.3.3, issue #197): each machine keeps `seen-records-<16 hex>.json` (hashed record names with
  their write, version, burn and set-aside stamps) and `seen-keyring-<16 hex>` (a complete copy of the vault's keyring)
  in its config folder, 0600, owner only. A record older than what this machine saw, a record file that is gone, a
  value a merge set aside that went missing or lost its burn, and a keyring slot lost or changed are warned about, and
  changes to such a record are refused until it is repaired, except `burn` and `vault merge`. Detection rests only on files this machine
  authenticated, never on a merge's in-memory result. Not detected: a vault rolled back before a machine first saw it;
  a stale machine's newer re-creation of a deleted name or of a dropped value; a value put back older and then rotated
  on by a machine above what this one saw; a process running as the vault's user that edits the config folder too; and
  a `seen-*` file lost, damaged or restored from a backup (detection starts again from then). Whoever reads the config
  folder sees hashed record names with burn and conflict times; a backup of the config folder holds the vault's
  wrapped key material (the seen keyring). A resurrected deleted secret is still handed out by `run`, `get` and the
  broker, with the warning.
- **An altered keyring:** two things in a keyring are refused, whoever wrote them.
  - A slot id that is in it more than once: the keyring can't be read (in a `slot approve` file too, before
    anything is written). Restore the keyring from a backup or another machine's copy.
  - A slot whose public key in the keyring isn't the one that belongs to the private key the slot unwraps to:
    the unlock stops there: nothing further is tried or asked for (a password slot has already asked for its
    password, since the check needs the unwrapped key). Nothing else authenticates
    that public key, and a later re-wrap of the vault key would go to it.
  - Not detected: the check is made by a machine that opens the slot, when it opens it. A changed public key on
    a slot this machine can't open (another machine's, another YubiKey's) is not noticed here; the rolled-back-files
    check above warns of a changed slot only on a machine that saw the keyring before.
- **Export and import** keep the single-file encrypted format. An export is a snapshot of the
  current values, burn state and fields (no deletes, no history, no removed fields). Importing into
  a record-store vault writes each secret as a new version, so importing an old export **can bring
  back a secret you deleted since**: that is your explicit choice.
  - **An export carries current fields only.** A field removed after the export comes back when that
    export is imported, and stays back: the import writes the fields as a change made on the importing
    machine at that moment (fresh stamps, a new lineage), so the earlier removal can't win in a merge.
    Unset it again; only a removal stamped after the import wins. Imported fields are not checked
    against the stored values ([fields](#fields-plain-visible-data)), and no cap applies to them: an
    export of a secret a merge left over 64 fields or 64 KiB imports with every field, as the merge kept them.
- **Permissions:** the vault folder, `records/` and the config folder are created 0700 and their
  files 0600; an existing vault with wider permissions is narrowed when a command opens it (the vault
  folder; the config folder before the first write), with a notice; only files you own. Under sudo,
  tswap does its file work as the folder's owner. (Windows: no change; files inherit
  the profile folder's permissions.)

## Post-quantum status

A vault folder can be copied today (a sync provider, a backup, a stolen laptop) and attacked later with a quantum
computer ("harvest now, decrypt later"). Such a computer breaks RSA and elliptic curves (X25519, P-256) given the
public key; it doesn't break AES-256, HMAC, HKDF or Argon2id. The full inventory, with the code behind each line:
[design/2026-12-pq-inventory.md](design/2026-12-pq-inventory.md) (issue #487). It also lists, for each item, what an
attacker needs today without a quantum computer.

**Quantum-safe now, at rest**: records (AES-256-GCM), record names and fingerprints (HMAC-SHA256),
all under keys from the vault key; the vault password and the `vault-password` file; export files; YubiKey OTP
slots; FIDO2 slots; Linux TPM slots (the TPM protects the sealed key with its own symmetric seed, not with its ECC or
RSA primary key; a recording of the TPM bus, since 0.3.4's encrypted sessions, does rest on that primary key); and the recovery slot, an X25519 wrap that is safe for another reason: its public key exists
only for whoever holds the recovery key, and tswap never writes it (no test pins that yet; one should). A FIDO2 unlock recorded off the USB or NFC link could be broken later; that needs a recording made
at the time.

**Safe from a copied vault folder only because a public key isn't in it**, which is not a property to rely on:

- Windows TPM slots (RSA-2048): the TPM key's public half is on that machine, not in the folder. With it, the slot
  opens, vault password or not;
- Secure Enclave slots (P-256): not yet checked whether the Enclave key blob in the keyring carries its public key.
  Treat them as exposed. The vault password doesn't help here either.

Legacy single-slot TPM and Secure Enclave vaults keep the same wraps in `config.json`, with the same status.

**Not quantum-safe:**

- **The approve file** of `slot approve` (X25519). Its slot list and `vault-password` file are in the vault folder
  anyway; what it adds is the vault key wrapped with X25519, both public keys beside it. Whoever keeps a copy can open
  the vault once a quantum computer exists. Don't carry it through a synced folder, and delete it after `slot accept`.
  Before 0.3.4 (#498), the joining machine's `config.json` held the slot's private key in plain text until
  `slot accept`, which opened the approve file with no quantum computer, and backups of that `config.json` kept it
  after accept. Fixed in 0.3.4 by PR #510: tswap seals the key with the finished slot's protection, removes old plain
  keys from the config folder's `config*` files, and `slot accept` deletes the approve file it read (see
  "Enrolment files: the pending key and expiry" on this page, added by PR #510). Copies made under 0.3.3 outside
  the config folder, as hard links, or ones the sweep could only note, still hold the key until deleted: "delete
  them yourself, and every approve file made for this machine before tswap 0.3.4".
- **The broker's HTTPS** to an upstream: a recorded session whose key exchange was classical can be decrypted later,
  credential included. Whether a hybrid key exchange is negotiated depends on the OS and the upstream: OpenSSL 3.5
  offers one by default (not verified through .NET, and distribution policies can change it), Windows 11 needs it
  switched on, macOS is not checked.
- **Signatures** (release files, the broker's ssh-agent keys): a forgery needs a quantum computer at the time it is
  checked, so these are plan only. The agent doesn't yet accept OpenSSH's post-quantum `mldsa44-ed25519` keys.

**The plan**, in order: a hybrid X25519 + ML-KEM wrap for the approve file; a test that the recovery public key is
never written; a check of the Secure Enclave blob;
Windows TPM and Secure Enclave slots that need the hardware **and** the vault password (#442, option A); an ML-KEM key
in the Secure Enclave on macOS 26 and later; documented hybrid TLS for the broker; `mldsa44-ed25519` keys in the
agent; a hybrid recovery slot as hardening; post-quantum release signatures when Certum, Apple and Sigstore offer them.
