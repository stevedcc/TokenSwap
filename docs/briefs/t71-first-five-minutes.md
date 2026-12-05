# Brief T71: the first five minutes: `sh install.sh`, root without sudo, a prompt that says whose it is, a missing libicu explained (#492, #493, #463)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.3.4 (owner, 2026-12-04). Base `origin/main` at 1d59eab; branch `brief/t71`; every citation is at 1d59eab.

Read AGENTS.md and CLAUDE.md first, then: `TswapCore/InstallScript.cs` (the Linux template `:12-100`, its header
`:13-15`, `set -euo pipefail` `:17`, the clean-up trap `:21-35` with its `sudo rm` `:29`, `install_binary` `:37-48`,
the system copy `:57`, `BrokerStep` `:317-367` with `sudo "$SEMODULE"` `:323`, `:332`, the broker copy `:357` and
`sudo "$RESTORECON"` `:359`; the macOS script, `BashMacOSTemplate` `:102-150` and `BashMacOSBinarySteps` `:157-194`, which this brief leaves alone); `TswapTests/InstallScriptTests.cs`;
`TswapTests/InstallScriptUpgradeTests.cs` (`Prelude` `:495-502`, `FunctionText` `:504-510`, `Bash`/`BashOut`
`:512-541`, the broker-copy assertion `:92`); `TswapTests/InstallScriptInstalledCopyTests.cs` (the byte-for-byte macOS
fixture test `:23-31`, `TswapTests/Fixtures/installscript-macos-default.txt`); `TswapTests/PlatformFacts.cs`;
`TswapTests/BrokerSandboxTests.cs` (`SandboxBed.CanRun` `:48-60`, the `CI_REQUIRE_BWRAP` pattern);
`.github/workflows/ci.yml` (`:111-119`, the E2E smoke against the published binary `:215`);
`TswapCli/TerminalPasswordProvider.cs` (all); `TswapCli/VaultPasswordChoice.cs` (`AskNew` `:215-231`, `AskExisting`
`:238-245`, `AskUnverified` `:251-259`); `TswapCli/CommandContext.cs:232`; `TswapCli/Commands/AgentCommand.cs`
(`:100-105`, `:350-360`, `RequireFile` `:551-552`); `TswapCli/Commands/SlotCommand.cs` (`:276-279`,
`ReadRequestVaultPassword` `:434-453`, `:841-858`, `:984`, `:1258-1260`, `:1296`, `:1320`, `:1536`, `:1561`, `:1603`);
`TswapCore/RecordVaultStore.cs` (`VaultDir` `:161-162`); `TswapCore/Validation.cs` (`Printable` `:63`, `TerminalSafe`
`:79-102`, `IsTerminalUnsafe`); `TswapCli/Program.cs`; `TswapCore/Agent/ProcessHardening.cs` (`:153-160`);
`docs/install.md` (`:9-45`, `:300-312`); `docs/vault-password-and-agent.md:136-143`.

One commit per task, test first, a break-it-once check per key test (name in the commit message which line you changed
and which test failed), `./runtests.sh --unit` after each task, the full `./runtests.sh` at the end. No hardware suites,
`ykman`, `sudo`, real YubiKeys or `~/.config/tswap`. Commits end with
`Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`, explicit-path commits, no push, merge or rebase. Stop and
report when the brief can't be built as written. **No existing test's assertion changes except those named in Task 2's
"Existing tests"** (the owner sanctioned those on 2026-12-04). No message and no custom test failure text contains a
secret value. Tests never use the real clock and never sleep.

**Test first, every task:** write the task's tests, run them and quote the failures, then write the code. A test that
pins behaviour that already holds passes as soon as it is written; its break-it-once mutation is then the evidence.

## What is wrong (evidence)

**#492, the install script.** The Linux script starts `#!/usr/bin/env bash` (`InstallScript.cs:13`), but `sh file`
ignores the shebang, and on Debian and Ubuntu `sh` is dash. The first bash-only line is `CLEANUP=()` (`:23`, line 11
of the generated script); the owner's Proxmox run: `./tswapinstall.sh: 11: Syntax error: "(" unexpected`. (`set -euo
pipefail`, `:17`, comes earlier and is no better: `pipefail` is not POSIX.) Every system step runs through `sudo`
(`:29`, `:57`, `:323`, `:332`, `:357`, `:359`); Proxmox VE and minimal Debian have no `sudo`, so as root the script
copies `~/.local/bin/tswap` and stops at `:57` with `sudo: command not found`, leaving `/usr/local/bin/tswap` old (the
owner's run on the issue). The header says `bash installTswap.sh` (`:15`). The issue says the docs write `install.sh`;
they don't (`docs/install.md:186-188`, `:309-311` and README say `installTswap.sh`), but the name is the user's choice,
so the header should say `bash <this file>`.

Not checked on this machine: dash is not installed (`command -v dash` prints nothing; `/usr/bin/sh` is bash), and the
controller's session refused extracting Fedora's dash package into a scratch folder. dash's parser reads and runs one
complete command at a time (`cmdloop`/`parsecmd`), so an `if … fi` placed before `set -euo pipefail` runs before dash
reads `CLEANUP=()`; Task 1's dash tests are the proof, on CI's Ubuntu legs.

**#493, the prompt.** `TerminalPasswordProvider.PromptText` is the fixed `"Vault password: "`
(`TerminalPasswordProvider.cs:14`), written by `ReadNonEmpty` (`:44`) and by `VaultPasswordChoice.AskUnverified`
(`VaultPasswordChoice.cs:254`). After a sudo password prompt it reads as one more system prompt and says neither that it
is tswap's nor which vault it opens; under `sudo` with `SUDO_USER` the folder is the invoking user's
(`CliEnvironment.ResolveConfigDir`, AGENTS.md "Which vault sudo uses"), exactly when the user may not know whose vault
tswap picked. The export and import prompts are their own (`ExportCommand.cs:53`, `:60` `Export passphrase: `,
`Confirm passphrase: `; `ImportCommand.cs:29` `Import passphrase: `) and stay as they are.

**#463, libicu.** Reproduced at 1d59eab with the NativeAOT binary (`dotnet publish TswapCli/TswapCli.csproj -c
Release`), hiding ICU with bubblewrap (`/dev/null` bound over the real files `/usr/lib64/libicuuc.so.{74.2,77.1}` and
`/usr/lib64/libicui18n.so.{74.2,77.1}`, so `dlopen` fails): `tswap --version`, `tswap installscript` and `tswap names`
all exit 134 with

```
Process terminated. Couldn't find a valid ICU package installed on the system. Please install libicu (or icu-libs) using your package manager and try again. Alternatively you can set the configuration flag System.Globalization.Invariant to true if you want to run with no globalization support. ...
   at System.Globalization.GlobalizationMode.Settings..cctor()
   ...
   at System.Globalization.Ordinal.IndexOfOrdinalIgnoreCase(ReadOnlySpan`1, ReadOnlySpan`1)
   ...
   at System.Runtime.Loader.LibraryNameVariation.<DetermineLibraryNameVariations>d__5.MoveNext()
   at System.Runtime.InteropServices.NativeLibrary.LoadBySearch(...)
   ...
   at TswapCore.Agent.ProcessHardening.getrlimit(Int32, UInt64*)
   at TswapCore.Agent.ProcessHardening.ZeroSoftCoreLimit()
   at TswapCore.Agent.ProcessHardening.HardenCli(Func`1, ProcessHardening.Platform)
   at Program.<Main>$(String[] args)
```

So `Main` runs; the abort is the first P/Invoke into `libc` (`ProcessHardening.cs:153`), whose library-name search
compares ignoring case, which runs `GlobalizationMode.Settings`' static constructor, which loads ICU or calls
`FailFast` (uncatchable). Invariant mode is rejected (#463's comment: it silently turns normalisation off, 54 unit
failures). The runtime's own override can't simulate a missing ICU: with ICU installed, `CLR_ICU_VERSION_OVERRIDE=999`
and `DOTNET_ICU_VERSION_OVERRIDE=999` (the name the runtime reads) both still print `tswap 0.3.4-pre-1d59eab`: in
`pal_icushim.c` `FindICULibs` tries the override first and falls back to the normal probe (major versions from
`U_ICU_VERSION_MAJOR_NUM + 30` down to 60, `libicuuc.so.<n>`, then the SUSE spelling). The bubblewrap bind is the
simulation that works.

**Feasibility of an in-process check (controller's spike, a throwaway NativeAOT program, SDK 11.0.100).** The native
entry point the runtime itself calls, `GlobalizationNative_LoadICU` in `libSystem.Globalization.Native` (statically
linked into a NativeAOT binary, so its P/Invokes are bound at link time with no name search), returns 0 or 1 and never
aborts:

| Run | Output | Exit |
|---|---|---|
| AOT, ICU present | `icu: loaded`, then an `OrdinalIgnoreCase` call works (the runtime's own load after ours) | 0 |
| AOT, ICU hidden | `icu: MISSING`, then a message written with `Console.OpenStandardError()` (also with `Console.Error.WriteLine`, under `LANG=C`, `de_DE.ISO-8859-1`, `ja_JP.eucJP`) | 3 (the program's) |
| JIT (`dotnet build`), ICU hidden | `icu: MISSING`, message written | 3 |
| JIT, ICU present | `icu: loaded` | 0 |

Cost, AOT, ICU present, three runs: our call 1.69–1.81 ms; the runtime's own load after it (with the first `Console`
use) 0.44–0.49 ms. Today the runtime pays the first load at `getrlimit`, so the check adds at most about 0.5 ms to a
start of about 20 ms. **A check at the top of `Main` is feasible**; the install-script fallback is not needed.

## Task 1 (#492): `sh install.sh` runs it with bash; as root it needs no sudo

**Linux script only.** The macOS script stays byte-for-byte as it is (`GetMacOSScript_Default_Unchanged` pins it to
`Fixtures/installscript-macos-default.txt`, `InstallScriptInstalledCopyTests.cs:23-31`; changing it would change that
assertion, which is not sanctioned). On macOS `/bin/sh` is bash in POSIX mode, which runs the script, and every Mac has
`sudo`.

**1a. The re-exec guard.** In `BashLinuxTemplate`, the header becomes these lines, and the guard goes right after them,
before `set -euo pipefail` (exact text):

```sh
#!/usr/bin/env bash
# tswap install script — generated by: tswap installscript
# Review this script, then run it with bash: bash <this file>

# Started by sh (dash on Debian and Ubuntu) or another shell that isn't bash: run it again with bash. Only POSIX up to
# the "fi": dash runs each command as it reads it, so it never reads the bash-only lines below.
if [ -z "${BASH_VERSION:-}" ]; then
  if [ -n "${TSWAP_INSTALL_REEXEC:-}" ]; then
    echo "This install script needs bash, and the 'bash' on PATH didn't run it as bash (or TSWAP_INSTALL_REEXEC is set in your environment: unset it). Run it with the real bash by its full path, for example: /usr/bin/bash ./<this file>" >&2
    exit 1
  fi
  case "${0##*/}" in
    -*|sh|dash|ash|busybox|bash|rbash|ksh|ksh93|mksh|lksh|oksh|loksh|pdksh|posh|yash|zsh|csh|tcsh|fish|rc|es|osh|oil|sash|hush|nu|elvish|xonsh)
      echo "This install script needs bash, and it wasn't started from a file it can run again (it was piped in, or its name is a shell's or a command's on PATH). Save it to a file and run: bash ./<that file>" >&2
      exit 1
      ;;
  esac
  case "$0" in
    /dev/stdin|/dev/fd/*|/proc/*/fd/*)
      echo "This install script needs bash, and it wasn't started from a file it can run again (it was piped in, or its name is a shell's or a command's on PATH). Save it to a file and run: bash ./<that file>" >&2
      exit 1
      ;;
    */*) ;;
    *)
      if command -v "$0" >/dev/null 2>&1; then
        echo "This install script needs bash, and it wasn't started from a file it can run again (it was piped in, or its name is a shell's or a command's on PATH). Save it to a file and run: bash ./<that file>" >&2
        exit 1
      fi
      ;;
  esac
  if ! head -n 3 -- "$0" 2>/dev/null | grep -q '^# tswap install script'; then
    echo "This install script needs bash, but the file it was started from doesn't begin with the tswap install script's header (an incomplete copy, lines added before it, or it was piped in). Write it again with: tswap installscript > installTswap.sh, then run: bash installTswap.sh" >&2
    exit 1
  fi
  if ! command -v bash >/dev/null 2>&1; then
    echo "This install script needs bash, which isn't installed (or isn't on PATH). Install bash, then run: bash <this file>" >&2
    exit 1
  fi
  export TSWAP_INSTALL_REEXEC=1
  exec bash "$0" "$@"
fi
unset TSWAP_INSTALL_REEXEC
```

The order is the point: every check of `$0`'s name comes before anything reads a file, and the bash check comes last,
so a piped script on a machine without bash is told to save it to a file (it has no file to run). The marker is
**exported** (`export TSWAP_INSTALL_REEXEC=1`): a plain assignment would die with the replaced process, the second run
would not see it, and a `bash` that isn't bash would loop. What `$0` can be, and what happens. Fail closed: the guard
re-runs only a file that starts with the tswap header and whose name is no listed shell's; a bare name is refused when
it is a command on `PATH`, and otherwise still gated by the header check:

| How it was started | `$0` | Outcome |
|---|---|---|
| `bash installTswap.sh`, `./installTswap.sh` | the script | no re-exec (`BASH_VERSION` set) |
| `sh installTswap.sh` where `sh` is bash (Fedora, macOS) | the script | no re-exec: bash in POSIX mode runs the script |
| `sh installTswap.sh` / `dash …` / `zsh …` / `ksh …`, bash on PATH | the script | `exec bash installTswap.sh` |
| `sh installTswap.sh`, no bash (busybox ash) | the script | the "isn't installed" message, exit 1 |
| `sh < installTswap.sh`, `cat installTswap.sh \| sh`, `curl … \| sh`, `sh -s` | the shell's argv[0]: a shell name, a path to one (`/usr/bin/dash`) or a login form (`-sh`) | the "save it to a file" message, exit 1, **without reading any file**: a file named `sh` or `dash` in the current folder is never run |
| a shell name the list misses, from stdin | that bare name, which is a command on `PATH` (that is how the shell was started) | refused by the `command -v` check, without reading a file |
| a shell the list misses, started by a path from stdin (`/opt/x/newsh < installTswap.sh`) | that path | `head` reads that path (the shell's own binary), which doesn't start with the tswap header: the "doesn't begin with the header" message |
| a bare argv[0] the list misses and `PATH` doesn't have (`exec -a newsh dash < installTswap.sh`) | `newsh` | `head` reads `./newsh` if it exists: run only if its first lines are the tswap header (a copy of this script); otherwise the "doesn't begin with the header" message. Residual, accepted: only a header-bearing file of that exact name in the current folder runs |
| a file named on the command line that lacks the header (an incomplete download, lines added before it) | the file | the "doesn't begin with the header" message, which says how to write it again |
| `bash` on PATH is not bash (a wrapper that runs dash, a busybox applet) | the script | the second run sees `TSWAP_INSTALL_REEXEC` and stops with the "didn't run it as bash" message: no `exec` loop |
| a file named like a shell (`sh`), or a bare name that is also a command on `PATH` (`sh tswap` with `tswap` installed, or a builtin's name) | that name | refused with the "save it to a file" message, whose advice `bash ./<that file>` works for it (a name with a slash is not looked up) |
| `cat installTswap.sh \| sh /dev/stdin`, `sh /dev/fd/0`, `sh <(…)` | `/dev/stdin`, `/dev/fd/<n>`, `/proc/<pid>/fd/<n>` | the "save it to a file" message, exit 1: otherwise `head` would eat the first three lines of the stream and `exec bash` would run the rest |
| a file whose name starts with `-` (`sh ./-install.sh`) | `./-install.sh` | the base name matches `-*`: the "save it to a file" message (no regression: it fails today; `bash ./-install.sh` works) |
| `bash` on PATH is a wrapper that also clears the environment (`exec env -i dash "$@"`) | the script | the marker is lost and the wrapper loops; accepted residual (no realistic wrapper does this; the user stops it) |
| another spelling of the stream (`sh /dev/./stdin`), or a FIFO under an ordinary name (`mkfifo f; cat installTswap.sh > f & sh f`) | that path | not caught by the `case`: `head` eats the stream's first three lines (comments) and `exec bash` runs the rest of the same script. Accepted residual: the script that runs is the one the user piped, minus comments; nothing else runs |
| `BASH_VERSION` set in the environment, started by dash or busybox ash | the script | the guard is skipped and the shell stops at `set -euo pipefail` or `CLEANUP=()`, as before this brief: nothing is installed. Accepted limitation, fail closed for shells that reject those lines; under zsh with a forged `BASH_VERSION` the script runs under zsh, as before this brief (no regression). A `BASH_VERSINFO` array probe could close it, but whether dash rejects `${BASH_VERSINFO[0]}` while parsing (which would break the guard for every dash user) can't be measured here; not taken |

**No guard message ever prints `$0`.** `<this file>` and `<that file>` in the messages above are literal text, not
placeholders to fill in: a file name can hold terminal control characters or shell syntax (#482), so the messages give
the advice without the name. Tests below pin it.

Shell options given to `sh` (`sh -x file`) are not passed on to bash; the script sets its own options. The guard holds
no `sudo`, `BINARY=`, `pgrep` or `kill` (existing tests search the script for those). `TSWAP_INSTALL_REEXEC` is not a
test hook: it can only make the guard stop sooner, and bash unsets it on the line after the `fi`. Set in the user's
environment, it makes `sh file` refuse (not `bash file`); the message names it.

Also update `TswapCli/Program.cs:5`'s comment to `tswap installscript > installTswap.sh && bash installTswap.sh` (the
name the docs use).

**1b. Root without sudo.** In the same template, between `trap on_exit EXIT` and the `# install_binary SRC DEST` comment
(so `Prelude`, `InstallScriptUpgradeTests.cs:495-502`, includes it), exactly:

```bash
# Logged in as root (Proxmox VE and minimal Debian have no sudo): the system steps run directly.
if [ "$(id -u)" = 0 ]; then
  sudo() { "$@"; }
  echo "==> Installing as root: the system steps run without sudo, and the per-user files go to $HOME."
fi
```

Why a function and not a `SUDO` prefix variable: every `sudo` line (`:29`, `:57`, `:323`, `:332`, `:357`, `:359`)
stays as it is, so no existing assertion changes (a `"$SUDO"` argument would change
`InstallScriptUpgradeTests.cs:92`, `install_binary "$BINARY" /usr/local/libexec/tswap-broker sudo`, which is not
sanctioned); it is the owner's own verified workaround on #492; a function is visible in `$( … )`
(`MODULES="$(sudo "$SEMODULE" -l)"`, `:323`) and in the `EXIT` trap. Every `sudo` use in the template passes its
command through unchanged (no `-u`, `-n`, `-E` or `--`), so the function is a faithful substitute. It shadows a real
`sudo` for root too, which is right: root needs none. Non-root behaviour is unchanged (`id -u` not `0`, or `id`
failing, takes the `sudo` path). The string comparison `= 0` avoids `-eq`'s error text when `id` prints nothing. Under
`sudo bash installTswap.sh` the per-user files go to whatever `$HOME` sudo passes (root's by default, the invoking
user's with `sudo -E` or `env_keep`), as they do today; the root line prints that folder.

**1c. Requiring dash on CI.** In `PlatformFacts.cs`, `DashFactAttribute`: on Linux it runs when `dash` is on `PATH`, or
when `CI_REQUIRE_DASH=1` (then it is never skipped); otherwise it is skipped with `Needs dash (Debian's and Ubuntu's
/bin/sh), which isn't installed here.`; off Linux it is skipped with the usual platform reason. An attribute can only
skip, so each dash test's first statement is `var dash = DashFactAttribute.RequireDash();`, which returns dash's full
path or calls `Assert.Fail("CI_REQUIRE_DASH=1 but dash is not on PATH")` (the `SandboxBed.CanRun` shape). No theory
attribute. In `release.yml`'s Test job env (`:73-76`, ubuntu-24.04, beside `CI_REQUIRE_BWRAP` and `CI_REQUIRE_LIBFIDO2`) add
`CI_REQUIRE_DASH: '1'`. In `ci.yml`'s unit-test step env add `CI_REQUIRE_DASH: ${{ runner.os == 'Linux' && '1' || '' }}` with a
comment: the Ubuntu runner images (ubuntu-24.04, ubuntu-26.04) ship dash as `/bin/sh`; macOS and Windows runners have
none. If a Linux leg has no dash, stop and report it (don't drop the variable).

**Tests** (new class `InstallScriptShellTests`, in the unit suite: no E2E trait). It has **its own process runner**
(`InstallScriptUpgradeTests`' `Bash`/`BashOut` set no environment, working folder or other shell): a file name, an
argument list, a `PATH`, a `HOME`, a working folder and optional stdin, returning exit code, stdout and stderr. It
removes `BASH_VERSION`, `BASH_ENV`, `ENV` and `TSWAP_INSTALL_REEXEC` from the child's environment, sets `HOME` to an
empty temp folder, and waits at most 60 seconds for the child: past that it kills the
process tree and fails naming the command (a hang guard, not a sleep), so a regression fails one test instead of
reaching the suite's 10-minute blame-hang. Expected messages are **literals in the test** (copied from 1a's exact
text), never read from the generated script, so they pin the user-facing wording. It reuses
`InstallScriptUpgradeTests.Prelude`, `FunctionText` and the `Cil` constant, made `internal` (a visibility change, not an
assertion change). The **cut script** is the generated Linux script up to (not including) the line `echo "==> Installing
tswap binary..."`, then `printf 'reached under bash %s with %s arguments\n' "${BASH_VERSION:-none}" "$#"; exit 0`, written to a temp file
named `installTswap.sh` whose first lines are the real header. It holds the guard, `set -euo pipefail`, `CLEANUP=()`,
the trap, the root block and `install_binary`, and installs nothing. **Shims** are scripts in a temp folder put first on
`PATH`; every cut run that reaches the root block has an `id` shim (so the outcome doesn't depend on who runs the
suite; the runs refused by the guard never call `id`, so their reduced `PATH` needs none): `id` prints the row's uid
for `-u` and runs the real `id` (resolved by the test before the run) otherwise. A logging shim appends
`printf '%s\n' "$*"` to `<name>.log` in the shim folder. No test hook is in the shipped script. `BASH_VERSION`'s major
in the expected text is the test's own bash's (`bash -c 'echo ${BASH_VERSINFO[0]}'`).

| Test | Run (uid from the `id` shim) | Outcome |
|---|---|---|
| `Dash_RunsTheScriptAgainWithBash` (`[DashFact]`) | `<dash> installTswap.sh a 'b c'` (two arguments), normal `PATH`, uid 1000 | exit 0; stdout is exactly one line, matching `^reached under bash <major>\.[^ ]* with 2 arguments$` (`<major>` the test's own bash's), so the arguments survived the re-exec; stderr empty |
| `Dash_WithoutBash_SaysSoAndStops` (`[DashFact]`) | `<dash> installTswap.sh` with the cwd the script's folder (the bare-name branch a real `sh installTswap.sh` takes), `PATH` = the shim folder only, holding links to the real `head` and `grep` (resolved by the test) and no `bash` | exit 1, stderr equals the "isn't installed" message plus a newline, stdout empty |
| `Dash_BareNameOnPath_IsRefused` (`[DashFact]`) | cwd holds the cut script named `tswapinst`; the shim folder (first on `PATH`) holds an executable `tswapinst` that writes `ran` to a file; run `<dash> tswapinst` | exit 1, stderr equals the "save it to a file" message plus a newline; the shim's file doesn't exist |
| `Dash_FromDevStdin_IsRefused` (`[DashFact]`, a loop over `/dev/stdin` and `/dev/fd/0`) | `<dash> <path>` with the cut script on stdin | exit 1, stderr equals the "save it to a file" message plus a newline, stdout has no `reached under bash`; the failure text names the row |
| `Dash_MessagesNeverPrintTheName` (`[DashFact]`, two rows) | (1) `<dash> './x$(touch pwned)<ESC>[2K.sh'`, a file with the cut script minus its header lines (so the header check refuses it); (2) `<dash> './-x$(touch pwned)<ESC>[2K.sh'` holding the full cut script (the `-*` row refuses it); cwd a fresh folder | (1) stderr equals the "doesn't begin with the header" literal plus a newline; (2) stderr equals the "save it to a file" literal plus a newline; both exit 1, and, compared with `StringComparison.Ordinal`, stderr contains neither `\u001b` nor `touch pwned`, and no `pwned` file exists |
| `TheGuardMessages_NeverPrintTheScriptName` (`[Fact]`) | the generated text, the lines from `if [ -z "${BASH_VERSION:-}" ]; then` to its `fi` | no line starting (after spaces) with `echo` contains `$0` or `${0` |
| `Dash_FromStdin_EveryListedName_IsRefused` (`[DashFact]`, a loop over every name of the list, `-sh` for `-*`) | `<bash> -c 'exec -a "$1" "$2"' _ <name> <dash>` (both by full path) with the cut script on stdin; cwd a fresh folder holding a file of that name that starts with the real header and then `echo planted; exit 0`; `PATH` = a shim folder holding links to the real `bash`, `head` and `grep` and nothing else (so `command -v <name>` finds none of the names except `bash`, and only the list can refuse them) | for each name: exit 1, stdout has no `planted`, stderr equals the "save it to a file" message plus a newline; the failure text names the row. Exception, the `-sh` row: dash treats an argv[0] starting with `-` as a login shell and reads `/etc/profile` and `$HOME/.profile` first (dash `options.c`, `login = xargv[0] && xargv[0][0] == '-'`; `main.c`, `read_profile`), so with this `PATH` the system profile may print "not found" lines: that row asserts exit 1, no `planted`, and stderr **ends with** the message plus a newline (a comment cites the dash lines). `HOME` is the empty temp folder, so no user `.profile` runs |
| `TheShellNameList_IsPinned` (`[Fact]`) | the generated text | the line after `case "${0##*/}" in` is exactly `    -*\|sh\|dash\|ash\|busybox\|bash\|rbash\|ksh\|ksh93\|mksh\|lksh\|oksh\|loksh\|pdksh\|posh\|yash\|zsh\|csh\|tcsh\|fish\|rc\|es\|osh\|oil\|sash\|hush\|nu\|elvish\|xonsh)`, and the test's own list (shared with the row above) is that list: removing a name fails it |
| `Dash_FileWithoutHeader_SaysWriteItAgain` (`[DashFact]`) | `<dash> broken.sh` (cwd its folder), `broken.sh` = the cut script with lines 2 and 3 (the header) removed | exit 1, stderr equals the "doesn't begin with the header" message plus a newline |
| `Dash_BashThatIsNotBash_StopsInsteadOfLooping` (`[DashFact]`) | `<dash> installTswap.sh`, `PATH` = the shim folder, then the normal `PATH`; the shim folder has a `bash` shim that appends a line to `bash.log`, exits 99 when the log already has three lines, else runs `exec <dash> "$@"` (so the script is run again by dash, and only an exported marker stops it) | exit 1, stderr equals the "didn't run it as bash" message plus a newline; `bash.log` has exactly one line |
| `Bash_RunsItOnce` (`[UnixFact]`) | `bash installTswap.sh`, uid 1000 | exit 0, stdout is exactly one line, `reached under bash … with 0 arguments` |
| `PosixModeBash_RunsIt` (`[UnixFact]`) | `bash --posix installTswap.sh` (`sh` on Fedora and macOS), uid 1000 | exit 0, stdout is exactly one line, `reached under bash … with 0 arguments` |
| `TheLinuxScript_ParsesInPosixModeBash` (`[UnixFact]`) | `bash --posix -n` over the **whole** generated script (with and without a module) | exit 0. A comment says its limit: bash's parser accepts `CLEANUP=()` even in POSIX mode, so it can't see the #492 class; the dash tests are the proof of that |
| `TheGuard_IsBeforeTheFirstBashOnlyLine` (`[Fact]`) | the generated text | `exec bash "$0" "$@"` comes before `set -euo pipefail` and before `CLEANUP=()`; the script still starts `#!/usr/bin/env bash`; the header line is `# Review this script, then run it with bash: bash <this file>`; the `case "${0##*/}" in` line comes before the `/dev/stdin|/dev/fd/*|/proc/*/fd/*)` line, which comes before the `command -v "$0"` line, which comes before the `head -n 3` line, which comes before `if ! command -v bash`, which comes before `export TSWAP_INSTALL_REEXEC=1`, which comes before `exec bash "$0" "$@"`. Every `IndexOf` is asserted `>= 0` before it is compared (an `a < b` on a missing `a` would pass) |
| `AsRoot_InstallBinary_RunsWithoutSudo` (`[UnixFact]`) | `bash -c` over `set -euo pipefail` + Prelude + `install_binary <src> <temp>/sub/tswap sudo`; uid 0; `sudo` shim logs and exits 97 | exit 0; the target holds the source's bytes, mode 0755; no `sudo.log`; stdout has the root line with the run's `$HOME`; no `tswap.new.*` left |
| `NotRoot_InstallBinary_UsesSudo` (`[UnixFact]`) | the same, uid 1000, `sudo` shim logs then runs `"$@"` | exit 0, target in place; `sudo.log` has exactly five lines, starting `mkdir -p `, `mktemp `, `cp -f `, `chmod 0755 `, `mv -f `; stdout has no `Installing as root` |
| `AsRoot_TheModuleStep_RunsSemoduleDirectly` (`[UnixFact]`) | Prelude + the generated text from `# sbin_tool NAME` up to (not including) the first occurrence of the search string `"if [ -e /usr/local/libexec/tswap-broker ]; then\n"`, newline included, as `InstallScriptUpgradeTests.cs:89` searches (the broker-copy block, so the test doesn't depend on that file existing on the machine; the module step's one-line `if [ -e … ]; then BROKER_PENDING=1; fi` stays), script made with `Cil`; uid 0; shims `sudo` (logs, exits 97), `semodule` (logs; for `-l` prints `tswap-broker 1.0`), `restorecon` (logs) | exit 0; `semodule.log` is `-l` then `-i <dir>/tswap-broker.cil`; no `sudo.log` |
| `AsRoot_TheCleanUp_NeedsNoSudo` (`[UnixNonRootFact]`) | Prelude, uid 0, `sudo` shim logs and exits 97, an `rm` shim that logs and then runs the real `rm` (resolved by the test), then `CLEANUP+=(<folder>/f)` where `<folder>` is mode 0555 (so the plain `rm` fails and the `\|\| sudo rm` branch is taken), then `false` | exit not 0; `rm.log` has exactly two lines, both `-rf <folder>/f` (the plain `rm`, then the root `sudo` function's); no `sudo.log`; the file is still there (nothing could remove it). In `finally` the test restores the folder's mode, then deletes its temp folder |

Every test deletes the temp folders it made in `finally`. A full run of the whole script as root can't be tested (it writes `/usr/local/bin`); the pieces above are the script's
own text, cut where existing tests cut it.

Break-it-once:
1. Delete the guard: `TheGuard_IsBeforeTheFirstBashOnlyLine` must fail (locally); `Dash_RunsTheScriptAgainWithBash`
   must fail on a machine with dash (exit not 0).
2. Change `= 0` to `= 1`: `AsRoot_InstallBinary_RunsWithoutSudo`, `AsRoot_TheModuleStep_RunsSemoduleDirectly` and
   `AsRoot_TheCleanUp_NeedsNoSudo` must fail. Change `= 0` to `= 1000`: `NotRoot_InstallBinary_UsesSudo` must fail (no
   `sudo.log`). Delete
   `|| sudo rm -rf "$p" 2>/dev/null` from `on_exit`: `AsRoot_TheCleanUp_NeedsNoSudo` must fail (one `rm.log` line).
3. Delete the first `case … esac`: `Dash_FromStdin_EveryListedName_IsRefused` must fail (`planted`, on every row but
   `bash`) and `TheShellNameList_IsPinned` must fail (locally); delete `csh` from the list: both must fail again; delete
   the `command -v "$0"` block: `Dash_BareNameOnPath_IsRefused` must fail; delete the header check:
   `Dash_FileWithoutHeader_SaysWriteItAgain` must fail.
4. Delete the `TSWAP_INSTALL_REEXEC` check: `Dash_BashThatIsNotBash_StopsInsteadOfLooping` must fail (exit 99).
5. Change `export TSWAP_INSTALL_REEXEC=1` to a plain `TSWAP_INSTALL_REEXEC=1`: `Dash_BashThatIsNotBash_StopsInsteadOfLooping`
   must fail (exit 99, three `bash.log` lines) and `TheGuard_IsBeforeTheFirstBashOnlyLine` must fail (locally).
6. Delete the `/dev/stdin|/dev/fd/*|/proc/*/fd/*` branch: `Dash_FromDevStdin_IsRefused` must fail (it reaches bash).
7. Delete the `if ! command -v bash` block: `Dash_WithoutBash_SaysSoAndStops` must fail.
8. Change `[ -z "${BASH_VERSION:-}" ]` to `true` (the guard re-runs even under bash): `Bash_RunsItOnce` and
   `PosixModeBash_RunsIt` must fail (the second run stops at the marker, exit 1). Put `if true; then fi` (an empty
   `then`, a syntax error) after the guard: `TheLinuxScript_ParsesInPosixModeBash` must fail.
9. Put `$0` into the header check's message (`… started from ($0) doesn't …`): `TheGuardMessages_NeverPrintTheScriptName`
   must fail (locally) and `Dash_MessagesNeverPrintTheName` row 1 must fail (on dash).

This machine has no dash, so the dash halves of mutations 1, 3, 5 and 9, and mutations 4, 6 and 7, can't run here: write "not run (no dash)" for them in
the commit message. Running them is part of the controller's acceptance: on the PR's Ubuntu CI legs (`CI_REQUIRE_DASH`
makes the tests run there), once with the code and once per mutation on a scratch branch, or on a machine with dash.

## Task 2 (#493): the prompt names tswap and the vault folder

**2a. A single-line escaper.** `Validation.TerminalSafeLine(string text)`: replaces each CR, LF and TAB with `?`, then
applies `TerminalSafe` (so no line ending survives, and every Cc, Cf, U+180E, LS and PS becomes `?`, one per
character). Doc comment: for caller-controlled text inside one line of output, such as a path in a prompt (#482 item 2:
Unix allows LF in file names). Rows (unit tests in `ValidationTests` or a new class):

| Input | Output |
|---|---|
| `/home/björn/.config/tswap/vault` | unchanged |
| `/a\nVault password: ` | `/a?Vault password: ` |
| `/a\r\nb` | `/a??b` |
| `/a\rb` | `/a?b` |
| `/a\tb` | `/a?b` |
| `/a\u001b[2Kb` | `/a?[2Kb` |
| `/a\u202Eb`, `/a\u2028b`, `/a\u2029b`, `/a\u180Eb`, `/a\u0085b`, `/a\U000E0041b` | `/a?b` each |

Write every row in the test source as a C# escape (`"\u2028"`, not the raw character: a raw U+2028 is a line terminator
to the C# lexer).

**2b. The prompt.** In `TerminalPasswordProvider`, `PromptText` is removed and replaced by:

```csharp
/// <summary>The start every vault-password prompt shares (tests find a prompt by it).</summary>
public const string PromptStart = "tswap vault password";

/// <summary>#493: the prompt for the vault whose folder is <paramref name="vaultFolder"/> (null when the caller has none).</summary>
public static string Prompt(string? vaultFolder) =>
    vaultFolder is null ? PromptStart + ": " : $"{PromptStart} (vault in {Validation.TerminalSafeLine(vaultFolder)}): ";
```

So the prompt reads `tswap vault password (vault in /var/home/vault/.config/tswap/vault): `. The folder is the
**vault folder** whose `vault-password` file's salt stretches the answer (for a default vault `<config folder>/vault`,
`RecordVaultStore.VaultDir`, `RecordVaultStore.cs:161`), as `Path.GetFullPath` gives it; under sudo it is the invoking
user's, because `CliEnvironment` has already resolved it. No global, no new state: each caller passes the folder it
already holds.

- `For(CommandContext ctx, Config config)` writes `Prompt((ctx.Storage as RecordVaultStore)?.VaultDir)`: it is
  non-null there, because `ReadFile` (`:52`) returns a file only for a `RecordVaultStore`. `ReadFile` keeps its
  signature (`AgentUnlock.cs` also calls it). Change `ReadNonEmpty(IConsole c)` to `ReadNonEmpty(IConsole c, string?
  vaultFolder)`, writing `Prompt(vaultFolder)`.
- `VaultPasswordChoice.AskUnverified(ctx, file)` and `AskExisting(ctx, file, vaultKey)` get a trailing `string?
  vaultFolder` parameter (no default value, so no caller can leave it out by accident) and write
  `TerminalPasswordProvider.Prompt(vaultFolder)` instead of `:254`'s constant.
- The two `<see cref="PromptText"/>` in `TerminalPasswordProvider.cs`'s doc comments (`:23`, `:39`) become
  `<see cref="Prompt"/>` (otherwise the build warns, CS1574).

Every caller and the folder it passes:

| Caller | Folder |
|---|---|
| every unlock: `CommandContext.cs:232` (`For`) | `store.VaultDir` |
| `broker unlock`: `BrokerCommand.cs:378` (`For`) | `store.VaultDir` |
| `yubikey setup`: `YubiKeyCommand.cs:257` (`For`) | `store.VaultDir` |
| `slot add`'s unlock: `SlotCommand.cs:1603` (`For`) | `store.VaultDir` |
| `agent start`: `AgentCommand.cs:105`; `agent serve --foreground`: `:360` (`ReadNonEmpty`) | `(ctx.Storage as RecordVaultStore)?.VaultDir` (non-null: `RequireFile`, `:551-552`, has refused otherwise) |
| `slot request --password`: `SlotCommand.cs:279` (`AskUnverified`) | the `vaultDir` `ReadRequestVaultPassword` resolved (`:437`): return it as a third tuple element |
| `slot accept`: `SlotCommand.cs:858` (`AskExisting`) | `vaultDir ?? (ctx.Storage as RecordVaultStore)?.VaultDir`, as `:984` does (null on a machine that is no record store: then `tswap vault password: `) |
| `slot add` own-slot check and new slot: `SlotCommand.cs:1296`, `:1320`, `:1561` (`AskUnverified`/`AskExisting`) | `store!.VaultDir` (`file` comes from `store?.ReadVaultPassword`, `:1260`, `:1536`, so `store` is set) |
| `VaultPasswordChoice.Resolve` (`:300`, `AskExisting`), reached from `recover` (`RecoverCommand.cs:86`) and `slot add` (`SlotCommand.cs:1147`, `:1197`) | `store.VaultDir` (`store` is non-null there: `:295-298` return or throw otherwise) |

Unchanged, and say so in the commit message: `AskNew`'s `New vault password: ` and `Repeat the vault password: `
(`VaultPasswordChoice.cs:218`, `:222`, creating a password, out of scope); the export and import passphrase prompts;
the summary lines `Vault password: dropped …` (`GuidedInit.cs:61`) and `Vault password: this slot needs it …`
(`InitCommand.cs:821`, `GuidedInit.cs:463`), which are not prompts.

**New tests.**

| Test | Outcome |
|---|---|
| `Prompt_NamesTswapAndTheFolder` | `Prompt("/v")` = `tswap vault password (vault in /v): `; `Prompt(null)` = `tswap vault password: ` |
| `Prompt_EscapesTheFolder` (theory over 2a's unsafe rows) | the prompt contains no CR, LF, ESC or the other unsafe characters (every `Contains`/`IndexOf` on ESC or a format character passes `StringComparison.Ordinal`, as `OrdinalControlCharacterScanTests.cs:61-118` requires; CR, LF and TAB are exempt there), and equals `tswap vault password (vault in ` + `TerminalSafeLine(folder)` + `): ` |
| `Unlock_PromptNamesTheVaultFolder` (in `TerminalPasswordProviderTests`, the in-process `FleetMachine` password vault of its first test) | stderr contains exactly `TerminalPasswordProvider.Prompt(Path.GetFullPath(m.VaultDir!))`, once (`FleetMachine.VaultDir`, `FleetMachine.cs:111`, is config.json's string; the store prints its full path) |
| `Unlock_InAnotherFolder_PromptNamesIt` (`[UnixFact]`: Windows forbids control characters in file names; in-process through `FleetMachine`; the password vault is made by `PasswordVaultTestSupport.InitTpmPasswordVault` (`:26`), given a new optional `string? vaultFolder = null` parameter: the helper never runs `init` (it writes the vault files itself, `RecordVaultStore.ForFolder`, `SaveConfig`, `WriteVaultPassword`), and uses this folder instead of its fixed `Path.Combine(machine.Dir, "vault")` (`:35`), the folder `init --folder` would make; here `<temp>/vault<ESC>x`, the name holding `\u001b`, made inside the test's temp folder and deleted in `finally`; if creating or opening that folder fails, use a plain other folder and say so in the report) | stderr contains `(vault in <full path, with ? for ESC>): ` and, compared with `StringComparison.Ordinal`, no `\u001b` |
| `AgentStart_PromptNamesTheVaultFolder` (`AgentCommandTests`, next to the `agent start` test at `:198-205`) | the full prompt with `Path.GetFullPath` of the vault's folder |
| `TheOldPromptText_IsGone` (source guard; break-it-once: add `const string X = "Vault password: ";` to a `TswapCli/` file, it must fail) | no `.cs` file under `TswapCli/` (excluding `bin` and `obj`) contains the 18-character string `"Vault password: "` **with both double-quote characters** (in C#: `"\"Vault password: \""`); the summary lines `GuidedInit.cs:61`, `:463` and `InitCommand.cs:821` continue after the space, so they don't match. First assert the scan sees the sources at all (`Assert.Contains("TerminalPasswordProvider.cs", files)` and `"Commands/InitCommand.cs"`, as `OrdinalControlCharacterScanTests.cs:44-50` does) |

Break-it-once: make `Prompt` return `PromptStart + ": "` always: `Unlock_PromptNamesTheVaultFolder` must fail; drop the
`TerminalSafeLine` call: `Prompt_EscapesTheFolder` must fail.

**Existing tests (owner-sanctioned assertion changes, 2026-12-04, the approved plan containing #493).** Each changes
only the prompt text it looks for; what it checks (shown, not shown, how often, in what order) stays:

| Test (file:line) | Today | Becomes |
|---|---|---|
| `AgentCommandTests.cs:204`, `:691`, `:732`, `:848` | `TerminalPasswordProvider.PromptText` | `PromptStart` (`:691` may use the full `Prompt(folder)`) |
| `BrokerLockedTests.cs:299`, `:331` | `PromptText` | `PromptStart` |
| `FirstVaultPasswordGuardTests.cs:72` | `PromptText` | `PromptStart` |
| `SlotAddHardwareScenarios.cs:345`, `:462` | `PromptText` | `PromptStart` |
| `YubiKeyReenrolTests.cs:633`, `:636`, `:873`, `:898` | `PromptText` | `PromptStart` |
| `SlotStageTests.cs:370` (constant `:382`, `"Vault password: "`) | the literal | `TerminalPasswordProvider.PromptStart` (delete the constant) |
| `TerminalPasswordProviderTests.cs:45` | `"Vault password: "` | `Prompt(<vault dir>)` exactly |
| `TerminalPasswordProviderTests.cs:46`, `:130` | `DoesNotContain("Vault password", …)` | `DoesNotContain(PromptStart, …)` (the old literal would pass vacuously) |
| `TerminalPasswordProviderTests.cs:10` (doc comment) | `Vault password: ` | the new prompt |
| `VaultPasswordEndToEndTests.cs:66` | `"Vault password: "` | `PromptStart + " (vault in "` |
| `SlotEnrolTests.cs:928` | count of `"Vault password: "` | count of `PromptStart` |
| `YubiKeySetupTests.cs:675`, `:735` | `"Vault password:"` | `PromptStart` |
| `AgentEndToEndTests.cs:106`, `VaultPasswordJoinTests.cs:221` | `DoesNotContain("Vault password", …)` | `DoesNotContain(PromptStart, …)` |

`GuidedInitTests.cs:417` (`Vault password: dropped …`) is a summary line and stays. If any other test fails because it
asserts on the old prompt text, stop and list it: it is not sanctioned yet.

## Task 3 (#463): a missing libicu stops tswap with a tswap message

New file `TswapCli/IcuStartupCheck.cs`:

```csharp
internal static partial class IcuStartupCheck
{
    /// <summary>Exit code when ICU is missing (tswap's usual error code).</summary>
    public const int ExitCode = 1;

    public const string MissingText = "...";          // below, ASCII only

    /// <summary>True when tswap must stop: Linux, the runtime is not told to run without ICU, and ICU can't be loaded.</summary>
    public static bool ShouldRefuse(bool isLinux, Func<string, string?> env, Func<bool> loadIcu) =>
        isLinux
        && env("DOTNET_SYSTEM_GLOBALIZATION_INVARIANT") is not ("1" or "true")
        && env("DOTNET_SYSTEM_GLOBALIZATION_APPLOCALICU") is null or ""
        && !loadIcu();

    /// <summary>The runtime's own ICU probe (pal_icushim.c): 1 when it loaded ICU, 0 when no ICU library opens. Once one
    /// opens, a missing symbol or data makes it abort, as the runtime's own start would.</summary>
    /// <remarks>Safe only because this P/Invoke is not resolved by name at run time: in NativeAOT the runtime's own
    /// libSystem.Globalization.Native is linked statically, and in a JIT build CoreCLR resolves the name natively. A
    /// P/Invoke resolved by the managed name search (as libc's is in NativeAOT) runs an ignore-case IndexOf, which reads
    /// GlobalizationMode.Invariant first (Ordinal.cs) and so aborts without ICU: the #463 trace. If an SDK update
    /// changes that, WithoutIcu_TswapSaysInstallLibicu on CI's AOT leg fails with the runtime's abort.</remarks>
    [LibraryImport("libSystem.Globalization.Native", EntryPoint = "GlobalizationNative_LoadICU")]
    private static partial int LoadIcuNative();

    public static bool LoadIcu() => LoadIcuNative() != 0;
}
```

Rules, each for a reason (the code and comments the implementer writes avoid the US spelling that `SpellingTests`
guards in `.cs` prose: write "load ICU" and "set up", never the runtime's US words "globalization" and
"initialize" (the British "globalisation" and "initialise" are fine too); identifiers in code such as `System.Globalization.Invariant` are fine):
- **The very first statement of `Program.cs`**, before `ProcessHardening.HardenCli()` (`:17`): any P/Invoke resolved by
  name, any culture-sensitive or ignore-case string operation before it aborts the process (the evidence above). Between
  the start of `Main` and the check: no string comparison ignoring case, no `ToUpper`/`ToLower`, no formatting, no
  `libc` P/Invoke. `OperatingSystem.IsLinux()` and `Environment.GetEnvironmentVariable` are safe (no culture work).
- **The variables are compared ordinally, never parsed** (a C# `is "1" or "true"` pattern is an ordinal equality;
  parsing ignoring case, or `ToLowerInvariant`, would itself start globalization). The runtime turns invariant mode on
  for `1` or any casing of `true` (`AppContextConfigHelper.GetBooleanConfig`); the check skips only for exactly `1` and
  `true`. Any other value (`0`, `false`, `TRUE`, empty) runs the check: for `0` or `false` the runtime would abort
  without ICU, so tswap's message replaces the abort; for `TRUE` or `True` with no ICU, tswap refuses what the runtime
  would run invariant: fail closed, nothing more (with ICU installed, tswap then runs in invariant mode anyway; owner
  question 1 is the real answer). `DOTNET_SYSTEM_GLOBALIZATION_APPLOCALICU` skips the check only when it is non-empty:
  the runtime treats null and empty alike as unset (`GlobalizationMode.TryGetStringValue`, `string.IsNullOrEmpty`) and
  then probes the system ICU, so an empty value runs the check. With a non-empty value the runtime loads an app-local ICU
  this check can't see, and fails with its own message if that is missing, as today. Both settings can also come from
  AppContext switches (`System.Globalization.Invariant`, `System.Globalization.AppLocalIcu` in runtimeconfig, or
  `<InvariantGlobalization>`), which the check doesn't read: `TswapCli.csproj` sets neither, so only a custom build is
  affected, and it fails closed (tswap asks for ICU where the runtime would have run). Say so in one comment at
  `ShouldRefuse`. `DOTNET_ICU_VERSION_OVERRIDE` needs
  no special case: `GlobalizationNative_LoadICU` reads it itself.
- **The message is written as bytes.** `Program.cs` starts (before the `HardenCli` comment):

  ```csharp
  // #463: before anything that makes .NET load ICU (the first libc P/Invoke does), say that ICU is missing
  // instead of the runtime's abort. Linux only.
  if (IcuStartupCheck.ShouldRefuse(OperatingSystem.IsLinux(), Environment.GetEnvironmentVariable, IcuStartupCheck.LoadIcu))
  {
      using var icuStderr = Console.OpenStandardError();
      icuStderr.Write(IcuStartupCheck.MissingTextUtf8);
      return IcuStartupCheck.ExitCode;
  }
  ```

  with `public static ReadOnlySpan<byte> MissingTextUtf8 => "<the message>\n"u8;` beside `MissingText` (a test asserts
  the two are the same text). No `Console.Error` (it worked in the spike, but the stream needs no encoding at all), no
  `CliHost`. Update the comments that call `HardenCli` the first thing: `ProcessHardening.cs:69` and
  `CliCoreDumpTests.cs:9` ("first thing in the binary, after the ICU check").
- The message (exact; ASCII, so any terminal encoding shows it):

  ```
  tswap can't start: it needs ICU (libicu, the Unicode library .NET uses), and no usable copy is installed here.
  Install it with your package manager, then run tswap again:
    Debian, Ubuntu:  sudo apt install libicuNN   ('apt search ^libicu[0-9]' shows NN: 72 on Debian 12, 74 on Ubuntu 24.04)
    Fedora, RHEL:    sudo dnf install libicu
    Alpine:          apk add icu-libs
  See https://github.com/stevedcc/TokenSwap/blob/main/docs/install.md#prerequisites
  ```

- macOS and Windows never call it (`isLinux` false): macOS's ICU is the system's `libicucore`, Windows' is the OS's.
- Calling `GlobalizationNative_LoadICU` before the runtime does is harmless: the runtime's own call loads the same
  libraries again (the spike's "ICU present" row). It is an internal entry point of the runtime (exported under this
  name in release/8.0, 9.0 and 11.0). In the NativeAOT binary a rename fails the publish (an undefined symbol); in a JIT
  build it throws `EntryPointNotFoundException`, which `LoadIcu_FindsTheTestHostsIcu` turns into a red unit run. **No
  catch** around the call: a catch that carried on would hide a rename from the test that pins it.

**Tests.**

| Test | Outcome |
|---|---|
| `ShouldRefuse` theory | not Linux → false, `loadIcu` not called; `INVARIANT` `"1"` or `"true"` → false, not called; `INVARIANT` `"0"`, `"false"`, `"TRUE"`, `""` with `loadIcu` false → true (called once); `APPLOCALICU` non-empty → false, not called; `APPLOCALICU` `""` with `loadIcu` false → true (as unset); Linux, neither set: `loadIcu` true → false, false → true |
| `LoadIcu_FindsTheTestHostsIcu` (`[LinuxFact]`) | `IcuStartupCheck.LoadIcu()` is true (the test host has ICU; this also pins the entry point; an `EntryPointNotFoundException` fails it) |
| `MissingText_IsAsciiAndNamesThePackages` | every character is printable ASCII or LF; contains `libicu`, `dnf install libicu`, `apt install libicu`, `apk add icu-libs`; `MissingTextUtf8` equals the UTF-8 of `MissingText + "\n"` |
| `WithoutIcu_TswapSaysInstallLibicu` (new class `IcuStartupEndToEndTests`, `[Trait("Category", "E2E")]` like `VaultPasswordEndToEndTests.cs:13`, with `TswapBinaryFixture`; Linux; gated by `SandboxBed.CanRun`, so `CI_REQUIRE_BWRAP=1` makes it fail instead of skip) | run the fixture's binary with `--version` under `bwrap --dev-bind / /` plus `--ro-bind /dev/null <f>` for every real file (symlinks resolved, duplicates dropped) that `ldconfig -p` lists for `libicuuc.so.*` and `libicui18n.so.*`; `ldconfig` is found at `/sbin/ldconfig`, then `/usr/sbin/ldconfig`, then on `PATH` (Debian keeps it in `/usr/sbin`, off a normal user's `PATH`); the test fails with a message if it finds no `ldconfig` or no ICU file (not a skip: the test host itself loads ICU, so
either means the probe is broken). Before asserting on tswap, it checks the hide inside the same sandbox, as
`contrib/packaging/package.sh:156` does: `sh -c 'for f; do [ ! -s "$f" ] || exit 1; done' sh <files>` must exit 0, else
the test fails with "bwrap did not hide <files>" (so "ICU still visible" can't pass for "tswap didn't refuse"). bwrap is
`SandboxBed.BwrapPath`. Exit 1, stderr equals `MissingText` + `\n`, stdout empty, no `Process terminated` |
| `WithIcu_TswapStartsAsBefore` (same class and gate) | the same `bwrap` with no binds: `--version` exits 0 (the bwrap run itself is not the cause) |

In `ci.yml`'s E2E step (`:202-216`) add `env: CI_REQUIRE_BWRAP: ${{ runner.os == 'Linux' && '1' || '' }}`: today it is
set only in the unit step (`:116`), which filters `Category=E2E` out, so without it a bwrap-less E2E run would skip the
ICU test and pass.

CI runs the E2E smoke against the published NativeAOT binary (`ci.yml:215`, `TSWAP_E2E_BINARY`), so the E2E test sees
the real abort path there; locally the fixture's Debug apphost (JIT) loads no ICU for `--version` without the check
(checked: `LD_DEBUG=libs` lists no `libicu` for `--version`, but does for `installscript`), so locally the test fails
on exit 0 instead. Both are failures of the right test. Break-it-once: remove the check from `Program.cs`:
`WithoutIcu_TswapSaysInstallLibicu` must fail (locally exit 0; on CI's AOT smoke exit 134). Record which you ran.
Also: drop `or ""` from the `APPLOCALICU` pattern: the theory's `APPLOCALICU` `""` row must fail; change the `INVARIANT`
pattern to `is not "1"`: its `"true"` row must fail.

Also measure, once, in the commit message: `tswap --version` of the published binary, ten runs with and without the
check (a shell loop with `time`, no new test): the brief expects at most about 0.5 ms more. Ten runs are noisier than
that: report what you measured; a larger number is not a reason to stop.

## Task 4: docs

- `docs/install.md` Prerequisites, the ICU paragraph (`:41-45`): tswap now says so itself, with the message's package
  lines (Debian 12 `libicu72`, Ubuntu 24.04 `libicu74`, Fedora/RHEL `libicu`, Alpine `icu-libs`); it stops before doing
  anything. tswap needs ICU unless .NET's invariant mode is switched on (`DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1` or
  `true`), which tswap doesn't support: it switches Unicode normalisation off (#463).
- `docs/install.md`, "Installing with installscript" (`:300-312`), after the Linux/macOS block: `sh installTswap.sh`
  works too (where `sh` isn't bash, the script runs itself again with bash; without bash it says so); logged in as root on a machine without
  `sudo` (Proxmox VE, minimal Debian) the system steps run directly and the script says "Installing as root"; the
  per-user parts go wherever `$HOME` points (run as root, the script names that folder in its "Installing as root"
  line): root's home on a root login and under plain `su`, but a caller's home under `sudo -E`, `env_keep`, `su -m` or
  `su -p`, where they would be written root-owned: run the script as yourself instead. Where `sh` isn't bash (Debian, Ubuntu, Alpine), `sh < installTswap.sh`,
  `cat installTswap.sh | sh` and `curl … | sh` are refused: save the script to a file and run that.
- `docs/vault-password-and-agent.md:24-28` and `docs/security-model.md:811-813` describe tswap running in invariant
  mode "as in a musl image without `icu-libs`": after Task 3 such an image stops with the ICU message. Reword both to
  ".NET's invariant mode (`DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1`; without ICU and without that setting tswap stops
  at start and says to install it)", keeping the rest of each passage.
- `docs/vault-password-and-agent.md:141`: the prompt is `tswap vault password (vault in <vault folder>): `; under
  `sudo` the folder shown is the invoking user's.
- `docs/commands.md`: no change (`### installscript` is in the generated block).
- Historical records stay as written: `docs/release-notes/v0.3.0.md:424` and
  `docs/superpowers/plans/2026-11-07-v030-polish.md:286` quote the old `Vault password:` prompt as it was then.
- No 0.3.4 release-notes draft exists (`docs/release-notes/` ends at `v0.3.3.md`): put the entry in your report instead:
  `installscript`'s Linux script runs under `sh` (dash) and as root without `sudo` (#492); the vault password prompt
  says it is tswap's and names the vault folder (#493); without libicu, tswap now says which package to install instead
  of the .NET abort (#463).

## Out of scope

- The macOS install script (its fixture), including its header's file name.
- The new-password prompts (`New vault password: `, `Repeat the vault password: `) and FIDO2 PIN prompts.
- #482's sweep of the other messages (2a's helper is available for it).
- Statically linking ICU (NativeAOT's `StaticICULinking`), refusing invariant mode at start: owner questions below.

## Owner questions

1. Should tswap refuse to run when `DOTNET_SYSTEM_GLOBALIZATION_INVARIANT` is set (with ICU present it runs today with
   normalisation silently off)? This brief leaves that behaviour as it is.
2. Longer term, NativeAOT can link ICU statically (`StaticICULinking`, larger binary, ICU data built in), which would
   remove the dependency rather than explain it. Worth an issue?

## Amendment history

Round 2 (GLM r1, MiMo r1, 2026-12-04). The body above states every rule as it now stands.

- MiMo F1 (accepted, tightening): a piped `sh` left `$0` a shell name and `head` read `./sh`; the guard now refuses any
  shell-name or login-form `$0` before reading a file. New test plants `sh` and `dash` in the cwd; break-it-once 3.
  GLM's "only another copy of this script" reading is the same risk from the other side.
- MiMo F2, GLM minor 11 (accepted): `TSWAP_INSTALL_REEXEC` stops a re-exec loop; new test, break-it-once 4.
- MiMo F3, GLM minor 3 (accepted, controller ruling 1): the module-step cut now stops before the broker-copy block, so
  the test doesn't depend on `/usr/local/libexec/tswap-broker` on the machine.
- MiMo F4, GLM 4 (accepted): the source guard names the string with both quotes, plus a scan sanity check.
- MiMo F5, GLM 2 (accepted): `VaultPasswordChoice.cs:300` (`Resolve`, from `recover` and `slot add`) is in the caller
  table with `store.VaultDir`; the new parameter has no default.
- MiMo F6, GLM 3 (accepted): the ICU test class carries the E2E trait, and the E2E step sets `CI_REQUIRE_BWRAP`.
- MiMo F7 (accepted): two docs passages that describe running without ICU are reworded.
- MiMo F8 (accepted for the docs; optional `chown` to `SUDO_USER` rejected): the `$HOME` behaviour under sudo is
  existing behaviour; changing ownership is out of this brief's scope; the root line prints the folder.
- MiMo F9, GLM minor 12 (accepted): the crefs and the two "first thing" comments are updated.
- MiMo F13, GLM minor 1 (accepted): `Prelude`, `FunctionText`, `Cil` become internal; the new class has its own runner
  with environment and working folder.
- MiMo §2c (rejected: a catch of `EntryPointNotFoundException` that carries on): in the shipped NativeAOT binary a
  rename fails the publish, never a user's run; in JIT the catch would hide the rename from `LoadIcu_FindsTheTestHostsIcu`
  (GLM agrees), and it would be a fail-open.
- GLM 1 (accepted): the clean-up test was vacuous (the plain `rm` succeeded); its file now sits in a 0555 folder so the
  `|| sudo rm` branch runs; `[UnixNonRootFact]` (root's `rm` would succeed).
- GLM 5 (accepted): dash mutations are "not run (no dash)" in the commit message; the controller runs them on CI.
- GLM minor 2 (accepted): every cut run has an `id` shim, so root runners give the same output.
- GLM minor 4, MiMo nit (accepted): the bash version is the test's own bash's major, not `5.`.
- GLM minor 5, MiMo §6.5 (accepted): escapes in the table and in the test source; MiMo's U+2029 and U+180E rows (and
  NEL) added.
- GLM minor 6, MiMo §4 (accepted): `RequireDash()` fails the test under `CI_REQUIRE_DASH=1`; no theory attribute.
- GLM minor 7 (accepted): `ldconfig` probed at `/sbin` and `/usr/sbin` first.
- GLM minor 8 (accepted): the macOS no-guard test is dropped (the fixture test covers it).
- GLM minor 9 (accepted): the measurement is reported, never a stop.
- GLM minor 10 (accepted, tightening): the invariant variable skips the check only for exactly `1` or `true`; other
  values run it. Note for the owner: with `TRUE` (other casing) and no ICU, tswap now refuses where the runtime would
  have run invariant; that is stricter, not looser.
- GLM minor 13 (accepted): the dash test asserts exit 0, stdout and empty stderr, not dash's error wording.
- GLM minor 14 (accepted): `bash --posix -n` over the whole script.
- GLM minor 15 (accepted): expected prompts use `Path.GetFullPath(m.VaultDir)`.
- GLM minor 16, MiMo nit (accepted): `Program.cs:5`'s comment names `installTswap.sh`.
- GLM caveat (accepted): the message says "no usable copy" (an ICU too old to load is not "none").
- MiMo nit `sh -x` (accepted as documented, not changed): the script sets its own options.
- The sudo function stays (controller ruling 3): both reviewers checked every `sudo` call site and found no failure.

Round 3 (MiMo r2, GLM r2 minors, 2026-12-04). Milestone moved to 0.3.4 (owner).

- MiMo 1 (accepted, tightening): an empty `DOTNET_SYSTEM_GLOBALIZATION_APPLOCALICU` runs the check (the runtime treats
  it as unset); new `ShouldRefuse` row. Sub-note (accepted as a documented limitation, fail closed): AppContext
  switches are not read; one comment.
- MiMo 2 (accepted): the shell-name list is extended, and a bare `$0` that is a command on `PATH` is refused before any
  file is read; new test and break-it-once. `BASH_VERSION` exported into dash's environment: accepted limitation (fail
  closed, today's error), recorded in the table; GLM nit 3's `BASH` test is no better (also inheritable).
- MiMo 3 (accepted): the clean-up test logs `rm` and asserts both calls; second break-it-once deletes `|| sudo rm`; the
  test deletes its temp folder.
- MiMo 4 (accepted): the posix-mode syntax test is renamed and states its limit.
- MiMo 5 (accepted): `For` writes `Prompt((ctx.Storage as RecordVaultStore)?.VaultDir)`; `ReadFile` unchanged.
- MiMo 6, GLM nit 4 (accepted): the marker message names the variable.
- GLM 1 (accepted): the `Program.cs` comment avoids the guarded US spelling.
- GLM 2, 4 (accepted): the install.md refused-forms and `$HOME` sentences are corrected.
- GLM 3 (accepted): install.md says tswap needs ICU unless invariant mode is on, which it doesn't support.
- GLM 5 (accepted): "stricter, which is the point" becomes "fail closed, nothing more", pointing at owner question 1.
- GLM 6 (accepted): `TheGuard_IsBeforeTheFirstBashOnlyLine` asserts each index `>= 0`.
- GLM nit 1 (accepted): the bash check moved after the `$0` checks.
- GLM nit 2 (accepted): the refusal message says to use another name.
- GLM nit 5 (accepted): the cut's search string includes the newline.

Round 4 (MiMo r3, GLM r3, 2026-12-04).

- MiMo F1 (checked: the round-3 guard already had `export TSWAP_INSTALL_REEXEC` on the line after the assignment, so the
  loop guard worked; accepted as hardening): one line, `export TSWAP_INSTALL_REEXEC=1`, the body says why, the text test
  pins its place, and break-it-once 5 proves `Dash_BashThatIsNotBash_StopsInsteadOfLooping` (whose `bash` shim runs the
  script again with dash) fails without the export.
- MiMo F2, GLM Important 1 (accepted): the stdin test now loops over every listed name with a `PATH` of only `bash`,
  `head` and `grep`, so the list alone refuses; `TheShellNameList_IsPinned` pins the list's exact contents;
  break-it-once 3 rewritten.
- MiMo F3 (accepted): the fail-closed sentence is qualified, and the residual row (a bare name not on `PATH`, gated by
  the header) is back.
- MiMo F4 (a) accepted: the limitation row is scoped to shells that reject the bash-only lines, zsh noted. (b) not taken:
  the `BASH_VERSINFO` probe can't be measured here (no dash; extracting it was refused), and a parse-time rejection in
  dash would break the guard for every dash user.
- MiMo F5 (accepted): the docs say the root line names the folder (every root-owned-files case runs as root). A
  `$HOME` vs `SUDO_USER` warning stays out of scope.
- MiMo nits (accepted): the header check has its own message; the docs' re-exec parenthetical is scoped to where `sh`
  isn't bash.
- GLM Minor 1 (accepted): the header check prints its own message (incomplete copy: write it again); the other message
  says `bash ./<that file>`, which also works with `.` on `PATH`. New test `Dash_FileWithoutHeader_SaysWriteItAgain`.
- GLM Minor 2 (accepted, checked against util-linux `su(1)`: plain `su` sets `HOME`): "plain `su`" moved to root's side.
- GLM nit 1 (rejected): the body already says `TryGetStringValue`; `TryStringValue` appears nowhere in it.
- GLM nits 2, 3, 4, 5, 6 (accepted): "`$0`'s name"; table rows say `installTswap.sh`, not `file`; `Dash_WithoutBash` runs
  the bare name from the script's folder; every test deletes its temp folders; the `LoadIcu` summary no longer says
  "never aborts".

Round 5 (GLM r4, MiMo r4, 2026-12-05).

- GLM I1 (accepted): a `-sh` argv[0] makes dash a login shell that reads `/etc/profile` and `$HOME/.profile`; the runner
  sets `HOME` to an empty folder and the `-sh` row asserts stderr ends with the message.
- GLM M1 (accepted): the runner clears `BASH_VERSION`, `BASH_ENV`, `ENV`, `TSWAP_INSTALL_REEXEC` and has a 60-second
  hang guard (not a sleep).
- GLM M2, MiMo 3 (accepted): mutations named for the module-step, not-root, without-bash, run-once, posix-mode, source
  guard and ICU skip-rule tests (mutations 2, 6-8; Task 2 and Task 3 rows).
- GLM M3 (accepted): `CI_REQUIRE_DASH: '1'` in release.yml's Test job.
- GLM M4 (accepted): the ICU test checks the hide first, as `package.sh:156` does, and names bwrap's path. Fail, not
  skip, on no `ldconfig` or no ICU file: the test host loads ICU, so either means the probe is broken.
- GLM M5 (accepted): ESC and format-character assertions use `StringComparison.Ordinal`.
- GLM M6 (accepted): `InitTpmPasswordVault` gets an optional folder; `[UnixFact]` is explained.
- GLM M7 (accepted): "globalisation" and "initialise" named as the US spellings to avoid in `.cs` prose.
- GLM M8 (accepted): a remark at `LoadIcuNative` records why the call is safe and which test catches a change.
- GLM nits: `/bin/bash` replaced by an example full path (also MiMo 2); `<this file>` stays a placeholder (the guard
  never echoes `$0`); a builtin's or `-`-leading name is covered by table rows; arguments are now pinned by
  `Dash_RunsTheScriptAgainWithBash` (`with 2 arguments`); the ubuntu-26.04 comment is left (the tests run dash by full path).
- GLM citations (accepted): the macOS line ranges split into its two templates; the agent test is `:198-205`.
- MiMo 1 (ruling: the exact text wins): the table no longer says the message asks for another name; the message says
  `bash ./<that file>`, which works for every refused name.
- MiMo 4 (accepted): historical release notes and plans stay as written; Task 4 says so.
- MiMo 5 (a) accepted as a table row; (b) accepted as tightening: `/dev/stdin`, `/dev/fd/*` and `/proc/*/fd/*` are
  refused, new test and mutation 6. The env-clearing wrapper loop is recorded as a residual.
- MiMo 6 (accepted): the expected stdout is a regex on one line.
- Task 3 break-it-once additions (GLM M2): in the body, after the `Program.cs` mutation.

Round 6 (MiMo r5, 2026-12-05).

- MiMo I1 (accepted, checked at 1d59eab: `InitTpmPasswordVault` writes the vault itself and never runs `init`; folder
  fixed at `:35`): the new optional `vaultFolder` parameter replaces that folder; the fallback no longer mentions `init`.
- MiMo I2 (accepted): "no guard message ever prints `$0`" is now in the body beside the exact text, pinned by
  `TheGuardMessages_NeverPrintTheScriptName` and `Dash_MessagesNeverPrintTheName` (a name holding `$(…)` and ESC),
  mutation 9.
- MiMo M1 (accepted): the order chain pins the `/dev/stdin` arm before `head`; `/dev/./stdin` and a FIFO under an
  ordinary name are an accepted residual row (the piped script itself runs, minus comments).
- MiMo M2 (accepted): only runs that reach the root block need the `id` shim; "unless a row says otherwise" removed.
- MiMo M3 (accepted): the spelling rule names the US words to avoid, not the British ones; the round-5 record line
  above named them the wrong way round.
- MiMo nit (accepted): `Dash_FromDevStdin_IsRefused` names the failing row.
