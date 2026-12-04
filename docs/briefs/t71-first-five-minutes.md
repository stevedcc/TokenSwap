# Brief T71: the first five minutes: `sh install.sh`, root without sudo, a prompt that says whose it is, a missing libicu explained (#492, #493, #463)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.4. Base `origin/main` at 1d59eab; branch `brief/t71`; every citation is at 1d59eab.

Read AGENTS.md and CLAUDE.md first, then: `TswapCore/InstallScript.cs` (the Linux template `:12-100`, its header
`:13-15`, `set -euo pipefail` `:17`, the clean-up trap `:21-35` with its `sudo rm` `:29`, `install_binary` `:37-48`,
the system copy `:57`, `BrokerStep` `:317-367` with `sudo "$SEMODULE"` `:323`, `:332`, the broker copy `:357` and
`sudo "$RESTORECON"` `:359`; the macOS template `:102-194`, which this brief leaves alone); `TswapTests/InstallScriptTests.cs`;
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
  if ! command -v bash >/dev/null 2>&1; then
    echo "This install script needs bash, which isn't installed (or isn't on PATH). Install bash, then run: bash <this file>" >&2
    exit 1
  fi
  if ! head -n 3 -- "$0" 2>/dev/null | grep -q '^# tswap install script'; then
    echo "This install script needs bash, and it wasn't started from its file. Save it to a file, then run: bash <that file>" >&2
    exit 1
  fi
  exec bash "$0" "$@"
fi
```

What `$0` can be, and what happens (fail closed: the guard re-runs only a file that is a tswap install script):

| How it was started | `$0` | Outcome |
|---|---|---|
| `bash file`, `./file` | the file | no re-exec (`BASH_VERSION` set) |
| `sh file` where `sh` is bash (Fedora, macOS) | the file | no re-exec: bash in POSIX mode runs the script |
| `sh file` / `dash file`, bash on PATH | the file | `exec bash file` |
| `sh file`, no bash (busybox ash) | the file | the first message, exit 1 |
| `sh < file`, `cat file \| sh` | the shell's name (`sh`, `dash`) | the second message, exit 1 (unless a tswap install script named `sh` is in the current folder: then that is what runs, which is the same script) |
| `zsh file`, `ksh file` | the file | `exec bash file` |

The guard holds no `sudo`, `BINARY=`, `pgrep` or `kill` (existing tests search the script for those). `exec bash` with
`POSIXLY_CORRECT` set starts bash in POSIX mode; `BASH_VERSION` is then set, so there is no loop.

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
(`MODULES="$(sudo "$SEMODULE" -l)"`, `:323`) and in the `EXIT` trap. It shadows a real `sudo` for root too, which is
right: root needs none. Non-root behaviour is unchanged (`id -u` not `0`, or `id` failing, takes the `sudo` path). The
string comparison `= 0` avoids `-eq`'s error text when `id` prints nothing.

**1c. A dash test attribute.** In `PlatformFacts.cs`, `DashFactAttribute` / `DashTheoryAttribute`: on Linux, run when
`dash` is on `PATH` (resolved by the attribute; expose the path as `DashFactAttribute.DashPath`); skip otherwise with
`Needs dash (Debian's and Ubuntu's /bin/sh), which isn't installed here.`, unless `CI_REQUIRE_DASH=1`: then never skip
(the test fails saying `CI_REQUIRE_DASH=1 but dash is not on PATH`). Off Linux skip with the usual platform reason. In
`ci.yml`'s unit-test step env, add `CI_REQUIRE_DASH: ${{ runner.os == 'Linux' && '1' || '' }}` with a comment: the
Ubuntu runner images (ubuntu-24.04, ubuntu-26.04) ship dash as `/bin/sh`; macOS and Windows runners have none. If a
Linux leg has no dash, stop and report it (don't drop the variable).

**Tests** (new class `InstallScriptShellTests`; reuse `InstallScriptUpgradeTests`' helpers by making `Prelude`,
`Bash` and `BashOut` `internal static`, a visibility change, not an assertion change). The **cut script** for a run is
the generated Linux script up to (not including) the line `echo "==> Installing tswap binary..."`, then
`printf 'reached under bash %s\n' "${BASH_VERSION:-none}"; exit 0`, written to a temp file whose first lines are the
real header. It holds the guard, `set -euo pipefail`, `CLEANUP=()`, the trap, the root block and `install_binary`, and
installs nothing. The shims are scripts in a temp folder put first on `PATH`: no test hook is in the shipped script.

| Test | Shell, `PATH` | Outcome |
|---|---|---|
| `Dash_RunsTheScriptAgainWithBash` (`[DashFact]`) | `dash <cut file>`, normal `PATH` | exit 0, stdout has `reached under bash 5.` (any 5.x) and no `none`, stderr has no `Syntax error` |
| `Dash_WithoutBash_SaysSoAndStops` (`[DashFact]`) | `<DashPath> <cut file>`, `PATH` = an empty temp folder | exit 1, stderr equals the first message plus a newline, stdout empty |
| `Dash_FromStdin_SaysSaveItToAFile` (`[DashFact]`) | `dash` with the cut script on stdin, cwd a fresh temp folder | exit 1, stderr equals the second message plus a newline, stdout empty |
| `Bash_RunsItOnce` (`[UnixFact]`) | `bash <cut file>` | exit 0, stdout is exactly one `reached under bash` line |
| `PosixModeBash_RunsIt` (`[UnixFact]`) | `bash --posix <cut file>` (`sh` on Fedora and macOS) | exit 0, one `reached under bash` line |
| `TheGuard_IsBeforeTheFirstBashOnlyLine` (`[Fact]`) | the generated text | `exec bash "$0" "$@"` comes before `set -euo pipefail` and before `CLEANUP=()`; the script still starts `#!/usr/bin/env bash`; the header line is `# Review this script, then run it with bash: bash <this file>` |
| `TheMacOSScript_HasNoGuardOrRootBlock` (`[Fact]`) | `GetMacOSScript` | contains neither `BASH_VERSION` nor `id -u)" = 0` (it stays the fixture) |
| `AsRoot_InstallBinary_RunsWithoutSudo` (`[UnixFact]`) | `bash -c 'set -euo pipefail' + Prelude + install_binary <src> <temp>/sub/tswap sudo`; shims: `id` (prints `0` for `-u`, else runs the real `id`), `sudo` (appends its arguments to `sudo.log`, exits 97) | exit 0; the target holds the source's bytes, mode 0755; `sudo.log` doesn't exist; stdout has the root line with `$HOME`'s value; no `tswap.new.*` left |
| `NotRoot_InstallBinary_UsesSudo` (`[UnixFact]`) | the same, `id -u` shim prints `1000`, `sudo` shim logs then runs `"$@"` | exit 0, target in place; `sudo.log` has exactly the five lines `mkdir -p …`, `mktemp …`, `cp -f …`, `chmod 0755 …`, `mv -f …`; stdout has no `Installing as root` |
| `AsRoot_TheModuleStep_RunsSemoduleDirectly` (`[UnixFact]`) | Prelude + the generated text from `# sbin_tool NAME` up to `echo "==> Installing tswap skill`, script made with a CIL module; shims `id` (0), `sudo` (logs, exits 97), `semodule` (logs; for `-l` prints `tswap-broker 1.0`), `restorecon` (logs) | exit 0; `semodule.log` has `-l` and then `-i <dir>/tswap-broker.cil`; no `sudo.log` |
| `AsRoot_TheCleanUp_NeedsNoSudo` (`[UnixFact]`) | Prelude, `id` → 0, `sudo` exits 97, then `CLEANUP+=(<a file>)`, `false` | exit not 0; the file is gone; no `sudo.log` |

A full run of the whole script as root can't be tested (it writes `/usr/local/bin`); the pieces above are the script's
own text, cut where existing tests cut it. Break-it-once: (1) delete the guard: `Dash_RunsTheScriptAgainWithBash` must
fail (`Syntax error`), on CI; locally, with no dash, `TheGuard_IsBeforeTheFirstBashOnlyLine` must fail; (2) change
`= 0` to `= 1`: `AsRoot_InstallBinary_RunsWithoutSudo` must fail (exit 97); (3) delete the `head -n 3 -- "$0"` check (its `if` and `fi`):
`Dash_FromStdin_SaysSaveItToAFile` must fail. Say in the commit message which ran locally and which only on CI.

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
| `/a‮b`, `/a b`, `/a\U000E0041b` | `/a?b` each |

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

- `For(CommandContext ctx, Config config)`: `ReadFile` already requires `ctx.Storage is RecordVaultStore store`
  (`:52`); the prompt uses `store.VaultDir`. Change `ReadNonEmpty(IConsole c)` to `ReadNonEmpty(IConsole c, string?
  vaultFolder)`, writing `Prompt(vaultFolder)`.
- `VaultPasswordChoice.AskUnverified(ctx, file)` and `AskExisting(ctx, file, vaultKey)` get a trailing `string?
  vaultFolder` parameter and write `TerminalPasswordProvider.Prompt(vaultFolder)` instead of `:254`'s constant.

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

Unchanged, and say so in the commit message: `AskNew`'s `New vault password: ` and `Repeat the vault password: `
(`VaultPasswordChoice.cs:218`, `:222`, creating a password, out of scope); the export and import passphrase prompts;
the summary lines `Vault password: dropped …` (`GuidedInit.cs:61`) and `Vault password: this slot needs it …`
(`InitCommand.cs:821`, `GuidedInit.cs:463`), which are not prompts.

**New tests.**

| Test | Outcome |
|---|---|
| `Prompt_NamesTswapAndTheFolder` | `Prompt("/v")` = `tswap vault password (vault in /v): `; `Prompt(null)` = `tswap vault password: ` |
| `Prompt_EscapesTheFolder` (theory over 2a's unsafe rows) | the prompt contains no CR, LF, ESC or the other unsafe characters, and equals `tswap vault password (vault in ` + `TerminalSafeLine(folder)` + `): ` |
| `Unlock_PromptNamesTheVaultFolder` (in `TerminalPasswordProviderTests`, the in-process password vault of its first test) | stderr contains exactly `TerminalPasswordProvider.Prompt(<the vault's VaultDir>)`, once |
| `Unlock_InAnotherFolder_PromptNamesIt` (`[UnixFact]`; a vault made with `init --folder <temp>/vault-ESC` where the name holds `\u001b`; if `init` refuses that name, use a plain other folder and say so in the report) | stderr contains `(vault in <the folder with ? for ESC>): ` and no `\u001b` |
| `AgentStart_PromptNamesTheVaultFolder` (`AgentCommandTests`, next to `:691`) | the full prompt with the vault's folder |
| `TheOldPromptText_IsGone` (source guard) | no `.cs` file under `TswapCli/` contains the literal `"Vault password: "` |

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

    /// <summary>True when tswap must stop: Linux, the runtime would load ICU (neither variable below is set), and it can't.</summary>
    public static bool ShouldRefuse(bool isLinux, Func<string, string?> env, Func<bool> loadIcu) =>
        isLinux
        && env("DOTNET_SYSTEM_GLOBALIZATION_INVARIANT") is null
        && env("DOTNET_SYSTEM_GLOBALIZATION_APPLOCALICU") is null
        && !loadIcu();

    /// <summary>The runtime's own ICU probe (pal_icushim.c): 1 when it loaded ICU, 0 otherwise; never aborts.</summary>
    [LibraryImport("libSystem.Globalization.Native", EntryPoint = "GlobalizationNative_LoadICU")]
    private static partial int LoadIcuNative();

    public static bool LoadIcu() => LoadIcuNative() != 0;
}
```

Rules, each for a reason:
- **The very first statement of `Program.cs`**, before `ProcessHardening.HardenCli()` (`:17`): any P/Invoke resolved by
  name, any culture-sensitive or ignore-case string operation before it aborts the process (the evidence above). Between
  the start of `Main` and the check: no string comparison ignoring case, no `ToUpper`/`ToLower`, no formatting, no
  `libc` P/Invoke. `OperatingSystem.IsLinux()` and `Environment.GetEnvironmentVariable` are safe (no culture work).
- **The variables are checked for presence only** (`is null`), never parsed: parsing `true`/`1` ignoring case would
  itself start globalization. When either is set, the runtime decides as it does today (invariant mode, or an app-local
  ICU this check can't see); the check never refuses a configuration the runtime would accept.
  `DOTNET_ICU_VERSION_OVERRIDE` needs no special case: `GlobalizationNative_LoadICU` reads it itself.
- **The message is written as bytes**: `using var stderr = Console.OpenStandardError(); stderr.Write(<UTF-8 of
  MissingText + "\n">); return IcuStartupCheck.ExitCode;`. No `Console.Error` (it worked in the spike, but the stream
  needs no encoding at all), no `CliHost`.
- The message (exact; ASCII, so any terminal encoding shows it):

  ```
  tswap can't start: it needs ICU (libicu, the Unicode library .NET uses), and none is installed here.
  Install it with your package manager, then run tswap again:
    Debian, Ubuntu:  sudo apt install libicuNN   ('apt search ^libicu[0-9]' shows NN: 72 on Debian 12, 74 on Ubuntu 24.04)
    Fedora, RHEL:    sudo dnf install libicu
    Alpine:          apk add icu-libs
  See https://github.com/stevedcc/TokenSwap/blob/main/docs/install.md#prerequisites
  ```

- macOS and Windows never call it (`isLinux` false): macOS's ICU is the system's `libicucore`, Windows' is the OS's.
- Calling `GlobalizationNative_LoadICU` before the runtime does is harmless: the runtime's own call loads the same
  libraries again (the spike's "ICU present" row). It is an internal entry point of the runtime: the unit test below
  pins that it exists in the SDK `global.json` names, so an SDK update that renames it fails the suite, not a user.

**Tests.**

| Test | Outcome |
|---|---|
| `ShouldRefuse` theory | not Linux → false and `loadIcu` not called; `INVARIANT` set (to `"1"`, to `"0"`, to `""`) → false, not called; `APPLOCALICU` set → false, not called; Linux, neither set, `loadIcu` true → false; false → true |
| `LoadIcu_FindsTheTestHostsIcu` (`[LinuxFact]`) | `IcuStartupCheck.LoadIcu()` is true (the test host has ICU; this also pins the entry point; an `EntryPointNotFoundException` fails it) |
| `MissingText_IsAsciiAndNamesThePackages` | every character is printable ASCII or LF; contains `libicu`, `dnf install libicu`, `apt install libicu`, `apk add icu-libs` |
| `WithoutIcu_TswapSaysInstallLibicu` (E2E, `EndToEndTests` or its own class with `TswapBinaryFixture`; Linux; gated like `SandboxBed.CanRun`, so `CI_REQUIRE_BWRAP=1` makes it fail instead of skip) | run the fixture's binary with `--version` under `bwrap --dev-bind / /` plus `--ro-bind /dev/null <f>` for every real file (symlinks resolved, duplicates dropped) that `ldconfig -p` lists for `libicuuc.so.*` and `libicui18n.so.*`; fails with a message if it finds none. Exit 1, stderr equals `MissingText` + `\n`, stdout empty, no `Process terminated` |
| `WithIcu_TswapStartsAsBefore` (same gate) | the same `bwrap` with no binds: `--version` exits 0 (the bwrap run itself is not the cause) |

CI runs the E2E smoke against the published NativeAOT binary (`ci.yml:215`, `TSWAP_E2E_BINARY`), so the E2E test sees
the real abort path there; locally the fixture's Debug apphost (JIT) loads no ICU for `--version` without the check
(checked: `LD_DEBUG=libs` lists no `libicu` for `--version`, but does for `installscript`), so locally the test fails
on exit 0 instead. Both are failures of the right test. Break-it-once: remove the check from `Program.cs`:
`WithoutIcu_TswapSaysInstallLibicu` must fail (locally exit 0; on CI's AOT smoke exit 134). Record which you ran.

Also measure, once, in the commit message: `tswap --version` of the published binary, ten runs with and without the
check (a shell loop with `time`, no new test): the brief expects at most about 0.5 ms more.

## Task 4: docs

- `docs/install.md` Prerequisites, the ICU paragraph (`:41-45`): tswap now says so itself, with the message's package
  lines (Debian 12 `libicu72`, Ubuntu 24.04 `libicu74`, Fedora/RHEL `libicu`, Alpine `icu-libs`); it stops before doing
  anything; tswap doesn't run without ICU (invariant mode would switch Unicode normalisation off, #463), and setting
  `DOTNET_SYSTEM_GLOBALIZATION_INVARIANT` is not supported.
- `docs/install.md`, "Installing with installscript" (`:300-312`), after the Linux/macOS block: `sh installTswap.sh`
  works too (the script runs itself again with bash; without bash it says so); logged in as root on a machine without
  `sudo` (Proxmox VE, minimal Debian) the system steps run directly and the script says "Installing as root", and the
  per-user parts go to root's home.
- `docs/vault-password-and-agent.md:141`: the prompt is `tswap vault password (vault in <vault folder>): `; under
  `sudo` the folder shown is the invoking user's.
- `docs/commands.md`: no change (`### installscript` is in the generated block).
- No 0.4 release-notes draft exists (`docs/release-notes/` ends at `v0.3.3.md`): put the entry in your report instead:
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

(none yet)
