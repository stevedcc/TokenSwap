# Brief T67: follow-ups for 0.3.3: culture-free command words, MSYS2 by import table, bash.exe in broker templates, init's checklist, an ASCII Windows install script, lazy ValueKinds (#464, #426, #445, #460, #465, #443)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.3.3. Base: `origin/main` at a4ddda0 (this brief's branch, `brief/t67`, starts there). Every citation is at
a4ddda0 unless it says otherwise; Task 6's are on `origin/brief/t60` at 6b1e9cd (T60, not merged). Read AGENTS.md and
CLAUDE.md first, then the six issues with their comments (`gh issue view <n> -R stevedcc/TokenSwap --comments`), and:
`TswapCli/CommandRegistry.cs` (`:52-87`); `TswapCore/MsysTarget.cs` (`Probe` `:14-27`, `IsMsys2` `:80-98`);
`TswapCli/Commands/RunCommand.cs:288-306`; `TswapCore/Validation.cs` (`BashLauncherRefusal` to `BashRule`, `:824-948`);
`TswapCore/Broker/Templates/BrokerTemplatePolicy.cs:220-266`; `TswapCli/Commands/InitCommand.cs:513-566`;
`TswapCore/InstallScript.cs` (all); the tests `MsysTargetTests`, `RunMsysTargetTests` (the fixture), `BashLauncherRefusalTests`
(`ProbeFor`, the rows), `BrokerTemplateConfigTests` (`Refused`, `:240-268`), `InitRecoveryKeyOutTests`
(`RecoveryKeyOut_KeyOnlyInTheFile`), `InstallScriptTests`, `InstallScriptUpgradeTests` (`Bash`, `ThePowerShellScript_Parses`),
`BrokerLockedTests.BrokerTimes_AreTheSameInEveryCulture`; `docs/scripts.md:44-68`, `docs/install.md:300-330`. For Task
6: `TswapCore/Keyring/RecordWrites.cs` (`Next`, `NewVersion`) and `TswapCore/RecordVaultStore.cs` (`CommitWrites`'s
metadata path) as they stand on `origin/main` after T60 merges, and `RecordWritesTests`.

One commit per task, test first, a break-it-once check per key test (name in the commit message which line you
changed and which test failed), `./runtests.sh --unit` after each task, the full `./runtests.sh` at the end. No
hardware suites, `ykman`, `sudo`, real YubiKeys or `~/.config/tswap`. Commits end with
`Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`, explicit-path commits, no push or rebase; the only merge is
the one Task 6 names. Stop and report when the brief can't be built as written. **No existing test's assertion
changes, except one the issue itself sanctions:** `InstallScriptTests.GetPowerShellScript_EmbedsBinaryPath` (Task 5;
#465 asks for a script with no embedded path) is replaced. Call sites in tests change where a signature changes, with
no assertion touched, and each is named in its task (Tasks 2, 5, 6). If any other existing test fails on an assertion,
stop and list it. No message and no custom test failure text contains a secret value.

**Test first, every task:** for each test below, write the test, run it and quote the failure, then write the code.
Where a test pins behaviour that already holds (named in its task), it passes as soon as it is written; then its
break-it-once mutation is the evidence: quote the failure under the mutation instead. Where a task changes only
comments or docs, show the grep that proves the result.

**One task per issue; each commit closes its issue** (`Closes #n`). Tasks 1 to 5 are independent: any order; the
suggested order is 1, 2, 3, 4, 5. **Task 6 is last and waits for T60** (below). Task 7 is a stub: don't build it.

## File ownership and order

No file is shared between two tasks of this brief. Files other briefs also edit:

| File | Task | Lines here | The other brief |
|---|---|---|---|
| `TswapCli/Commands/RunCommand.cs` | 2 | `:296` (one call) | T60 edits `:138-145` (the `CommandValues` initialiser); a text merge |
| `TswapCli/Commands/InitCommand.cs` | 4 | `:557-565` | T61 (brief only so far) will edit `:496-510` (`init --vault-dir`'s config); a text merge |
| `TswapCore/Keyring/RecordWrites.cs`, `TswapCore/RecordVaultStore.cs`, `TswapTests/RecordWritesTests.cs` | 6 | see Task 6 | T60 changes all three (on `origin/brief/t60`); T61 will change the first two after T60 |

Task 2 edits one line of `TswapCore/Validation.cs` (`:947`); no open brief edits that file now (T60's branch doesn't
touch it). **Task 6** starts only after T60 is on `origin/main`: then `git fetch origin && git merge origin/main` into
`brief/t67` (a merge, AGENTS.md; stop and report on a conflict), and build Task 6 on what T60 merged. If Tasks 1 to 5
are done and T60 hasn't merged, stop and report; don't build Task 6 on `origin/brief/t60`. If T61 is running on
`RecordWrites.cs` or `RecordVaultStore.cs` at that point, stop and ask which goes first.

## Checked at a4ddda0: what is wrong

| Issue | Evidence |
|---|---|
| #464 | `CommandRegistry.cs:65` (`PrintsSecretValues`) and `:77` (`Dispatch`) lower-case the command word with `ToLower()`, the current culture. Under `tr-TR`, `"INIT".ToLower()` is `"ınıt"` (the issue, checked on .NET 11.0.100), so `Dispatch` throws `Unknown command: ınıt` (`:81-82`). `VersionCommand.IsBareRequest` (`VersionCommand.cs:64-65`) already uses `ToLowerInvariant`, so a bare `tswap VERSION` works and `tswap VERSION --help` doesn't. The project sets no `InvariantGlobalization` (no `.csproj` or `.props` names it). |
| #426 | `MsysTarget.IsMsys2` (`MsysTarget.cs:86-98`) returns true for any file with `msys-2.0.dll` in its folder (`:91`). MSYS2's own packages ship native programs there (checked 2026-12-01 with `objdump -p` on the packages from repo.msys2.org): `winpty-0.4.3-3`'s `usr/bin/winpty-agent.exe` and `winpty-debugserver.exe` import only ADVAPI32, KERNEL32, msvcrt (and SHELL32, USER32), while its `winpty.exe` imports `msys-2.0.dll`; `msys2-runtime-3.6.12-1`'s `usr/bin/strace.exe`, `ldh.exe`, `cygwin-console-helper.exe` and `cygcheck.exe` import no `msys-2.0.dll` either, while every one of `coreutils-9.0-1`'s 107 programs, `bash-5.3.20-3`'s `bash.exe` and the runtime's `ps.exe` do. `run` then quotes for MSYS2 (`RunCommand.cs:295-305`), and the C runtime of such a program decodes `"a\\b"` as `a\\b`: a backslash arrives doubled. The same test lets `Validation.BashRule` (`Validation.cs:947`) accept a copy of WSL's `bash.exe` with a `msys-2.0.dll` planted beside it, a limit `docs/security-model.md:186` declares ("So does a copy named `bash.exe` with a `msys-2.0.dll` planted beside it, which passes the MSYS2 test"). `docs/scripts.md:65-68` declares the #426 limit. |
| #445 | `BrokerTemplatePolicy.Validate` runs `Validation.GetBlockedInvocation` on a template's argv (`BrokerTemplatePolicy.cs:265`) and nothing else of `run`'s argv checks; T64's `Validation.BashLauncherRefusal` (`Validation.cs:840-841`) is called only by `run` (`RunCommand.cs:97`, `:264`, `:269`). So a template `["/mnt/c/Windows/System32/bash.exe", "./deploy.sh", "{arg}"]` loads, and under WSL2 interop that program is WSL's launcher, which runs its command line through `/bin/bash -c`. |
| #460 | `InitCommand.PrintRecoveryKeyBackupWarning` ends with "Backup locations required:" and four boxes, the last "Git repository" (`InitCommand.cs:561-565`). The `--recovery-key-out` path prints the same list after its own "Move it offline now (a password manager, a printed copy)" (`:559-560`). Every caller goes through this method (`InitCommand.cs:384`, `:451`, `:777`, `GuidedInit.cs:467`, `RecordMigration.cs:184`). No test pins the list (`grep -rn "Backup locations\|Git repository" TswapTests` prints nothing); `InitRecoveryKeyOutTests.cs:130` pins `Move it offline now`. |
| #465 | `InstallScript.PowerShellTemplate` (`InstallScript.cs:202-254`) holds an em dash (`:203`, `:221`) and `✅` (`:253`), and `$Binary = "TSWAP_BINARY_PATH_PLACEHOLDER"` (`:209`) is filled with the running binary's path (`:397-398`, from `Environment.ProcessPath`, `InstallScriptCommand.cs:15`). Its header says `pwsh installTswap.ps1` (`:204`). Also: the path sits in a double-quoted PowerShell string, which expands `$name` and `$(...)`, and `Copy-Item -Force $Binary` (`:224`) takes it as a wildcard pattern (`[`, `]`). The Linux and macOS scripts embed the path too, as `BINARY="<path>"` (`:19`, `:158`, filled at `:262`, `:389`): a bash double-quoted string, so a folder named `a$(cmd)` runs `cmd` when the script runs (checked: `BINARY="/tmp/a$(echo INJECTED >&2)/tswap"` prints `INJECTED` under bash 5). |
| #443 | `RecordVaultStore.cs:882` evaluates `ValueKinds.Classify(v.Value)` (a UTF-8 decode of the plaintext into a new string, `ValueKinds.cs:46`) before `RecordWrites.Next` decides whether there is a new version; a same-value write never uses it. On `origin/brief/t60` at 6b1e9cd: `RecordVaultStore.cs:982-985`, `RecordWrites.cs:29-42` (`newKind` is used only at `:41-42`, in the new-version branch). The other two `Classify` calls (`RecordVaultStore.cs:1570`, `:1646` here; `:1840`, `:1959` on T60) are already inside new-version code. |

## Task 1 (#464): command words lower-cased culture-free

**Design.** In `CommandRegistry`, one private helper used at both sites:

```csharp
/// <summary>Issue #464: a command word as the registry matches it, lower-cased culture-free (as
/// <see cref="VersionCommand.IsBareRequest"/> does): under tr-TR, ToLower() turns INIT into "\u0131n\u0131t" (dotless i).</summary>
private static string CommandWord(string word) => word.ToLowerInvariant();
```

`:65` becomes `var name = CommandWord(first);`, `:77` `var name = CommandWord(args[0]);`. In `PrintsSecretValues`'
summary (`:56-57`) "the name lowercased" becomes "the name lower-cased culture-free (#464)". Nothing else changes; the
`Unknown command: {name}` text keeps the lower-cased word.

**Tests** (`CommandTests`, beside `UnknownCommand_Fails`):

| Test | Setup | Outcome |
|---|---|---|
| `UpperCaseCommandWord_ResolvesInATurkishCulture(string word)`, `[Theory]` rows `INIT`, `VERSION`, `LIST`, `MIGRATE`, `INGEST` | `CultureInfo.CurrentCulture = new CultureInfo("tr-TR")`, restored in `finally` (as `BrokerTimes_AreTheSameInEveryCulture` does); `RunTswap(word, "--help")` and `RunTswap(word.ToLowerInvariant(), "--help")` | both exit 0; the two stdouts are equal and not empty; both stderrs are empty |

Each row has an `I` and prints only help (`AsksForHelp`, no vault is touched). A plain `[Theory]`, like the precedent:
the suites run with ICU. Under `DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1` the culture can't be created and the test
fails loudly; it never passes there by accident.

Break it once: `CommandWord` returns `word.ToLower()`. Every row must fail (`Unknown command: ınıt` on stderr).

`PrintsSecretValues` gets no test of its own: only `get` and `apply` print values (`SecretValueOutputTests.OnlyGetAndApplyPrintSecretValues`),
neither holds an `I`, so no input tells the two casings apart there; the shared helper is what keeps the two sites alike.

Platforms: the same on all three. Release note: "`tswap INIT` and other upper-case command words now work under a
Turkish or Azerbaijani locale (#464)."

## Task 2 (#426): an MSYS2 program is one that loads msys-2.0.dll

### The program that decides (parser-first)

MSYS2 quoting matters only when the child parses its command line by MSYS2's rules (`build_argv` in msys2-runtime's
`dcrt0.cc`, which T55 read). That code runs in a process whose startup is the runtime's: an MSYS2 (Cygwin-derived)
program's `crt0` calls into `msys-2.0.dll` at start, so the executable **imports `msys-2.0.dll` in its PE import table**.
A native program beside the DLL (MinGW or MSVC, `msvcrt.dll`) parses its command line with its C runtime whatever lies
in its folder. The evidence table above shows both kinds in real packages; no MSYS2 program seen lacks the import.

The PE format (Microsoft, "PE Format": the MS-DOS stub's `e_lfanew` at `0x3C`, `PE\0\0`, the COFF header, the
optional header (PE32 `0x10B` or PE32+ `0x20B`) and its data directories, entry 1 the import table; section headers
map an RVA to file bytes). The import directory table is a run of 20-byte entries (Import Lookup Table RVA, time
stamp, forwarder chain, **Name RVA at offset 12**, Import Address Table RVA) ended by an all-zero entry; each Name is
an ASCII string ended by a NUL. Windows compares module names case-insensitively. What a file can hold beyond one
clean list, and the rule for each (an unreadable case is "not MSYS2"):

| The file holds | Verdict |
|---|---|
| an entry named `msys-2.0.dll` in any ASCII letter case, before the end of the table | imports it |
| that name only after the all-zero entry, or after an entry whose Name RVA is 0 | doesn't (the table ends at the first entry with Name RVA 0) |
| a near spelling: `msys-2.0.dll.`, `msys-2.0.dll ` (trailing dot or space), `msys-2.0`, `xmsys-2.0.dll`, `msys-2.0.dllx`, a path (`C:\x\msys-2.0.dll`), a non-ASCII letter | doesn't (exact name only) |
| the name only in the delay-load import table (directory entry 13) | doesn't: a delay-loaded DLL is not the startup runtime |
| no import table, a COFF object, not a PE, a truncated file, a Name RVA outside every section, a name with no NUL inside its section, more than 1024 entries | doesn't |
| a file that can't be opened or read | doesn't |

"Doesn't" is the fail-closed side for both callers: `run` then uses the C runtime's quoting, as before T55 (amendment
11 of T55 accepted that for MSYS2 programs `IsMsys2` misses), and `BashRule` refuses a `bash` that isn't recognised.

### Design

- **New `TswapCore/PeImports.cs`**, `internal static class PeImports`, built on
  `System.Reflection.PortableExecutable.PEReader` (in the shared framework, trim-safe; an established parser, not our
  own header code):
  - `internal static IReadOnlyList<string>? ImportedNames(Stream image)`: `new PEReader(image, PEStreamOptions.LeaveOpen)`;
    null when `PEHeaders.PEHeader` is null; an empty list when `ImportTableDirectory.RelativeVirtualAddress` is 0;
    otherwise read entries from `GetSectionData(rva).GetReader()`, 20 bytes each, until an entry whose Name RVA is 0
    (the all-zero entry included); for each, the name from `GetSectionData(nameRva)`: its bytes up to the first NUL,
    each kept as one Latin-1 char. Null when a block is empty (the RVA maps to no section), when fewer than 20 bytes are
    left for an entry, when a name has no NUL in its block, or after 1024 entries without the end.
  - `internal static bool ImportsMsys2(Stream image)`: `ImportedNames(image)` holds a name equal to `msys-2.0.dll` by
    `string.Equals(..., StringComparison.OrdinalIgnoreCase)` (exact: after the Latin-1 read every char is at most
    U+00FF, and `OrdinalIgnoreCase` folds none above U+007F to an ASCII letter).
    Catches `BadImageFormatException` only (PEReader's and BlobReader's error for bad data) and returns false.
  - `public static bool ImportsMsys2(string path)`: opens `new FileStream(path, FileMode.Open, FileAccess.Read,
    FileShare.ReadWrite | FileShare.Delete)` and calls the stream form; `IOException` and `UnauthorizedAccessException`
    give false. No other catch.
- **`MsysTarget.Probe`** gets one member after its positional ones:
  `public Func<string, bool> ImportsMsys2 { get; init; } = PeImports.ImportsMsys2;` with a summary: "Brief T67 (#426):
  whether a file's PE import table names msys-2.0.dll (<see cref="PeImports"/>)."
- **`MsysTarget.IsMsys2(string path, Probe probe)`** replaces `IsMsys2(string path, Func<string, bool> fileExists)`:
  the first shape becomes `probe.FileExists(Join(folder, "msys-2.0.dll")) && probe.ImportsMsys2(file)`; the launcher
  shape (`bin\bash.exe`/`bin\sh.exe` with `..\usr\bin\msys-2.0.dll`) is unchanged and reads no imports (Git's launcher
  is native and passes its command line on verbatim). Summary: "...`msys-2.0.dll` lies beside it **and its import
  table names that DLL** (brief T67, #426: native programs ship there too, such as `winpty-agent.exe` and
  `cygcheck.exe`), or it is Git for Windows' launcher...".
- Callers: `RunCommand.cs:296` and `Validation.cs:947` pass `probe` instead of `probe.FileExists`.
- **Test call sites** (no assertion changes): `MsysTargetTests.cs:66` and `EndToEndTests.cs:2236` pass `probe`;
  `MsysTargetTests.cs:109`, `:111`, `:112` pass `MsysTarget.Probe.ForThisProcess()!`. `MsysTargetTests.FakeProbe`
  (`:22-33`) gets a third parameter `IEnumerable<string>? native = null` and sets `ImportsMsys2 = path =>
  !nativeSet.Contains(path)` (a case-ignoring set): every existing fake file counts as importing the DLL, so every
  existing row keeps its outcome. `BashLauncherRefusalTests.Win32Probe` (`with`) keeps it.

### Tests

Test support: `TswapTests/PeImage.cs`, a builder of minimal PE images in memory (PE32 or PE32+, one section holding an
import directory and the names), with knobs for the rows below. Before using it, check one built image of each kind
with `objdump -p` once and quote the `DLL Name` lines in the commit message.

`PeImportsTests` (new):

| Test | Input | Outcome |
|---|---|---|
| `ImportsMsys2_ReadsTheImportTable(...)`, theory | built images: PE32+ `[msys-2.0.dll, KERNEL32.dll]`; PE32 `[KERNEL32.dll, msys-2.0.dll]`; PE32+ `[MSYS-2.0.DLL]` | true |
| same theory | PE32+ `[ADVAPI32.dll, KERNEL32.dll, msvcrt.dll, SHELL32.dll, USER32.dll]` (winpty-agent's list); `[KERNEL32.dll, msvcrt.dll]` (ldh's); no import directory; `msys-2.0.dll.`; `msys-2.0.dll ` ; `msys-2.0`; `xmsys-2.0.dll`; `msys-2.0.dllx`; `C:\x\msys-2.0.dll`; `msys-2.0.dlI` (capital i) | false |
| same theory | `[KERNEL32.dll]`, then the all-zero entry, then an entry naming `msys-2.0.dll`; an entry with Name RVA 0 (other fields non-zero) before `msys-2.0.dll`; `msys-2.0.dll`'s Name RVA outside the section; the last name with no NUL before the section's end; 1100 entries with `msys-2.0.dll` last | false |
| `ImportsMsys2_NotAPe_IsFalse(byte[])` | empty; `MZ` alone; 512 bytes of `0x7F 'E' 'L' 'F'` then zeros; the text `#!/bin/sh` | false |
| `ImportsMsys2_EveryTruncation_NeverThrows` | the first true image cut at every length from 0 to its length − 1 | no exception; false for every length below the offset just past `msys-2.0.dll`'s NUL |
| `ImportedNames_OfARealAssembly` | `typeof(MsysTarget).Assembly.Location` (a PE32 IL image; `objdump -p` on it shows one `DLL Name: mscoree.dll`) | `["mscoree.dll"]`; `ImportsMsys2` false |
| `ImportsMsys2_AMissingFile_IsFalse` | a path in a fresh temp folder that doesn't exist | false |

`MsysTargetTests`, new rows in `Rows` (a sixth column `string[] native`, empty for the existing rows):

| Program | Extra files | Native | Resolve | IsMsys2 |
|---|---|---|---|---|
| `C:\Program Files\Git\usr\bin\winpty-agent.exe` | that file | that file | that path | false |
| `C:\msys64\usr\bin\cygcheck.exe` | that file | that file | that path | false |
| `C:\msys64\usr\bin\bash.exe` | none | `C:\msys64\usr\bin\bash.exe` | that path | false |
| `bash` | none | `C:\Program Files\Git\bin\bash.exe` | `C:\Program Files\Git\bin\bash.exe` | true (the launcher shape reads no imports) |

`IsMsys2_OnTheRealMachine_…` (existing, `[WindowsFact]`): after its assertions, add: for each of `winpty-agent.exe`,
`cygwin-console-helper.exe`, `cygcheck.exe`, `strace.exe`, `ldh.exe` that exists in Git's `usr\bin`,
`Assert.False(MsysTarget.IsMsys2(path, probe), path)`, and write the checked names to the test output. Its existing
`usr\bin\bash.exe` assertion now reads the real import table; if it fails, stop and report.

`RunMsysTargetTests`, new:

| Test | Setup | Outcome |
|---|---|---|
| `ANativeProgramBesideMsys2Dll_StartsAsBefore` | `FakeProbe([agent], native: [agent])`, `agent` = `C:\Program Files\Git\usr\bin\winpty-agent.exe`; `pw` = `a\b"c`; `run <agent> {{pw}}` on Windows | exit 0; one start; argv `[agent, "a\\b\"c"]`; `WindowsArguments` null |

`BashLauncherRefusalTests`: a probe `"PlantedDll"` => `FakeProbe([@"C:\work\sub\bash.exe", @"C:\work\sub\msys-2.0.dll"],
native: [@"C:\work\sub\bash.exe"])` and rows `Add(Script(@"C:\work\sub\bash.exe"), true, "PlantedDll", "bash")`
(refused, the Windows reason) and `Add(Script(@"C:\work\sub\bash.exe"), true, "SubMsys", null)` (allowed: the contrast).

Break it once (each in the commit message):
- `IsMsys2`: drop `&& probe.ImportsMsys2(file)`. The new `MsysTargetTests` rows 1-3, `ANativeProgramBesideMsys2Dll_…`
  and the `PlantedDll` row must fail.
- `ImportedNames`: don't stop at Name RVA 0 (read to the all-zero entry). The Name-RVA-0 row must fail.
- `ImportsMsys2(Stream)`: compare with `StartsWith` instead of `Equals`. The `msys-2.0.dllx` and `msys-2.0.dll.` rows
  must fail.
- Remove the 1024 cap (read until the section ends). The 1100-entry row must fail.

### Docs

- `docs/scripts.md:65-68`: replace "A limit, until [#426]... pass the value with `--env` to such a program." with: "A
  program beside `msys-2.0.dll` counts as MSYS2 only when it loads that DLL (its PE import table names `msys-2.0.dll`):
  native programs shipped there, such as `winpty-agent.exe`, `strace.exe` or `cygcheck.exe`, get the C runtime's
  quoting and their value exactly ([#426](https://github.com/stevedcc/TokenSwap/issues/426))."
- `docs/security-model.md:186`: replace "So does a copy named `bash.exe` with a `msys-2.0.dll` planted beside it, which
  passes the MSYS2 test." with "A copy named `bash.exe` with a `msys-2.0.dll` planted beside it is refused (#426: the
  program must import that DLL), but one placed as `bin\bash.exe` in a folder whose `usr\bin` holds `msys-2.0.dll`,
  the shape of Git's launcher, still passes."

Platforms: the behaviour is Windows-only (`MsysProbe` is null elsewhere); `PeImports` and every test but the
`[WindowsFact]` run on all three OSes. NativeAOT: run `./runtests.sh --unit` (it includes `AotWarningTests`) and, in
the report, the Release `linux-x64` binary's size before and after this task (`ls -l` of the published `tswap`).

Release note: "On Windows, `run` quotes for MSYS2 only a program that loads `msys-2.0.dll`, not every program in its
folder: native programs shipped there (`winpty-agent.exe`, `cygcheck.exe`, `strace.exe`) now get a value with a
backslash exactly. A copy of WSL's `bash.exe` with a `msys-2.0.dll` planted beside it is now refused (#426)."

## Task 3 (#445): the broker refuses WSL's bash.exe launcher in a template

### The program that decides (parser-first)

As T64 read it (microsoft/WSL 65719878ad3c, `WslClient.cpp` `BashMain`): `bash.exe` runs its whole command line as
`/bin/bash -c`, so a value is parsed again. Under WSL2 a Linux process starts a Windows `.exe` through interop
(binfmt_misc hands it to `/init`), and Windows resolves the name as T64's off-Windows rule reads it
(`Validation.NameBashWord`: case ignored, trailing dots and spaces dropped, a stream suffix cut, quotes refused). A
broker template's argv goes to `execve` inside bwrap as written, so the rule applies to it word for word. The broker
is Linux only (templates need bwrap), so the off-Windows rule is the only one.

### Design

`BrokerTemplatePolicy.cs:265` becomes, as `run` checks its argv (`RunCommand.cs:264`):

```csharp
// Inline interpreter code and blocked commands (#105), and (brief T67, #445) WSL's bash.exe launcher by run's
// off-Windows rule, placeholders left in place.
if ((Validation.GetBlockedInvocation(t.Argv) ?? Validation.BashLauncherRefusal(t.Argv, windows: false, probe: null)) is { } blocked)
    throw Ex($"argv is refused as inline code or a blocked command (#105): {blocked.Reason}");
```

The message is today's, with `run`'s reason after it (the issue: "the same reason"). That walk also refuses, as in
`run` off Windows: a `bash.exe` behind a wrapper, in `wsl -e`'s or `wslg --shell-type none`'s command, and a wrapper,
`wsl` or `wslg` word padded with quotes, white space, a trailing `.`, `\` or `/`, or a stream suffix.

What a template's argv can hold beyond its literals: an `{arg}` placeholder at a program position behind a wrapper
(`["/usr/bin/timeout", "5", "{prog}", ...]`) is checked as the literal text `{prog}`, before any caller fills it, as
`GetBlockedInvocation` does today: not refused by this task (Out of scope).

### Tests (`BrokerTemplateConfigTests`, `[LinuxTheory("templates are Linux only (bwrap)")]`, `args: WslArg`)

| # | argv | Outcome |
|---|---|---|
| 1 | `["/usr/bin/bash.exe", "./deploy.sh", "{arg}"]` | refused; the message contains `'bash.exe' is a Windows program` |
| 2 | `["/mnt/c/Windows/System32/bash.exe", "./deploy.sh", "{arg}"]` | the same |
| 3 | `["/mnt/c/Windows/System32/BASH.EXE", "./deploy.sh", "{arg}"]` | the same |
| 4 | `["/usr/bin/bash.exe.", "./deploy.sh", "{arg}"]` | the same |
| 5 | `["/usr/bin/timeout", "5", "/mnt/c/Windows/System32/bash.exe", "./deploy.sh", "{arg}"]` | the same |
| 6 | `["/usr/bin/wsl", "-e", "bash.exe", "./deploy.sh", "{arg}"]` | refused; contains `'wsl' runs 'bash.exe'` |
| 7 | `["/usr/bin/sudo.", "./deploy.sh", "{arg}"]` | refused; contains `'sudo' written with quote characters` |

`ALinuxBashArgv_Loads` (`[LinuxFact]`): `["/usr/bin/bash", "./deploy.sh", "{arg}"]` loads, `Program` is `/usr/bin/bash`
(passes before and after: pinned). `AWslArgvWithExec_Loads` (existing) must still pass.

Break it once: drop `?? Validation.BashLauncherRefusal(...)`. Rows 1-7 must fail (the template loads).

Docs: `docs/broker-threat-model.md:529-531`, after "write `wsl -e ./deploy.sh {arg}`.": "It refuses a `bash.exe` at a
program position too (argv[0], a wrapper's command, `wsl -e`'s command): under WSL2 that is WSL's launcher, reached
through interop, which runs its command line through `/bin/bash -c` (#445)." `docs/BROKER.md:723`, a bullet after it:
"- `bash.exe` at a program position (argv[0] or a wrapper's command) is refused: under WSL2 it is WSL's launcher, which
parses its command line again (#445)."

Platforms: Linux (the broker's only platform); the check is pure, the tests are `[LinuxTheory]` as the file's others.
Release note: "The broker refuses at load a template whose program, or a wrapper's command, is `bash.exe`: under WSL2
that is WSL's launcher, which parses its command line again, as `run` already refuses (#445)."

## Task 4 (#460): init's recovery-key checklist, one safe copy, no Git

**Design.** `InitCommand.cs:559-565` become (the `keyFile is null` branch above them unchanged):

```csharp
        else
            c.Out.WriteLine($"\nRecovery private key written to {keyFile} (readable by you only). Move it offline now, " +
                            "to one of the places below, and delete it here: tswap keeps no copy.");
        c.Out.WriteLine("\nKeep it somewhere safe and offline, for example:");
        c.Out.WriteLine("  [ ] a password manager (Bitwarden, 1Password)");
        c.Out.WriteLine("  [ ] a printed copy in a home safe");
        c.Out.WriteLine("  [ ] a second printed copy, kept off-site");
        c.Out.WriteLine("Not in a Git repository or as a plain file in a synced folder: copies there");
        c.Out.WriteLine("spread to clones, mirrors and backups that you can't track or erase.");
```

One list for both paths (the terminal path that prints the key, and `--recovery-key-out`), as today; the
`--recovery-key-out` sentence now points at it instead of naming its own places. The `--no-recovery` branch is
unchanged.

**Tests.** The expected block, written out in the test (not taken from production code):

```
\nKeep it somewhere safe and offline, for example:\n  [ ] a password manager (Bitwarden, 1Password)\n  [ ] a printed copy in a home safe\n  [ ] a second printed copy, kept off-site\nNot in a Git repository or as a plain file in a synced folder: copies there\nspread to clones, mirrors and backups that you can't track or erase.\n
```

| Test (file) | Setup | Outcome |
|---|---|---|
| `Checklist_KeyPrinted_EndsWithTheList` (new `TswapTests/RecoveryKeyChecklistTests.cs`) | `InitCommand.PrintRecoveryKeyBackupWarning(console, "tswap", new byte[32], "X")` with a `FakeConsole("")` | stdout ends with the block; stdout contains neither `required` nor `[ ] Git` |
| `Checklist_KeyInAFile_SameList_PointsAtIt` (same file) | the same with `keyFile: "/x/recovery-key"` | stdout ends with the block; contains `Recovery private key written to /x/recovery-key (readable by you only). Move it offline now, to one of the places below, and delete it here: tswap keeps no copy.` |
| `RecoveryKeyOut_PrintsTheChecklist` (`InitRecoveryKeyOutTests`, as `RecoveryKeyOut_KeyOnlyInTheFile`) | `init --tpm --no-password --recovery-key-out <file>`, stdout redirected | exit 0; stdout contains the block |

`InitRecoveryKeyOutTests.cs:130` (`Move it offline now`) still holds unchanged.

Break it once: put `c.Out.WriteLine("  [ ] Git repository");` back after the third box. All three tests must fail.
Restore the old `--recovery-key-out` sentence: `Checklist_KeyInAFile_…` must fail.

Platforms: the same text on all three. Release note: "init's recovery-key checklist no longer suggests a Git
repository, says not to keep the key there or as a plain file in a synced folder, and asks for one safe offline copy
rather than every place on the list (#460)."

## Task 5 (#465): the Windows install script, ASCII and with no embedded path

### The programs that read the script (parser-first)

- **The file's bytes.** `tswap installscript > installTswap.ps1`: PowerShell decodes tswap's stdout with
  `[Console]::OutputEncoding` (an OEM code page, or UTF-8), then `>` (`Out-File`) writes UTF-16LE with a BOM in Windows
  PowerShell 5.1 and UTF-8 without a BOM in PowerShell 7. 5.1 reads a `.ps1` by its BOM, or without one in the ANSI
  code page; 7 by its BOM, or as UTF-8. Characters `0x20`-`0x7E`, CR and LF are the same in every Windows ANSI and OEM
  code page, UTF-8 and UTF-16, so an ASCII-only file survives every route, including a script written by one shell and
  run by the other. Anything else doesn't.
- **The strings.** In PowerShell a double-quoted string expands `$name`, `$(...)` and backtick escapes; a
  single-quoted string is literal (`''` is a quote). `Copy-Item -Path` takes `[`, `]`, `*`, `?` as wildcards;
  `-LiteralPath` doesn't. `$PSScriptRoot` (PowerShell 3.0 and later) is the folder of the running script file, and empty
  when the code isn't run from a file.
- **Bash** (`installTswap.sh`, Linux and macOS): `>` passes tswap's bytes through unchanged and bash reads bytes, so the
  encoding problem doesn't arise there. In a double-quoted bash string `$`, `` ` ``, `\` and `"` are special (and `!`
  when history expansion is on, which it isn't in `bash installTswap.sh`); in single quotes every character is literal
  and a `'` can't occur, so it is written `'\''` (bash manual, "Quoting").

So: Windows gets an ASCII-only script that embeds no path and finds `tswap.exe` beside itself when it runs. Linux and
macOS keep the embedded path, which is what lets `tswap installscript` run from a tswap on `PATH` (and the bytes pass
unchanged there), but the path is now quoted for bash: **"no embedded path" doesn't apply there; literal quoting
does.** The bash templates' em dash and `✅` stay (bytes, no transcoding).

### Design

**Windows.** `GetPowerShellScript()` takes no parameter; `GetScript` calls it without the path. The template's lines
from its start through `$Binary = ...` (`:203-209`) become:

```powershell
# tswap install script - generated by: tswap installscript
# Review this script, then run it in the shell that wrote it:
#   Windows PowerShell: powershell -ExecutionPolicy Bypass -File .\installTswap.ps1
#   PowerShell 7:       pwsh -ExecutionPolicy Bypass -File .\installTswap.ps1
# It installs the tswap.exe in this script's folder: save the script in the folder that holds tswap.exe.
# Requires PowerShell 5.1 or later.

$ErrorActionPreference = 'Stop'

# The binary is the tswap.exe beside this script, found when the script runs: the script holds no path.
if (-not $PSScriptRoot) {
    throw "Run this script as a file: powershell -ExecutionPolicy Bypass -File .\installTswap.ps1"
}
$Binary = [System.IO.Path]::Combine($PSScriptRoot, 'tswap.exe')
if (-not (Test-Path -LiteralPath $Binary -PathType Leaf)) {
    throw "There is no tswap.exe in this script's folder ($PSScriptRoot). Save the script where tswap.exe is: cd to that folder, then run .\tswap installscript > installTswap.ps1"
}
```

and further down: `:221` `# Install to WindowsApps: this directory is on PATH by default for the current user`;
`:224` `Copy-Item -Force -LiteralPath $Binary -Destination "$InstallDir\tswap.exe"`; `:253`
`Write-Host "tswap installed successfully."`. `BinaryPathPlaceholder` is no longer used by this template. Every
character of the template is then ASCII.

**Linux and macOS.** A private helper in `InstallScript`:

```csharp
/// <summary>Brief T67 (#465): a path as one bash word: in double quotes when it holds none of " $ ` \ ! or a
/// control character (today's form), otherwise in single quotes, each ' written '\''.</summary>
private static string BashWord(string path)
```

`:262` and `:389` replace `"\"" + BinaryPathPlaceholder + "\""` (the quotes included) with `BashWord(binaryPath)`. A
plain path gives exactly today's text, so `InstallScriptInstalledCopyTests.GetMacOSScript_Default_Unchanged`'s fixture
still matches byte for byte. A path .NET decoded with U+FFFD (bytes that aren't UTF-8) is quoted like any other and
names a file that doesn't exist: `install_binary`'s `cp` fails under `set -e` (declared, not tested).

**Test call sites** (no assertion changes): `GetPowerShellScript(...)` → `GetPowerShellScript()` at
`InstallScriptTests.cs:98`, `:105`, `:113`, `:125`, `:134`, `:142`, `:150` and `InstallScriptUpgradeTests.cs:159`,
`:261`. **Replaced** (the issue's sanction): `GetPowerShellScript_EmbedsBinaryPath` (`InstallScriptTests.cs:88-93`),
by the first test below.

### Tests

| Test (file) | Setup | Outcome |
|---|---|---|
| `GetPowerShellScript_IsAscii_AndHoldsNoPath` (`InstallScriptTests`) | `GetPowerShellScript()` | every char is `\n`, `\r` or `0x20`-`0x7E`; contains no `:\`, no `TSWAP_` and no `"C:` |
| `GetPowerShellScript_HeaderNamesBothRunLines` (same) | the same | contains `powershell -ExecutionPolicy Bypass -File .\installTswap.ps1` and `pwsh -ExecutionPolicy Bypass -File .\installTswap.ps1`; doesn't contain `pwsh installTswap.ps1` |
| `GetScript_OnWindows_EmbedsNoPath` (same, `[WindowsFact]`) | `GetScript(@"C:\Users\Bj\u00f6rn\tswap\tswap.exe")` | equals `GetPowerShellScript()` |
| `ThePowerShellScript_FindsTheBinaryBesideIt(string shell)` (`InstallScriptUpgradeTests`, `[WindowsFact]` per shell: `powershell`, `pwsh`) | a fresh temp folder `<temp>\Bj\u00f6rn [1]` holding a `tswap.exe` (any bytes) and `installTswap.ps1`: the script's text up to the line `# A running unlock agent`, then `[System.IO.File]::WriteAllText([System.IO.Path]::Combine($PSScriptRoot, 'resolved.txt'), $Binary)`, written as ASCII; run `<shell> -NoProfile -ExecutionPolicy Bypass -File <script>` with the working folder set to another fresh temp folder | exit 0; `resolved.txt` (read as UTF-8) equals `Path.Combine(folder, "tswap.exe")` |
| `ThePowerShellScript_WithoutABinaryBesideIt_Stops(string shell)` (same) | the same with no `tswap.exe` | exit ≠ 0; output contains `There is no tswap.exe in this script's folder`; no `resolved.txt` |
| `BashWord_TakesThePathLiterally(string name)` (`InstallScriptUpgradeTests`, `[UnixTheory]`) | `path` = `<temp>/<name>/tswap` with `name` one of: ``a$(touch <temp>/pwned)``, ``a`touch <temp>/pwned` ``, `it's`, `a"b`, `a\b`, `a!b`, `$HOME`, `a\nb` (a line feed), `Bj\u00f6rn`; for `GetBashScript(path)` and `GetMacOSScript(path)`: the line starting `BINARY=`, run as `bash -c "<line>\nprintf '%s' \"$BINARY\""` | stdout equals `path`; `<temp>/pwned` doesn't exist |
| `BashWord_APlainPath_KeepsTodaysForm` (same file, `[Fact]`) | `GetBashScript("/home/u/tswap")` | contains the line `BINARY="/home/u/tswap"` (pins existing behaviour) |

`ThePowerShellScript_Parses` (existing) must still pass. `pwsh` is on every GitHub Windows runner; if it is missing,
the `pwsh` row fails, it isn't skipped.

Break it once (each in the commit message):
- Put `✅` back at `:253`. `GetPowerShellScript_IsAscii_…` must fail.
- In the template, `$PSScriptRoot` → `$PWD` in the `Combine`. `ThePowerShellScript_FindsTheBinaryBesideIt` must fail (on
  Windows CI; locally say it is Windows-only and name the CI run).
- `-LiteralPath` → `-Path` in the `Test-Path`. `ThePowerShellScript_FindsTheBinaryBesideIt` must fail (the `[1]` folder).
- `BashWord` returns `"\"" + path + "\""` always. The `$(touch ...)` and backtick rows must fail.

### Docs

`docs/install.md`, under "**Windows.**" (`:315-316`), after its first sentence: "The script is plain ASCII and installs
the `tswap.exe` in its own folder, so write it in the unpacked folder (or the folder of the `tswap.exe` you want to
install), as below; elsewhere it stops and says so." No README change (its Windows flow already runs in `~\tswap`).

Platforms: Windows (the new script and its runtime tests), Linux and macOS (`BashWord`; the `[UnixTheory]` runs on
both). Release note: "On Windows, `installscript` writes a plain-ASCII script that finds `tswap.exe` in its own folder
when it runs, instead of holding the path it was made from, so a user name with non-ASCII letters (or `$`) no longer
breaks it: save the script in the folder that holds `tswap.exe`. On Linux and macOS a binary path holding `$`, a
backtick, `\`, `"` or `!` is now quoted so bash takes it literally (#465)."

## Task 6 (#443): ValueKinds.Classify only for a new version (implement after T60 merges)

Written against `origin/brief/t60` at 6b1e9cd; after the merge (File ownership above) find each place by the member
named. If T60 merged with a different shape here (another `Next` signature, `Classify` moved), stop and report.

**Design.** `RecordWrites.Next`'s last-but-one parameter `ValueKind newKind = ValueKind.None` (`RecordWrites.cs:33` on
T60) becomes `Func<ValueKind>? classify = null`, called only in the new-version branch:
`NewVersion(..., checkFieldCaps, classify?.Invoke() ?? ValueKind.None, restoredDiscarded)` (`:41-42`), after `seal`.
Summary: "<paramref name="classify"/>: the new value's kind (brief T58), asked only when a new version is written
(issue #443: a same-value write makes no plaintext copy for it)." `NewVersion` keeps its `ValueKind newKind`.
`RecordVaultStore`'s metadata path (`:985` on T60) passes `classify: () => TswapCore.Totp.ValueKinds.Classify(v.Value)`.
Test call site (no assertion change): `RecordWritesTests.cs:447` on T60, `newKind: TswapCore.Totp.ValueKinds.Classify(value)`
→ `classify: () => TswapCore.Totp.ValueKinds.Classify(value)`.

**Tests** (`RecordWritesTests`; the state is `Live("v1")`, `Meta(state)` and `state.Sealed` as the file's tests build
them; `classify` counts its calls and returns `ValueKind.Totp`):

| Test | Write | Outcome |
|---|---|---|
| `Next_SameValue_NeverClassifies` (theory) | `sameValue` true, not rotated: (a) nothing else; (b) `burnedAt` set; (c) one field edit | `classify` called 0 times; (a) null, (b) a burn, (c) a field write, as `Next` gives today |
| `Next_NewVersion_ClassifiesOnce_AndMarksIt` (theory) | (a) `sameValue` false; (b) rotated with the same value; (c) state null (a create); (d) a tombstone state | `classify` called exactly once; `ValueKinds.Of(result.Metadata)` is `ValueKind.Totp` |

Break it once: in `Next`, `var kind = classify?.Invoke() ?? ValueKind.None;` as its first line, passed on below.
`Next_SameValue_NeverClassifies` must fail (one call). `RecordWrites_MatchNextRecord_OnRandomStates` must still pass
after the change.

Platforms: the same on all three. Release note: none (no behaviour visible to a user).

## Task 7 (pending owner): #461, don't build

Not in this brief unless the owner sanctions the assertion change. What would change: `LinuxTpmProbeOutcome.From`
(`Tpm2ToolsInterop.cs:525-533`) would tell a permission denial on `/dev/tpmrm0` (or `/dev/tpm0`) apart from a missing
TPM and say how to get access (the issue: "TPM (found, but you can't use it yet: add yourself to the tss group, `sudo
usermod -aG tss $USER`, then log in again)"), keeping "no TPM found" for a missing device and the raw tpm2-tools line
for `-v`. The assertion that changes: `ChipProbeTests.LinuxTpmProbe_ReportsWhyNot`'s first `Assert.Equal`
(`ChipProbeTests.cs:36-38`), which pins `"no TPM found or no access to it (tpm2_getcap failed: ERROR:tcti:...
/dev/tpmrm0: Permission denied)"` for exactly that input. With the owner's ruling, it becomes its own brief or a task
added here.

## Out of scope

- #468, #461 (Task 7).
- Other culture-sensitive calls (`Prompt.cs:181` lower-cases hex, which holds no `I`; string comparisons without a
  `StringComparison`); enabling CA1304/CA1311 project-wide. Propose an issue in the report.
- An MSYS2 program elsewhere than beside `msys-2.0.dll` (T55 amendment 11, unchanged); Cygwin programs
  (`cygwin1.dll`); a copy of WSL's launcher placed in the shape of Git's launcher (declared in Task 2's docs).
- A broker template's `{arg}` placeholder at a program position behind a wrapper (`["/usr/bin/timeout", "5",
  "{prog}"]`): the caller then picks the program, and no argv check sees the filled value. Propose an issue in the report.
- Reinstalling on Windows from a `tswap.exe` on `PATH` while in another folder: the script now stops with Task 5's
  message (cd to the binary's folder first). A stderr hint from `installscript` itself when the current folder isn't the
  binary's.
- The bash templates' non-ASCII text (Linux and macOS: bytes, not transcoded).

## Report

Give, per task: the commit sha, each test's first failure (quoted), each break-it-once mutation and the test that
failed under it, and the `./runtests.sh --unit` summary line; at the end, the full `./runtests.sh` summary. Also:
Task 2's `objdump -p` lines for the built images and the Release binary size before and after; the release-note
lines above (one per issue; "none" for #443); and the proposed issues (culture-sensitive calls and CA1304/CA1311; a
broker placeholder at a program position).

## Amendment history

(none yet)
