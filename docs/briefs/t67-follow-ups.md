# Brief T67: follow-ups for 0.3.3: culture-free command words, MSYS2 by import table, bash.exe in broker templates, init's checklist, an ASCII Windows install script, the TPM permission message, gated TPM tests, lazy ValueKinds (#464, #426, #445, #460, #465, #461, #471, #443)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.3.3. Base: `origin/main` at a4ddda0 (this brief's branch, `brief/t67`, starts there). Every citation is at
a4ddda0 unless it says otherwise; Task 8's are on `origin/brief/t60` at 6b1e9cd (T60, not merged). Read AGENTS.md and
CLAUDE.md first, then the eight issues with their comments (`gh issue view <n> -R stevedcc/TokenSwap --comments`), and:
`TswapCli/CommandRegistry.cs` (`:52-87`); `TswapCore/MsysTarget.cs` (`Probe` `:14-27`, `IsMsys2` `:80-98`);
`TswapCli/Commands/RunCommand.cs:288-306`; `TswapCore/Validation.cs` (`ProgramPositions` and `WrappedCommand`
`:260-327`, `Wrappers` `:540-553`, `BashLauncherRefusal` to `BashLauncherWalk` `:824-1057`, `WrapperValued` to
`ExecSubcommands` `:1078-1117`, `WalkWsl` `:1321-1360`, `TrustedWrappers` `:1436-1438`);
`TswapCore/Broker/Templates/BrokerTemplatePolicy.cs:220-310`; `TswapCore/Broker/Templates/BrokerTemplateCalls.cs:375-390`;
`TswapCli/Commands/InitCommand.cs:513-566`; `TswapCore/InstallScript.cs` (all); `TswapCore/Vault/Interop/Tpm2ToolsInterop.cs`
(`Probe` `:119-134`, `LinuxTpmProbeOutcome` `:518-536`); `TswapCli/ChipProbe.cs`; `TswapCli/Commands/GuidedInit.cs:135-170`;
the tests `MsysTargetTests`, `RunMsysTargetTests` (the fixture), `BashLauncherRefusalTests` (`ProbeFor`, the rows),
`BrokerTemplateConfigTests` (`Refused` `:72-76`, `:242-268`), `InitRecoveryKeyOutTests` (`RecoveryKeyOut_KeyOnlyInTheFile`),
`InstallScriptTests`, `InstallScriptUpgradeTests` (`Bash`, `ThePowerShellScript_Parses`), `ChipProbeTests`,
`GuidedInitTests` (its `ChipOverride`, `FleetMachine.cs:210`), `BrokerLockedTests.BrokerTimes_AreTheSameInEveryCulture`;
`docs/scripts.md:44-68`, `docs/install.md:300-330`, `docs/BROKER.md:690-770`. For Task 8: `TswapCore/Keyring/RecordWrites.cs`
(`Next`, `NewVersion`) and `TswapCore/RecordVaultStore.cs` (`CommitWrites`'s metadata path) as they stand on
`origin/main` after T60 merges, and `RecordWritesTests`.

One commit per task, test first, a break-it-once check per key test (name in the commit message which line you
changed and which test failed), `./runtests.sh --unit` after each task, the full `./runtests.sh` at the end. No
hardware suites, `ykman`, `sudo`, real YubiKeys or `~/.config/tswap`. Commits end with
`Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`, explicit-path commits, no push or rebase; the only merge is
the one Task 8 names. Stop and report when the brief can't be built as written. **No existing test's assertion
changes, except two:**
- `InstallScriptTests.GetPowerShellScript_EmbedsBinaryPath` (Task 5) is replaced: #465 itself asks for a script with
  no embedded path.
- `ChipProbeTests.LinuxTpmProbe_ReportsWhyNot`'s second `Assert.Equal` (`ChipProbeTests.cs:36-38`, Task 6; the first, `:35`, is unchanged) changes its
  expected text. **Owner ruling 2026-12-01: #461 assertion change (sanctioned).** Say so in Task 6's commit message.

Call sites in tests change where a signature changes, with no assertion touched, and each is named in its task (Tasks
2, 5, 8). Task 2 adds one file to `MsysTargetTests`' fixture list (a named test-input change). Task 9 changes test attributes (`[Fact]` to gated ones) and removes one early return that reported a skip as a
pass (`LinuxTpmPasswordTests.cs:210-214`); no assertion. If any other existing test fails on an assertion, stop and list it. No message and no custom test failure
text contains a secret value.

**Test first, every task:** for each test below, write the test, run it and quote the failure, then write the code.
Where a test pins behaviour that already holds (named in its task), it passes as soon as it is written; then its
break-it-once mutation is the evidence: quote the failure under the mutation instead. Where a task changes only
comments or docs, show the grep that proves the result.

**One task per issue; each commit closes its issue** (`Closes #n`). Task 7 has moved to brief T68 (controller ruling
2026-12-01); its number is kept free. Order: Tasks 1 to 6 and 9 in any order (suggested 1, 2, 3, 4, 5, 6, 9); **Task 8
last, and after T60** (below). Brief T68 is built after this brief's implementation has merged: it shares files with
Tasks 2 and 3.

## File ownership and order

No file is shared between two tasks of this brief. Brief T68 (split from this brief's Task 7) later edits
`TswapCore/Validation.cs` (Task 2 here changes `:947`), `BrokerTemplatePolicy.cs`, `BrokerTemplateConfigTests.cs`,
`docs/BROKER.md` and `docs/broker-threat-model.md` (Task 3 here); it is built after this brief merges.

Files other briefs also edit:

| File | Task | Lines here | The other brief |
|---|---|---|---|
| `TswapCli/Commands/RunCommand.cs` | 2 | `:296` (one call) | T60 edits `:138-145` (the `CommandValues` initialiser); a text merge |
| `TswapCli/Commands/InitCommand.cs` | 4 | `:557-565` | T61 (brief only so far) will edit `:496-510` (`init --vault-dir`'s config); a text merge |
| `TswapCore/Keyring/RecordWrites.cs`, `TswapCore/RecordVaultStore.cs`, `TswapTests/RecordWritesTests.cs` | 8 | see Task 8 | T60 changes all three (on `origin/brief/t60`); T61 will change the first two after T60 |

No open brief edits `Validation.cs` now (T60's branch doesn't touch it). **Task 8** starts only after T60 is on
`origin/main`: then `git fetch origin && git merge origin/main` into `brief/t67` (a merge, AGENTS.md; stop and report
on a conflict), and build Task 8 on what T60 merged. If Tasks 1 to 6 and 9 are done and T60 hasn't merged, stop and report;
don't build Task 8 on `origin/brief/t60`. If T61 is running on `RecordWrites.cs` or `RecordVaultStore.cs` at that
point, stop and ask which goes first.

## Checked at a4ddda0: what is wrong

| Issue | Evidence |
|---|---|
| #464 | `CommandRegistry.cs:65` (`PrintsSecretValues`) and `:77` (`Dispatch`) lower-case the command word with `ToLower()`, the current culture. Under `tr-TR`, `"INIT".ToLower()` is `"ınıt"` (the issue, checked on .NET 11.0.100), so `Dispatch` throws `Unknown command: ınıt` (`:81-82`). `VersionCommand.IsBareRequest` (`VersionCommand.cs:64-65`) already uses `ToLowerInvariant`, so a bare `tswap VERSION` works and `tswap VERSION --help` doesn't. The project sets no `InvariantGlobalization` (no `.csproj` or `.props` names it). |
| #426 | `MsysTarget.IsMsys2` (`MsysTarget.cs:86-98`) returns true for any file with `msys-2.0.dll` in its folder (`:91`). MSYS2's own packages ship native programs there (checked 2026-12-01 with `objdump -p` on the packages from repo.msys2.org): `winpty-0.4.3-3`'s `usr/bin/winpty-agent.exe` and `winpty-debugserver.exe` import only ADVAPI32, KERNEL32, msvcrt (and SHELL32, USER32), while its `winpty.exe` imports `msys-2.0.dll`; `msys2-runtime-3.6.12-1`'s `usr/bin/strace.exe`, `ldh.exe`, `cygwin-console-helper.exe` and `cygcheck.exe` import no `msys-2.0.dll` either, while every one of `coreutils-9.0-1`'s 107 programs, `bash-5.3.20-3`'s `bash.exe` and the runtime's `ps.exe` do. `run` then quotes for MSYS2 (`RunCommand.cs:295-305`), and the C runtime of such a program decodes `"a\\b"` as `a\\b`: a backslash arrives doubled. The same test lets `Validation.BashRule` (`Validation.cs:947`) accept a copy of WSL's `bash.exe` with a `msys-2.0.dll` planted beside it, a limit `docs/security-model.md:186` declares ("So does a copy named `bash.exe` with a `msys-2.0.dll` planted beside it, which passes the MSYS2 test"). `docs/scripts.md:65-68` declares the #426 limit. |
| #445 | `BrokerTemplatePolicy.Validate` runs `Validation.GetBlockedInvocation` on a template's argv (`BrokerTemplatePolicy.cs:265`) and nothing else of `run`'s argv checks; T64's `Validation.BashLauncherRefusal` (`Validation.cs:840-841`) is called only by `run` (`RunCommand.cs:97`, `:264`, `:269`). So a template `["/mnt/c/Windows/System32/bash.exe", "./deploy.sh", "{arg}"]` loads, and under WSL2 interop that program is WSL's launcher, which runs its command line through `/bin/bash -c`. |
| #460 | `InitCommand.PrintRecoveryKeyBackupWarning` ends with "Backup locations required:" and four boxes, the last "Git repository" (`InitCommand.cs:561-565`). The `--recovery-key-out` path prints the same list after its own "Move it offline now (a password manager, a printed copy)" (`:559-560`). Every caller goes through this method (`InitCommand.cs:384`, `:451`, `:777`, `GuidedInit.cs:467`, `RecordMigration.cs:184`). No test pins the list (`grep -rn "Backup locations\|Git repository" TswapTests` prints nothing); `InitRecoveryKeyOutTests.cs:130` pins `Move it offline now`. |
| #465 | `InstallScript.PowerShellTemplate` (`InstallScript.cs:202-254`) holds an em dash (`:203`, `:221`) and `✅` (`:253`), and `$Binary = "TSWAP_BINARY_PATH_PLACEHOLDER"` (`:209`) is filled with the running binary's path (`:397-398`, from `Environment.ProcessPath`, `InstallScriptCommand.cs:15`). Its header says `pwsh installTswap.ps1` (`:204`). Also: the path sits in a double-quoted PowerShell string, which expands `$name` and `$(...)`, and `Copy-Item -Force $Binary` (`:224`) takes it as a wildcard pattern (`[`, `]`). The Linux and macOS scripts embed the path too, as `BINARY="<path>"` (`:19`, `:158`, filled at `:262`, `:389`): a bash double-quoted string, so a folder named `a$(cmd)` runs `cmd` when the script runs (checked: `BINARY="/tmp/a$(echo INJECTED >&2)/tswap"` prints `INJECTED` under bash 5). |
| #461 | `LinuxTpmProbeOutcome.From` (`Tpm2ToolsInterop.cs:525-533`) turns any failure into "no TPM found or no access to it (tpm2_getcap failed: <first stderr line>)", so a TPM the user can't open (`/dev/tpmrm0` is `root:tss 0660`) shows tpm2-tss's raw line; `ChipProbeTests.cs:36-38` pins that text. Guided init prints it as `TPM (not available: ...)` (`GuidedInit.cs:155-157`). |
| Task 7 | Moved to brief T68 (a template placeholder where a caller could choose the program or the code). |
| #443 | `RecordVaultStore.cs:882` evaluates `ValueKinds.Classify(v.Value)` (a UTF-8 decode of the plaintext into a new string, `ValueKinds.cs:46`) before `RecordWrites.Next` decides whether there is a new version; a same-value write never uses it. On `origin/brief/t60` at 6b1e9cd: `RecordVaultStore.cs:982-985`, `RecordWrites.cs:29-42` (`newKind` is used only at `:41-42`, in the new-version branch). The other two `Classify` calls (`RecordVaultStore.cs:1570`, `:1646` here; `:1840`, `:1959` on T60) are already inside new-version code. |

## Task 1 (#464): command words lower-cased culture-free

**Design.** In `CommandRegistry`, one private helper used at both sites:

```csharp
/// <summary>Issue #464: a command word as the registry matches it, lower-cased culture-free (as
/// <see cref="VersionCommand.IsBareRequest"/> does): under tr-TR, ToLower() turns INIT into "\u0131n\u0131t" (dotless i).</summary>
private static string CommandWord(string word) => word.ToLowerInvariant();
```

`:65` becomes `var name = CommandWord(first);`, `:77` `var name = CommandWord(args[0]);`. In `PrintsSecretValues`'
summary (`:55-59`, the phrase at `:58`) "the name lowercased" becomes "the name lower-cased culture-free (#464)". Nothing else changes; the
`Unknown command: {name}` text keeps the lower-cased word.

**Tests** (`CommandTests`, beside `UnknownCommand_Fails`):

| Test | Setup | Outcome |
|---|---|---|
| `UpperCaseCommandWord_ResolvesInATurkishCulture(string word)`, `[Theory]` rows `INIT`, `VERSION`, `LIST`, `MIGRATE`, `INGEST` | `CultureInfo.CurrentCulture = new CultureInfo("tr-TR")`, restored in `finally` (as `BrokerTimes_AreTheSameInEveryCulture` does); `RunTswap(word, "--help")` and `RunTswap(word.ToLowerInvariant(), "--help")` | both exit 0; the two stdouts are equal and not empty; both stderrs are empty |

Each row has an `I` and prints only help (`AsksForHelp`, no vault is touched). A plain `[Theory]`, like the precedent.
Its first assertion is its precondition, `Assert.Equal('\u0131', new CultureInfo("tr-TR").TextInfo.ToLower('I'))`:
under `DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1` .NET still creates `tr-TR` but cases it as the invariant culture, so
without that line the test would pass with or without the fix; with it, the test fails loudly there.

Break it once: `CommandWord` returns `word.ToLower()`. Every row must fail (`Unknown command: ınıt` on stderr).

`PrintsSecretValues` gets no test of its own: only `get` and `apply` print values (`SecretValueOutputTests.OnlyGetAndApplyPrintSecretValues`),
neither holds an `I`, so no input tells the two casings apart there; the shared helper is what keeps the two sites alike.

Platforms: the same on all three. Release note: "`tswap INIT` and other upper-case command words now work under a
Turkish or Azerbaijani locale (#464)."

## Task 2 (#426): a program beside msys-2.0.dll is MSYS2 only when it loads that DLL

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
| a near spelling: `msys-2.0.dll.`, `msys-2.0.dll ` (trailing dot or space), `msys-2.0`, `xmsys-2.0.dll`, `msys-2.0.dllx`, a path (`C:\x\msys-2.0.dll`), a non-ASCII letter | doesn't (exact name only). A path import would load the DLL it names, not necessarily the one beside the program that the rule requires, so "doesn't" (the C runtime's quoting, as before T55) is the fail-closed verdict for it too |
| the name only in the delay-load import table (directory entry 13) | doesn't: a delay-loaded DLL is not the startup runtime |
| no import table, a COFF object, not a PE, a truncated file, a Name RVA outside every section, a name with no NUL inside its section, more than 1024 entries | doesn't |
| a file that can't be opened or read | doesn't |

"Doesn't" is the fail-closed side for both callers: `run` then uses the C runtime's quoting, as before T55 (amendment
11 of T55 accepted that for MSYS2 programs `IsMsys2` misses), and `BashRule` refuses a `bash` that isn't recognised.

### Design

- **New `TswapCore/PeImports.cs`**, `internal static class PeImports`, built on
  `System.Reflection.PortableExecutable.PEReader` (in the shared framework, trim-safe; an established parser, not our
  own header code):
  - `internal static IReadOnlyList<string>? ImportedNames(Stream image)`: `using var pe = new PEReader(image,
    PEStreamOptions.LeaveOpen)` (the reader owns the section blocks it reads; `LeaveOpen` keeps the caller's stream);
    null when `PEHeaders.PEHeader` is null; an empty list when `ImportTableDirectory.RelativeVirtualAddress` is 0;
    null when it is negative (an `int`: a stored RVA of `0x80000000` or more; `GetSectionData` would throw
    `ArgumentOutOfRangeException`) or `ImportTableDirectory.Size` is negative; null, before any `GetSectionData`, when
    any section's `PointerToRawData` or `SizeOfRawData` is negative (both are `int` in `SectionHeader`) or its raw
    extent, `PointerToRawData + SizeOfRawData` (computed as `long`), runs past the end of the stream (fail closed: a file whose sections claim more bytes than it holds is not a well-formed program; `PEReader`
    itself bounds-checks before it allocates, so this is hardening, not a memory fix); otherwise read entries from `GetSectionData(rva).GetReader()`, 20 bytes each, until an entry whose Name RVA is 0
    (the all-zero entry included); a Name RVA (read as `uint`) above `int.MaxValue` gives null before any
    `GetSectionData` call; for each other entry, the name from `GetSectionData((int)nameRva)`: its bytes up to the first NUL,
    each kept as one Latin-1 char. Null when a block is empty (the RVA maps to no section), when fewer than 20 bytes are
    left for an entry, when a name has no NUL in its block, or after 1024 entries without the end.
  - `internal static bool ImportsMsys2(Stream image)`: `ImportedNames(image)` holds a name equal to `msys-2.0.dll` by
    `string.Equals(..., StringComparison.OrdinalIgnoreCase)` (exact: after the Latin-1 read every char is at most
    U+00FF, and `OrdinalIgnoreCase` folds none above U+007F to an ASCII letter).
    Catches `BadImageFormatException` (PEReader's and BlobReader's error for bad headers and over-reads) and
    `IOException` (PEReader reads section data lazily, and a section that runs past the end of the stream surfaces
    as `EndOfStreamException` from `Stream.ReadExactly`), and returns false. No other catch.
  - `internal static bool ImportsMsys2(string path)`: opens `new FileStream(path, FileMode.Open, FileAccess.Read,
    FileShare.ReadWrite | FileShare.Delete)` and calls the stream form; `IOException` and `UnauthorizedAccessException`
    give false (opening the file; the stream form handles the rest). No other catch.
- **`MsysTarget.Probe`** gets one member after its positional ones:
  `public Func<string, bool> ImportsMsys2 { get; init; } = PeImports.ImportsMsys2;` with a summary: "Brief T67 (#426):
  whether a file's PE import table names msys-2.0.dll (<see cref="PeImports"/>)."
- **`MsysTarget.IsMsys2(string path, Probe probe)`** replaces `IsMsys2(string path, Func<string, bool> fileExists)`:
  the first shape becomes `probe.FileExists(Join(folder, "msys-2.0.dll")) && probe.ImportsMsys2(file)`. The launcher
  shape (`bin\bash.exe`/`bin\sh.exe` with `..\usr\bin\msys-2.0.dll`) now also reads the imports of the file that
  parses the command line: Git's launcher is native and passes its command line on verbatim to `usr\bin\<its own
  name>`, so the shape requires `probe.FileExists(Join(root, @"usr\bin\msys-2.0.dll"))`, `probe.FileExists(target)`
  and `probe.ImportsMsys2(target)`, with `target` = `Join(root, @"usr\bin\" + name)` and `name` the launcher's own
  `bash.exe` or `sh.exe` (fail closed: a missing or unreadable target is "not MSYS2"). The launcher file itself is not
  read. If the real-machine test below shows Git's `bin\sh.exe` forwarding elsewhere (it fails for `sh.exe`), stop and
  report: the target rule comes from the launcher's behaviour, not from this brief. Summary: "...`msys-2.0.dll` lies beside it **and its import
  table names that DLL** (brief T67, #426: native programs ship there too, such as `winpty-agent.exe` and
  `cygcheck.exe`), or it is Git for Windows' launcher...".
- Callers: `RunCommand.cs:296` and `Validation.cs:947` pass `probe` instead of `probe.FileExists`.
- **Test call sites** (no assertion changes): `MsysTargetTests.cs:66` and `EndToEndTests.cs:2236` pass `probe`;
  `MsysTargetTests.cs:109`, `:111`, `:112` pass `MsysTarget.Probe.ForThisProcess()!`. `MsysTargetTests.FakeProbe`
  (`:22-33`) gets a third parameter `IEnumerable<string>? native = null` and sets `ImportsMsys2 = path =>
  !nativeSet.Contains(path)` (a case-ignoring set): every existing fake file counts as importing the DLL, so every
  existing row keeps its outcome. `BashLauncherRefusalTests.Win32Probe` (`with`) keeps it. **A named test-input change**
  (no assertion): `GitAndMsys64Files` (`:12-20`) gains `@"C:\Program Files\Git\usr\bin\sh.exe"`, the launcher target
  of the existing `sh.exe` row (Git for Windows ships it), so that row keeps its `true` under the target check. `Rows` gets a sixth column
  (below), so `MsysTargetTests.Rows`' `TheoryData<string, string[], string?, string?, bool>` (`:35`) and
  `Resolve_And_IsMsys2_FollowCreateProcessAndTheTwoShapes`' parameters (`:57-58`) gain a `string[] native`, passed to
  `FakeProbe`; every existing row passes `[]`.

### Tests

Test support: `TswapTests/PeImage.cs`, a builder of minimal PE images in memory (PE32 or PE32+, one section holding an
import directory and the names), with knobs for the rows below. The section's `SizeOfRawData` and `VirtualSize` both
equal its content's length (no padding after the last name's NUL), so a cut anywhere in it is a truncation of real
data. Before using it, check one built image of each kind with `objdump -p` (or `llvm-objdump -p`, or `llvm-readobj
--coff-imports`, whichever is installed) once and quote the DLL name lines in the commit message.

`PeImportsTests` (new):

| Test | Input | Outcome |
|---|---|---|
| `ImportsMsys2_ReadsTheImportTable(...)`, theory | built images: PE32+ `[msys-2.0.dll, KERNEL32.dll]`; PE32 `[KERNEL32.dll, msys-2.0.dll]`; PE32+ `[MSYS-2.0.DLL]` | true |
| same theory | PE32+ `[ADVAPI32.dll, KERNEL32.dll, msvcrt.dll, SHELL32.dll, USER32.dll]` (winpty-agent's list); `[KERNEL32.dll, msvcrt.dll]` (ldh's); no import directory; `msys-2.0.dll.`; `msys-2.0.dll ` ; `msys-2.0`; `xmsys-2.0.dll`; `msys-2.0.dllx`; `C:\x\msys-2.0.dll`; `msys-2.0.dlI` (capital i) | false |
| same theory | `[KERNEL32.dll]`, then the all-zero entry, then an entry naming `msys-2.0.dll`; an entry with Name RVA 0 (other fields non-zero) before `msys-2.0.dll`; `msys-2.0.dll`'s Name RVA outside the section; the last name with no NUL before the section's end; 1100 entries with `msys-2.0.dll` last | false |
| same theory (hostile values) | the import directory's RVA `0xFFFFFFFF`; its RVA `0x80000000`; a section with `PointerToRawData` `0xFFFFFFF0` (-16 as `int`) and `SizeOfRawData` 16; a section with `VirtualSize` and `SizeOfRawData` both `0x7FFFFFFF`; `msys-2.0.dll`'s Name RVA `0xFFFFFFFF`; its Name RVA `0x80000000`; a Name RVA inside the headers (below the section's RVA); the section's `SizeOfRawData` `0x7FFFFFFF` (past the end of the file) | false, no exception |
| `ImportsMsys2_NotAPe_IsFalse(byte[])` | empty; `MZ` alone; 512 bytes of `0x7F 'E' 'L' 'F'` then zeros; the text `#!/bin/sh` | false |
| `ImportsMsys2_EveryTruncation_NeverThrows` | the first true image cut at every length from 0 to its length − 1 | no exception; false for every length below the offset just past `msys-2.0.dll`'s NUL |
| `ImportedNames_OfARealAssembly` | `typeof(MsysTarget).Assembly.Location` (a PE32 IL image; `objdump -p` on it shows one `DLL Name: mscoree.dll`) | `["mscoree.dll"]`; `ImportsMsys2` false |
| `ImportsMsys2_AMissingFile_IsFalse` | a path that doesn't exist inside a fresh temp folder (deleted in `finally`) | false |

`MsysTargetTests`, new rows in `Rows` (a sixth column `string[] native`, last, empty for the existing rows; the new rows
pass `null` for the `NoDefaultCurrentDirectoryInExePath` column, which the table leaves out):

| Program | Extra files | Native | Resolve | IsMsys2 |
|---|---|---|---|---|
| `C:\Program Files\Git\usr\bin\winpty-agent.exe` | that file | that file | that path | false |
| `C:\msys64\usr\bin\cygcheck.exe` | that file | that file | that path | false |
| `C:\msys64\usr\bin\bash.exe` | none | `C:\msys64\usr\bin\bash.exe` | that path | false |
| `bash` | none | `C:\Program Files\Git\bin\bash.exe` | `C:\Program Files\Git\bin\bash.exe` | true (the launcher shape doesn't read the launcher's imports) |
| `bash` | none | `C:\Program Files\Git\usr\bin\bash.exe` | `C:\Program Files\Git\bin\bash.exe` | false (the launcher's target doesn't import the DLL) |
| `C:\fake\bin\bash.exe` | `C:\fake\bin\bash.exe`, `C:\fake\usr\bin\msys-2.0.dll` | `C:\fake\bin\bash.exe` | `C:\fake\bin\bash.exe` | false (the launcher shape with no `usr\bin\bash.exe` beside the DLL: a planted WSL launcher) |

`IsMsys2_OnTheRealMachine_…` (existing, `[WindowsFact]`): after its assertions, add: for each of `winpty-agent.exe`,
`cygwin-console-helper.exe`, `cygcheck.exe`, `strace.exe`, `ldh.exe` that exists in Git's `usr\bin`,
`Assert.False(MsysTarget.IsMsys2(path, probe), path)`, and write the checked names to the test output. Its existing
`usr\bin\bash.exe` assertion now reads the real import table; if it, or any of the five new `Assert.False` rows, fails
(a Git for Windows update could ship one of those programs linked against `msys-2.0.dll`), stop and report.

`RunMsysTargetTests`, new:

| Test | Setup | Outcome |
|---|---|---|
| `ANativeProgramBesideMsys2Dll_StartsAsBefore` | `FakeProbe([agent], native: [agent])`, `agent` = `C:\Program Files\Git\usr\bin\winpty-agent.exe`; `pw` = `a\b"c`; `run <agent> {{pw}}` on Windows | exit 0; one start; argv `[agent, "a\\b\"c"]`; `WindowsArguments` null |

`BashLauncherRefusalTests`: a probe `"PlantedDll"` => `FakeProbe([@"C:\work\sub\bash.exe", @"C:\work\sub\msys-2.0.dll"],
native: [@"C:\work\sub\bash.exe"])` and rows `Add(Script(@"C:\work\sub\bash.exe"), true, "PlantedDll", "bash")`
(refused, the Windows reason) and `Add(Script(@"C:\work\sub\bash.exe"), true, "SubMsys", null)` (allowed: the contrast).

Break it once (each in the commit message):
- In the launcher shape, drop the conjunct `probe.ImportsMsys2(target)`. The `Rows` row with program `bash` and native
  `C:\Program Files\Git\usr\bin\bash.exe` must fail (it gives true).
- In the launcher shape, drop the conjunct `probe.FileExists(target)`. The `Rows` row with program
  `C:\fake\bin\bash.exe` must fail (it gives true: `FakeProbe`'s import answer is true for any path not listed as
  native, so only the existence check makes that row false).
- `IsMsys2`: drop `&& probe.ImportsMsys2(file)`. The new `MsysTargetTests` rows 1-3, `ANativeProgramBesideMsys2Dll_…`
  and the `PlantedDll` row must fail.
- `ImportedNames`: keep reading past an entry whose Name RVA is 0, taking its name as empty (stop only at the all-zero
  entry). The Name-RVA-0 row must fail.
- Drop the negative-directory-RVA check. The import-directory-RVA rows must fail (an `ArgumentOutOfRangeException`
  escapes).
- `ImportsMsys2(Stream)`: compare with `StartsWith` instead of `Equals`. The `msys-2.0.dllx` and `msys-2.0.dll.` rows
  must fail.
- Remove the 1024 cap (read until the section ends). The 1100-entry row must fail.

### Docs

- `docs/scripts.md:49`: "(one with `msys-2.0.dll` beside it, or Git's `bin\bash.exe` or `bin\sh.exe` launcher)" becomes
  "(one beside `msys-2.0.dll` that loads it, or Git's `bin\bash.exe` or `bin\sh.exe` launcher)".
- `docs/scripts.md:65-68`: replace "A limit, until [#426]... pass the value with `--env` to such a program." with: "A
  program beside `msys-2.0.dll` counts as MSYS2 only when it loads that DLL (its PE import table names `msys-2.0.dll`):
  native programs shipped there, such as `winpty-agent.exe`, `strace.exe` or `cygcheck.exe`, get the C runtime's
  quoting and their value exactly ([#426](https://github.com/stevedcc/TokenSwap/issues/426)). A native program that
  does import `msys-2.0.dll` (for its path conversion, say) still gets MSYS2's quoting; pass the value with `--env`
  there."
- `docs/security-model.md:186`: replace "So does a copy named `bash.exe` with a `msys-2.0.dll` planted beside it, which
  passes the MSYS2 test." with "A copy named `bash.exe` with a `msys-2.0.dll` planted beside it is refused, and so is
  one placed as `bin\bash.exe` in the shape of Git's launcher unless `usr\bin\bash.exe` beside it really imports
  `msys-2.0.dll` (#426: the program that parses the command line must load the MSYS2 runtime at startup; a program that
  merely calls into it is taken as MSYS2 too, the safe side for this check)."

Platforms: the behaviour is Windows-only (`MsysProbe` is null elsewhere); `PeImports` and every test but the
`[WindowsFact]` run on all three OSes. NativeAOT: `AotWarningTests` scans project text only, so the evidence is the
Release publish (`dotnet publish TswapCli/TswapCli.csproj -c Release`), which must succeed with no IL2xxx or IL3xxx
warning (`TswapCli.csproj:35-37` makes them errors); in the report, that binary's size before and after this task
(`ls -l` of the published `tswap`, `linux-x64`).

`Validation.cs:844` (`BashLauncherWindowsReason`, "msys-2.0.dll beside it, or Git's bin\bash.exe launcher") stays: it
is pinned by `BashLauncherRefusalTests.WindowsReason` (`:15`) and still true as a short description. Name it in the
report as a later wording fix.

Release note: "On Windows, `run` quotes for MSYS2 only a program beside `msys-2.0.dll` that also loads it, not every
program in that folder: native programs shipped there (`winpty-agent.exe`, `cygcheck.exe`, `strace.exe`) now get a value with a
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

After `BrokerTemplatePolicy.cs:265-266` (kept as it is), the same two checks `run` makes (`RunCommand.cs:264`):

```csharp
// Brief T67 (#445): WSL's bash.exe launcher by run's off-Windows rule, placeholders left in place.
if (Validation.BashLauncherRefusal(t.Argv, windows: false, probe: null) is { } launcher)
    throw Ex($"argv is refused as a program that parses its command line again (#445): {launcher.Reason}");
```

The message names #445, with `run`'s reason after it (the issue: "the same reason"). The reasons are `run`'s pinned
texts (`BashLauncherRefusalTests`), so one of them, the padded-wrapper text, says "Windows starts sudo"; it is still
true under WSL interop and stays as it is (changing it changes `run`'s pinned assertions). That walk also refuses, as in
`run` off Windows: a `bash.exe` behind a wrapper, in `wsl -e`'s or `wslg --shell-type none`'s command, and a wrapper,
`wsl` or `wslg` word padded with quotes, white space, a trailing `.`, `\` or `/`, or a stream suffix.

What a template's argv can hold beyond its literals: an `{arg}` placeholder at a program position behind a wrapper
(`["/usr/bin/timeout", "5", "{prog}", ...]`) is checked as the literal text `{prog}`, before any caller fills it, as
`GetBlockedInvocation` does today: not refused by this task; brief T68 refuses it.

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

Break it once: drop the new `BashLauncherRefusal` check. Rows 1-7 must fail (the template loads).

Docs: `docs/broker-threat-model.md:529-531`, after "write `wsl -e ./deploy.sh {arg}`.": "It refuses a `bash.exe` at a
program position too (argv[0], a wrapper's command, `wsl -e`'s command): under WSL2 that is WSL's launcher, reached
through interop, which runs its command line through `/bin/bash -c` (#445)." `docs/BROKER.md:723`, a bullet after it:
"- `bash.exe` at a program position (argv[0] or a wrapper's command) is refused: under WSL2 it is WSL's launcher, which
parses its command line again (#445)."

Platforms: Linux (the broker's only platform); the check is pure, the tests are `[LinuxTheory]` as the file's others.
Release note: "The broker refuses at load a template whose program, or a wrapper's command, is `bash.exe`: under WSL2
that is WSL's launcher, which parses its command line again, as `run` already refuses (#445). Such a template makes
the broker refuse its whole `broker.json` at load, as any invalid template does."

## Task 4 (#460): init's recovery-key checklist, one safe copy, no Git

**Design.** `InitCommand.cs:559-565` become (the `keyFile is null` branch above them unchanged):

```csharp
        else
            c.Out.WriteLine($"\nRecovery private key written to {keyFile} (readable by you only). Move it offline now, " +
                            "to one of the places below, and delete it here: tswap keeps no copy.");
        c.Out.WriteLine("\nKeep at least one copy somewhere safe and offline, for example:");
        c.Out.WriteLine("  [ ] a password manager (Bitwarden, 1Password)");
        c.Out.WriteLine("  [ ] a printed copy in a home safe");
        c.Out.WriteLine("  [ ] a second printed copy, kept off-site");
        c.Out.WriteLine("Not in a Git repository or as a plain file in a synced folder: copies there");
        c.Out.WriteLine("spread to clones, mirrors and backups that you can't track or erase.");
```

One list for both paths (the terminal path that prints the key, and `--recovery-key-out`), as today; the
`--recovery-key-out` sentence now points at it instead of naming its own places. The `--no-recovery` branch is
unchanged.

**Tests.** The expected block, written out in the test (not taken from production code), compared with the output
after `.ReplaceLineEndings("\n")` in all three tests below, `RecoveryKeyOut_PrintsTheChecklist` included (`FakeConsole`
writes with `StringWriter`, whose `WriteLine` ends lines with `Environment.NewLine`, so `\r\n` on Windows):

```
\nKeep at least one copy somewhere safe and offline, for example:\n  [ ] a password manager (Bitwarden, 1Password)\n  [ ] a printed copy in a home safe\n  [ ] a second printed copy, kept off-site\nNot in a Git repository or as a plain file in a synced folder: copies there\nspread to clones, mirrors and backups that you can't track or erase.\n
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
  when the code isn't run from a file. `Get-Command tswap.exe -CommandType Application` searches the folders of
  `$env:PATH` in order (PowerShell never runs a program from the current folder by its bare name, and a name with
  `.exe` needs no `PATHEXT`), so its first hit is the file a bare `tswap.exe` would start; its `.Path` is that file's
  full path.
- **Bash** (`installTswap.sh`, Linux and macOS): `>` passes tswap's bytes through unchanged and bash reads bytes, so the
  encoding problem doesn't arise there. In a double-quoted bash string `$`, `` ` ``, `\` and `"` are special (and `!`
  when history expansion is on, which it isn't in `bash installTswap.sh`); in single quotes every character is literal
  and a `'` can't occur, so it is written `'\''` (bash manual, "Quoting").

So: Windows gets an ASCII-only script that embeds no path and finds `tswap.exe` when it runs: beside itself first,
then on `PATH` (controller ruling 2026-12-01: no regression for a reinstall from a `tswap.exe` on `PATH`). Linux and
macOS keep the embedded path, which is what lets `tswap installscript` run from a tswap on `PATH` (and the bytes pass
unchanged there), but the path is now quoted for bash: **"no embedded path" doesn't apply there; literal quoting
does.** The bash templates' em dash and `✅` stay (bytes, no transcoding).

### Design

**Windows.** `GetPowerShellScript()` takes no parameter; `GetScript` calls it without the path. The template's lines
from its start up to the running-agent check (`:203-209`) become the block below; `$InstallDir` moves up into it from
`:222`, and the running-agent check (`:211-217`) and the copy (`:223-225`) run only when `$CopyBinary` is true:

```powershell
# tswap install script - generated by: tswap installscript
# Review this script, then run it in the shell that wrote it:
#   Windows PowerShell: powershell -ExecutionPolicy Bypass -File .\installTswap.ps1
#   PowerShell 7:       pwsh -ExecutionPolicy Bypass -File .\installTswap.ps1
# It installs the tswap.exe in this script's folder, or else the first tswap.exe on PATH.
# Requires PowerShell 5.1 or later.

$ErrorActionPreference = 'Stop'

# Install to WindowsApps: this directory is on PATH by default for the current user
$InstallDir = "$env:USERPROFILE\AppData\Local\Microsoft\WindowsApps"
$Installed = [System.IO.Path]::Combine($InstallDir, 'tswap.exe')

# The binary is found when the script runs (the script holds no path): the tswap.exe beside this script, else the
# first tswap.exe on PATH.
$Binary = $null
if ($PSScriptRoot) {
    $Beside = [System.IO.Path]::Combine($PSScriptRoot, 'tswap.exe')
    if (Test-Path -LiteralPath $Beside -PathType Leaf) { $Binary = $Beside }
}
if (-not $Binary) {
    $OnPath = Get-Command tswap.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($OnPath) {
        $Binary = $OnPath.Path
        Write-Host "==> No tswap.exe beside this script; using the one on PATH: $Binary"
    }
}
if (-not $Binary) {
    throw "There is no tswap.exe in this script's folder or on PATH. Save the script where tswap.exe is: cd to that folder, then run .\tswap installscript > installTswap.ps1"
}
# Already the installed copy (a reinstall from PATH): nothing to copy, only the per-user steps.
$CopyBinary = -not ([System.IO.Path]::GetFullPath($Binary) -ieq [System.IO.Path]::GetFullPath($Installed))
```

The copy branch then reads `if ($CopyBinary) { <the running-agent check, unchanged>; Write-Host "==> Installing tswap
binary..."; New-Item ... $InstallDir ...; Copy-Item -Force -LiteralPath $Binary -Destination $Installed; Write-Host
"    Installed to $Installed" }` (today's four-space indent) `else { Write-Host "==> tswap.exe is already installed at
$Installed; installing the per-user parts only (skill, Claude Code link, completion). To upgrade, save this script in
the folder of the new tswap.exe and run it there." }`. The later steps call `"$InstallDir\tswap.exe"` as today.
`:253` becomes `Write-Host "tswap installed successfully."`. `BinaryPathPlaceholder` is no longer used by this
template. Every character of the template is then ASCII.

What the run can meet, and the outcome: a `tswap.exe` beside the script (it wins, even with one on `PATH`); none
beside but one on `PATH` (that one, its path printed); that one being `$Installed` itself (no copy, the per-user steps
run); none anywhere (the `throw`, nothing changed); the code pasted into a console (`$PSScriptRoot` empty: `PATH`, then
the `throw`). A folder name with `[`, `]`, `$`, a backtick or non-ASCII letters is read literally (`-LiteralPath`, and no
path text is ever parsed as script). That covers the binary's path only: `$InstallDir` and the per-user folders
(`New-Item -Path $InstallDir`, `"$env:USERPROFILE\.agents\..."`) are still read as today, so a profile folder holding
`[` or `]` behaves as before (pre-existing; Out of scope).

**Linux and macOS.** A private helper in `InstallScript`:

```csharp
/// <summary>Brief T67 (#465): a path as one bash word: in double quotes when it holds none of " $ ` \ ! or a
/// control character (today's form), otherwise in single quotes, each ' written '\''.</summary>
private static string BashWord(string path)
```

The template lines `:19` and `:158` become `BINARY=TSWAP_BINARY_PATH_PLACEHOLDER` (the quotes move into `BashWord`'s
result), and `:262` and `:389` become `.Replace(BinaryPathPlaceholder, BashWord(binaryPath))`. A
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
| `GetPowerShellScript_IsAscii_AndHoldsNoPath` (`InstallScriptTests`) | `GetPowerShellScript()` | every char is `\n`, `\r` or `0x20`-`0x7E`; no match for `[A-Za-z]:[\\/]` (a drive path in either separator), no `\\\\` (a UNC path) and no `TSWAP_` |
| `GetPowerShellScript_HeaderNamesBothRunLines` (same) | the same | contains `powershell -ExecutionPolicy Bypass -File .\installTswap.ps1` and `pwsh -ExecutionPolicy Bypass -File .\installTswap.ps1`; doesn't contain `pwsh installTswap.ps1` |
| `GetScript_OnWindows_EmbedsNoPath` (same, `[WindowsFact]`) | `GetScript(@"C:\Users\Bj\u00f6rn\tswap\tswap.exe")` | equals `GetPowerShellScript()` |
| `ThePowerShellScript_FindsTheBinary(string shell, string where)` (`InstallScriptUpgradeTests`, `[WindowsTheory]`, one row per shell and case; `shell` `powershell` or `pwsh`; `where` as below) | a fresh temp folder `S` = `<temp>\Björn [1]` holding `installTswap.ps1`: the script's text before the line that starts `if ($CopyBinary)` (so the cut ends outside every block), then `[System.IO.File]::WriteAllText([System.IO.Path]::Combine($PSScriptRoot, 'resolved.txt'), "$Binary|$CopyBinary")`, written as ASCII; a fresh folder `P` (`<temp>\path-x`, ASCII: Windows PowerShell 5.1 writes a redirected stdout in the OEM code page, so the stdout check below must not hold a non-ASCII path; `S`'s path reaches the test through `resolved.txt`, written as UTF-8`) and a fresh `USERPROFILE` folder `U`; run `<shell> -NoProfile -ExecutionPolicy Bypass -File <script>` with the working folder another fresh temp folder, and the child's `PATH` = the shell's own folder, `%SystemRoot%\System32`, then the row's extra folder; `USERPROFILE` = `U`. Rows: **beside**: a `tswap.exe` (any bytes) in `S` and in `P`, `P` on `PATH`; **on PATH**: a `tswap.exe` in `P` only, `P` on `PATH`; **installed**: a `tswap.exe` in `U\AppData\Local\Microsoft\WindowsApps` only, that folder on `PATH` | exit 0; `resolved.txt` (read as UTF-8) is **beside**: `S\tswap.exe|True`; **on PATH**: `P\tswap.exe|True`, and stdout contains `using the one on PATH: P\tswap.exe`; **installed**: `U\AppData\Local\Microsoft\WindowsApps\tswap.exe|False` (PowerShell writes the boolean as `True`/`False`; the path part compared ignoring case, since `Get-Command` returns PATH's spelling) |
| `ThePowerShellScript_FindsNoBinary_Stops(string shell)` (same) | as above with no `tswap.exe` anywhere, only the shell's folder and System32 on `PATH` | exit ≠ 0; stdout + stderr contain `There is no tswap.exe in this script's folder or on PATH` (`throw` under `-File` goes to stderr); no `resolved.txt` |
| `ThePowerShellScript_CopiesOnlyWhenNotInstalled` (`InstallScriptUpgradeTests`, `[Fact]`) | `GetPowerShellScript()` | the text from `if ($CopyBinary) {` to its `} else {` contains the running-agent check (`agent\s+serve`) and `Copy-Item`; the `else` branch contains neither |
| `BashWord_TakesThePathLiterally(string name)` (`InstallScriptUpgradeTests`, `[UnixTheory]`) | `path` = `<temp>/<name>/tswap` with `name` one of: ``a$(touch <temp>/pwned)``, ``a`touch <temp>/pwned` ``, `it's`, `a"b`, `a\b`, `a!b`, `$HOME`, `a\nb` (a line feed), `Bj\u00f6rn`; for `GetBashScript(path)` and `GetMacOSScript(path)`: the assignment, the text from `BINARY=` up to the next blank line (a single-quoted path with a line feed spans two lines; in both templates a blank line follows the assignment, `:20`, `:159`), run as `bash -c "<assignment>\nprintf '%s' \"$BINARY\""` | stdout equals `path`; `<temp>/pwned` doesn't exist |
| `BashWord_APlainPath_KeepsTodaysForm` (same file, `[Fact]`) | `GetBashScript("/home/u/tswap")` | contains the line `BINARY="/home/u/tswap"` (pins existing behaviour) |

If CI shows that `powershell -File` or `pwsh -File` doesn't take the path `<temp>\Bj\u00f6rn [1]\installTswap.ps1`
literally (the shell reports the file missing), stop and report it with the CI log: don't rename the folder, since the
`-LiteralPath` break-it-once needs the `[1]`.
`ThePowerShellScript_Parses` (existing) must still pass. `pwsh` is on every GitHub Windows runner; if it is missing,
the `pwsh` row fails, it isn't skipped. Test support (named changes, no assertion): a `WindowsTheoryAttribute` beside
`WindowsFactAttribute` in `PlatformFacts.cs` (`:103-106`), for the two parameterised PowerShell tests; a
`BashOut(string[] args, string stdin)` helper beside `InstallScriptUpgradeTests.Bash` (`:307-318`) that also returns
stdout, for `BashWord_TakesThePathLiterally`. The PowerShell tests write `installTswap.ps1` with `File.WriteAllText`
(the text is ASCII, so the encoding doesn't matter) and delete `S`, `P`, `U` and the working folder in `finally`.

Break it once (each in the commit message):
- Put `✅` back at `:253`. `GetPowerShellScript_IsAscii_…` must fail.
- In the template, `$PSScriptRoot` → `$PWD` in the `Combine`. The **beside** rows must fail (on Windows CI; locally
  say it is Windows-only and name the CI run).
- `-LiteralPath` → `-Path` in the `Test-Path`. The **beside** rows must fail (the `[1]` folder).
- Drop the `Get-Command` fallback. The **on PATH** and **installed** rows must fail.
- `$CopyBinary = $true` always. The **installed** rows must fail.
- `BashWord` returns `"\"" + path + "\""` always. The `$(touch ...)` and backtick rows must fail.

### Docs

`docs/install.md`, under "**Windows.**" (`:314-315`): its first sentence ("Write and run the script in the same shell:
the two shells write and read the file in different encodings.") becomes "Write and run the script in the same shell,
as below (the script is ASCII, so either shell can read the file the other wrote; the advice keeps each shell's two
commands together)." Then: "The script is plain ASCII and holds no
path: it installs the `tswap.exe` in its own folder, or else the first `tswap.exe` on your `PATH` (it prints which), so
write it in the unpacked folder as below. Run from the installed copy, it does only the per-user steps. On `PATH` it
takes the first `tswap.exe` it finds, which may be a package manager's shim (scoop, Chocolatey): run it from the
unpacked folder instead." No README
change (its Windows flow already runs in `~\tswap`).

Platforms: Windows (the new script and its runtime tests), Linux and macOS (`BashWord`; the `[UnixTheory]` runs on
both). Release note: "On Windows, `installscript` writes a plain-ASCII script that finds `tswap.exe` in its own folder
when it runs (beside the script, else on `PATH`), instead of holding the path it was made from, so a user name with
non-ASCII letters (or `$`) no longer breaks it; run from the installed copy it does only the per-user steps. A script
saved in a folder without `tswap.exe` used to install the binary it was made from; it now installs the one on `PATH`, or
stops: to upgrade, save the script in the new binary's folder. On Linux and macOS a binary path holding `$`, a
backtick, `\`, `"` or `!` is now quoted so bash takes it literally (#465)."

## Task 6 (#461): a TPM that exists but can't be opened says so, and how to get access

Owner ruling 2026-12-01: #461 is in this brief, and the assertion at `ChipProbeTests.cs:36-38` changes (sanctioned).

### What tswap's probe receives (parser-first)

`Tpm2ToolsInterop.Probe` (`:123-134`) runs `tpm2_getcap properties-fixed` through `Run` (`:421-424`) with no `--tcti`
and no `TPM2TOOLS_TCTI` of its own, and maps its exit code and stderr with `LinuxTpmProbeOutcome.From`. tpm2-tools then
calls `Tss2_TctiLdr_Initialize(NULL, ...)`, whose default list (tctildr-dl.c) loads the device TCTI **with a
configuration**, `/dev/tpmrm0` and then `/dev/tpm0`, so the device TCTI takes its `conf != NULL` branch and logs
`Failed to open specified TCTI device file <device>: <strerror>`. The recorded evidence is tswap's own probe output:
- **#461's text** (tswap v0.3.2, guided init on Fedora CoreOS, a user not in `tss`, no TCTI set), as the probe's
  reason: `tpm2_getcap failed: ERROR:tcti:src/tss2-tcti/tcti-device.c:421:Tss2_Tcti_Device_Init() Failed to open
  specified TCTI device file /dev/tpmrm0: Permission denied`.
- **Captured on 2026-12-01** with tpm2-tss 4.1.5 and tpm2-tools 5.7 (Fedora 44), `tpm2_getcap properties-fixed` with a
  device that doesn't exist (`TPM2TOOLS_TCTI=device:/dev/tswap-none`), stderr verbatim:

  ```
  ERROR:tcti:src/tss2-tcti/tcti-device.c:455:Tss2_Tcti_Device_Init() Failed to open specified TCTI device file /dev/tswap-none: No such file or directory 
  ERROR:tcti:src/tss2-tcti/tctildr-dl.c:149:tcti_from_file() Could not initialize TCTI file: device 
  ERROR:tcti:src/tss2-tcti/tctildr.c:477:tctildr_init_context_data() Failed to instantiate TCTI 
  ERROR: Could not load tcti, got: "device:/dev/tswap-none"
  ```

  (each `ERROR:tcti` line ends with a space); with a mode-000 file as the device, the first line ends
  `: Permission denied ` the same way.
- The existing fixture (`ChipProbeTests.cs:38`) spells it `Failed to open device file /dev/tpmrm0: Permission denied`
  (an older tpm2-tss wording, kept recognised).
- The `conf == NULL` branch, reached only when a user sets `TPM2TOOLS_TCTI=device` with no path, logs
  `Failed to open default TCTI device file %s: %s` at WARNING level (tpm2-tss 3.x and 4.x); recognised too.

`strerror` is translated under a non-English `LC_MESSAGES` (glibc: `Keine Berechtigung`). On Fedora 44
`/dev/tpmrm0` is `root:tss 0660` and `/dev/tpm0` `tss:root 0660` (checked: `ls -l`): joining group `tss` opens
`/dev/tpmrm0` only, so only a denial on `/dev/tpmrm0` gets the group advice.

The rule, over **every** stderr line, each trimmed of white space at both ends, with the culture-invariant, ordinal
regex `Failed to open (?:specified |default )?(?:TCTI )?device file (/dev/tpm(?:rm)?[0-9]+): (Permission denied|No such file or directory)$`
(the match may start anywhere in the line; the reason must end it):
- some line matches with `/dev/tpmrm<N>` and `Permission denied`: **denied**, naming the first such device;
- else at least one line matches and every match says `No such file or directory`: **missing**;
- else (no match, a translated reason, any other errno, text after the reason, a denial on `/dev/tpm0` only): **today's
  text**, unchanged.

### Design

`LinuxTpmProbeOutcome.From(int exitCode, string stderr)` keeps its signature and today's text for exit 0, for an empty
stderr and for the "today's text" case. New texts in `LinuxTpmProbeOutcome`: the missing text a `const string`, the denied
text a format built per call (a static method or a `const` format with the device filled in):
- denied: `$"TPM found, but you can't open {device} (permission denied): add yourself to its group (tss on most distributions) with 'sudo usermod -aG tss $USER', then log out and in again"`;
- missing: `"no TPM found (no TPM device under /dev)"`.

New `internal static string? Detail(int exitCode, string stderr)` (null for exit code 0, as `From` gives no reason
there): the line that decided, trimmed: for denied, the
first line that matched with `Permission denied` on `/dev/tpmrm<N>`; for missing, the first line that matched; null for
today's text (it already holds the first line). The raw line goes behind the
global verbose flag (`-v`, `CommandContext.Verbose`, `:204`), which exists:
- `MachineChip` (`ChipProbe.cs:11`) gets a third positional parameter `string? Detail = null` (existing
  `new MachineChip(a, b)` calls compile unchanged).
- `Tpm2ToolsInterop.Probe()` returns `(bool Available, string? Reason, string? Detail)` (one `tpm2_getcap` run, `From`
  and `Detail` on its result; the tools-missing path gives `Detail` null); `LinuxTpmHardwareService.Probe()`
  (`LinuxTpmHardwareService.cs:47`) and `HardwareServices.LinuxTpmProbe()` (`HardwareServices.cs:118`) pass the
  triple on (no test calls any of the three); `ChipProbe.ProbeLinuxTpm` (`ChipProbe.cs:50`) and a new `FromLinuxProbe`
  build the `MachineChip` with it. The Windows and Secure Enclave paths are unchanged.
- `GuidedInit.cs:156-157`: inside the existing `if (chip.Backend is null)`, after the "not available" line,
  `if (ctx.Verbose && chip.Detail is { } detail) c.Out.WriteLine($"    tpm2_getcap: {detail}");`.
- Test support (a named change, no assertion): `FleetMachine` gets `public bool Verbose { get; set; }`, and
  `Context` (`FleetMachine.cs:188-190`) sets `Verbose = Verbose` instead of `false`.

### Tests

`ChipProbeTests.LinuxTpmProbe_ReportsWhyNot`: **the second `Assert.Equal` (`:36-38`) changes** (the first, `:35`, stays) its expected value to
`(false, "TPM found, but you can't open /dev/tpmrm0 (permission denied): add yourself to its group (tss on most
distributions) with 'sudo usermod -aG tss $USER', then log out and in again")`, same input. Its other three
assertions are unchanged.

`LinuxTpmProbe_ThroughTheProbe(string stderr, ...)` (new theory in `ChipProbeTests`): runs **the probe's own path**,
`Tpm2ToolsInterop.Probe()` under `Tpm2ToolsInterop.UseRunner(...)` (`:434`), the runner answering `tpm2_getcap` with
`new TpmToolRun(1, [], stderr)`; assert the `Reason` and `Detail` it returns (a `[LinuxFact]`-style `[LinuxTheory]` if
`Probe` carries `[SupportedOSPlatform("linux")]`). The stderr inputs are the recorded texts above, each line as recorded
(trailing spaces and `\n` endings kept); where a row needs another device, only the device path is changed, and the
row says so:

| # | stderr | Reason | Detail |
|---|---|---|---|
| 1 | #461's line (`...tcti-device.c:421:Tss2_Tcti_Device_Init() Failed to open specified TCTI device file /dev/tpmrm0: Permission denied`), then `ERROR: Could not load tcti, got: "device"` | denied, `/dev/tpmrm0` | #461's line |
| 2 | the captured four lines with `/dev/tswap-none` → `/dev/tpmrm0`, then the same four with `/dev/tpm0` | missing | the first line, trimmed |
| 3 | the captured `Permission denied` form for `/dev/tpmrm0`, then the captured `No such file or directory` form for `/dev/tpm0`, then the loader's three lines (the usual shape: no `/dev/tpm0` beside a resource manager) | denied, `/dev/tpmrm0` | the first line, trimmed |
| 4 | the captured `No such file or directory` form for `/dev/tpmrm0`, then the `Permission denied` form for `/dev/tpm0` | today's text (only `/dev/tpm0` denied) | null |
| 5 | `WARNING:tcti:src/tss2-tcti/tcti-device.c:440:Tss2_Tcti_Device_Init() Failed to open default TCTI device file /dev/tpmrm0: Permission denied` | denied, `/dev/tpmrm0` | that line |
| 6 | row 1's line with `Keine Berechtigung` | today's text with that line | null |
| 7 | row 1's line with `Device or resource busy` | today's text | null |
| 8 | row 1's line with ` (retrying)` after `Permission denied` | today's text | null |
| 9 | `ERROR: Could not load tcti, got: "device"` alone | today's text | null |
| 10 | row 3's two device lines swapped (the `/dev/tpm0` missing line first, the `/dev/tpmrm0` denied line second) | denied, `/dev/tpmrm0` | the `/dev/tpmrm0` line, trimmed |
| 11 | row 1's line with `Failed to open TCTI device file` (some tpm2-tss 3.x builds) | denied, `/dev/tpmrm0` | that line |

`GuidedInitTests` (two new tests, the machine's `ChipOverride` returning `new MachineChip(null, "<the denied text>",
"ERROR:tcti:x")`, `Verbose` set on the `FleetMachine` for the first, the guided init run as the file's other tests run
it, on Linux): with `Verbose` stdout contains `    tpm2_getcap: ERROR:tcti:x`; without it, stdout doesn't contain
`ERROR:tcti:x`, and both contain `(not available: TPM found, but you can't open`.

Break it once:
- Drop the `Permission denied` branch (denied falls to today's text). The changed `:36-38` assertion and rows 1, 3
  and 5 must fail.
- Look at the first line only. Rows 4 and 10 must fail.
- Don't trim lines. Rows 2 and 3 must fail (the captured lines end with a space).
- Drop `default TCTI ` from the regex. Row 5 must fail.
- Drop the `$` anchor. Row 8 must fail.
- Drop the `ctx.Verbose &&` guard. The test without `Verbose` must fail.

Docs: `docs/portable.md:51`, "Without access, tswap says "no TPM found or no access to it"." becomes "Without access,
guided init says the TPM was found but can't be opened, and gives that command; `tswap -v init` also shows
tpm2-tools' own line."

Platforms: Linux only at run time (`ChipProbe.Detect`); the mapping runs on every OS, the probe-path theory on Linux.
Release note: "Guided init on Linux now says when the TPM exists but you can't open it, and how to get access (`sudo
usermod -aG tss $USER`, then log in again), instead of tpm2-tools' raw error; `-v` still shows that line (#461)."

## Task 7: moved to brief T68

Moved, as it stood after this brief's review round 4, to `docs/briefs/t68-broker-program-placeholders.md` on branch
`brief/t68` (controller ruling 2026-12-01: one task kept reopening the whole brief). Nothing of it is built here. T68
is built after this brief's implementation merges; it relies on Task 3's check and shares files with Tasks 2 and 3.

## Task 9 (#471): the TPM tests run only against a simulator or on purpose (Linux and Windows)

Independent of every other task: it shares no file with them (its attributes go in a new file, not
`PlatformFacts.cs`, which Task 5 edits). Any order before Task 8.

### What is wrong

The `Category=Tpm` classes (`LinuxTpmEccPrimaryTests.cs:25`, 9 tests; `LinuxTpmHardwareServiceTests.cs:26`, 11;
`LinuxTpmPasswordTests.cs:26`, 8) use plain `[Fact]`. `./runtests.sh` and `--unit` filter the category out
(`runtests.sh:32`, `:53`), but an unfiltered `dotnet test` runs them, and with no `TPM2TOOLS_TCTI` tpm2-tools reaches
the machine's real TPM (Task 6's evidence: the default loader opens `/dev/tpmrm0`). The wrong-password tests count
against its dictionary-attack counter (#471: 3 of 31 after one such run on 2026-12-01), and
`LockoutProbe_ReadsTheFlag` (`LinuxTpmPasswordTests.cs:199-204`) assumes swtpm's empty lockout auth. The YubiKey and
FIDO2 suites are gated by variables (`YubiKeyHardwareFido2Tests.cs:23`); these aren't. `./runtests.sh --tpm`
(`:41`) sets nothing. The same holds for the Windows TPM classes (`Category=TpmWindows`: `WindowsTpmHardwareServiceTests.cs:32`,
14 tests; `WindowsTpmPasswordTests.cs:21`, 3, whose header says "Don't run this class in a loop": its
`WrongPassword_RightMessage` spends a try of Windows' TPM lockout), plain `[Fact]` too (controller ruling 2026-12-01:
gate them the same way). CI filters both categories out (`.github/workflows/ci.yml:122`, `release.yml:81`) and runs
neither, so CI needs no change.

### The TCTI string (parser-first)

tpm2-tools takes `TPM2TOOLS_TCTI` and hands it to `Tss2_TctiLdr_Initialize`, which reads `name[:config]`: the name is
the text before the first `:` (all of it when there is none), a short name (`device`, `tabrmd`, `swtpm`, `mssim`,
`libtpms`, `cmd`, `pcap`, `spi-…`, `i2c-…`) becomes `libtss2-tcti-<name>.so.0`, and a name may also be a library file
name or path. A simulator is exactly one of these names, compared ordinally (the library names are file names,
case-sensitive on Linux): `swtpm`, `mssim`, `libtpms`, `libtss2-tcti-swtpm.so`, `libtss2-tcti-swtpm.so.0`,
`libtss2-tcti-mssim.so`, `libtss2-tcti-mssim.so.0`, `libtss2-tcti-libtpms.so`, `libtss2-tcti-libtpms.so.0`. Anything else
is not: `device` and `tabrmd` (a real TPM), `cmd` (runs any command), `pcap` (wraps another TCTI, `pcap:device:…`), a
path to a library, a different letter case, white space around the name, and an empty value.

### Design

New `TswapTests/TpmFacts.cs`:

```csharp
/// <summary>Issue #471: whether the Linux TPM tests may run, and on what.</summary>
internal static class TpmGate
{
    public const string RealTpmVariable = "TSWAP_TEST_REAL_TPM";
    public const string SkipText = "Uses a TPM: set TPM2TOOLS_TCTI to a simulator (swtpm:..., mssim:... or libtpms:...; " +
        "./runtests.sh --tpm sets swtpm) or TSWAP_TEST_REAL_TPM=1 to use this machine's TPM (the tests that fail an " +
        "authorisation or read the lockout still need a simulator).";
    public const string SimulatorOnlyText = "Needs a TPM simulator (TPM2TOOLS_TCTI=swtpm:..., mssim:... or libtpms:...): " +
        "it drives the TPM's dictionary-attack counter or reads its lockout auth.";
    internal static bool IsSimulator(string? tcti);                         // the rule above
    internal static string? SkipReason(Func<string, string?> env, bool linux, bool simulatorOnly);
    public const string NotLinuxText = "Linux TPM tests run on Linux only.";
    public const string NotWindowsText = "Windows TPM tests run on Windows only.";
    public const string WindowsSkipText = "Uses this machine's TPM (Windows has no TPM simulator tswap can use): set " +
        "TSWAP_TEST_REAL_TPM=1 (./runtests.sh --tpm-windows does) to run it; its wrong-password test counts against " +
        "Windows' TPM lockout.";
    internal static string? WindowsSkipReason(Func<string, string?> env, bool windows);
}
public sealed class TpmFactAttribute : FactAttribute { ... }               // Skip = SkipReason(Environment.GetEnvironmentVariable, OperatingSystem.IsLinux(), false)
public sealed class TpmTheoryAttribute : TheoryAttribute { ... }           // the same
public sealed class TpmSimulatorFactAttribute : FactAttribute { ... }      // simulatorOnly: true
public sealed class TpmWindowsFactAttribute : FactAttribute { ... }        // Skip = WindowsSkipReason(Environment.GetEnvironmentVariable, OperatingSystem.IsWindows())
```

`WindowsSkipReason`: off Windows (`windows` false), `NotWindowsText`; null when
`env("TSWAP_TEST_REAL_TPM")` is exactly `"1"`; otherwise `WindowsSkipText`.

`SkipReason`: off Linux (`linux` false), `NotLinuxText` (its own constant, so the test of that row asserts a value on
every OS); null when
`IsSimulator(env("TPM2TOOLS_TCTI"))`; with `simulatorOnly` false, also null when `env("TSWAP_TEST_REAL_TPM")` is exactly
`"1"`; otherwise `SimulatorOnlyText` or `SkipText`.

- Every `[Fact]` in the three Linux classes becomes `[TpmFact]`, except six that become `[TpmSimulatorFact]`:
  `AuthValue_IsTheRaw32Bytes` (its empty-auth `tpm2_unseal`, asserting `0x98E`, is a counted failure),
  `WrongPassword_OneTpmAttempt_RightMessage`, `StrippedHeader_StillNeedsThePassword`,
  `StrippedHeader_V020RsaSlot_StillNeedsThePassword` (each fails an authorisation), `LockoutProbe_ReadsTheFlag` and
  `Lockout_RightMessage` (their `[Fact]` lines: `LinuxTpmPasswordTests.cs:84`, `:112`, `:167`, `:185`, `:199`, `:206`). No assertion
  changes; `Lockout_RightMessage`'s own swtpm check and early return (`:210-214`) go (the attribute replaces them, and
  the early return reported a skip as a pass). The constructor's swtpm check (`:34-35`) becomes
  `TpmGate.IsSimulator(...)`.
- Every `[Fact]` in the two Windows classes becomes `[TpmWindowsFact]` (17 tests). No assertion changes.
- `runtests.sh --tpm` (`:41`): when neither `TPM2TOOLS_TCTI` nor `TSWAP_TEST_REAL_TPM` is set, `export
  TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=2321"` (the same string the docs change below quotes, replacing
  `swtpm:port=2321` in `LinuxTpmPasswordTests`' header and `hardware-backends.md:1060`) and print to stderr `==> TPM tests against swtpm at 127.0.0.1:2321
  (TPM2TOOLS_TCTI). Start it first (docs/design/hardware-backends.md, "Dev/test"), or set TSWAP_TEST_REAL_TPM=1 to
  use this machine's TPM.`; a value already set is kept. The header comment (`:10-12`) says so.
- `runtests.sh --tpm-windows` (`:44`): the flag is the explicit request, so when `TSWAP_TEST_REAL_TPM` is unset it
  exports `TSWAP_TEST_REAL_TPM=1` and prints to stderr `==> Windows TPM tests against this machine's TPM
  (TSWAP_TEST_REAL_TPM=1); one test spends a try of its lockout.`; the header comment (`:13-15`) says so.

### Tests (new `TswapTests/TpmGateTests.cs`, plain `[Fact]`/`[Theory]`: they run everywhere, in `--unit`)

`SkipReason` with a fake environment (a dictionary), `linux: true` unless the row says otherwise:

| # | `TPM2TOOLS_TCTI` | `TSWAP_TEST_REAL_TPM` | `simulatorOnly` | Outcome |
|---|---|---|---|---|
| 1 | unset | unset | false | `SkipText` |
| 2 | `swtpm:port=2321` | unset | false | null |
| 3 | `swtpm` | unset | false | null |
| 4 | `mssim:host=localhost,port=2321` | unset | false | null |
| 5 | `libtpms:/tmp/state` | unset | false | null |
| 6 | `libtss2-tcti-swtpm.so.0:port=2321` | unset | false | null |
| 7 | `device:/dev/tpmrm0` | unset | false | `SkipText` |
| 8 | `device` / `tabrmd` / `cmd:swtpm socket ...` / `pcap:swtpm:port=2321` / `SWTPM:port=2321` / ` swtpm` / `swtpmx:port=1` / `/usr/lib64/libtss2-tcti-swtpm.so.0` / empty | unset | false | `SkipText` |
| 9 | unset | `1` | false | null |
| 10 | `device:/dev/tpmrm0` | `1` | false | null |
| 11 | unset | `true` / `yes` / ` 1` | false | `SkipText` |
| 12 | `device:/dev/tpmrm0` | `1` | true | `SimulatorOnlyText` |
| 13 | `swtpm:port=2321` | `1` | true | null |
| 14 | `swtpm:port=2321`, `linux: false` | unset | false | `NotLinuxText` |

`WindowsSkipReason` (same file): `windows: true` with `TSWAP_TEST_REAL_TPM` unset → `WindowsSkipText`; `1` → null;
`true`, ` 1`, `0` → `WindowsSkipText`; `windows: false` with `1` → `NotWindowsText`; `TPM2TOOLS_TCTI=swtpm:port=2321`
alone → `WindowsSkipText` (no simulator counts on Windows).

`EveryTpmTest_IsGated` (`[Fact]`): by reflection over the test assembly, every method carrying a `FactAttribute` (or a
subclass) in a type with `[Trait("Category", "Tpm")]` carries `TpmFactAttribute`, `TpmTheoryAttribute` or
`TpmSimulatorFactAttribute`; at least 28 such methods are found; the six named above carry `TpmSimulatorFactAttribute`;
and every such method in a type with `[Trait("Category", "TpmWindows")]` carries `TpmWindowsFactAttribute` (at least 17).

"Skips without spawning `tpm2_*`": xUnit never constructs a test class for a skipped test, and `TpmDeviceCollection`
(`LinuxTpmPasswordTests.cs:236-239`) has no fixture, so with both rules pinned nothing runs. Evidence in the commit
message, run once by hand: a folder of fake `tpm2_getcap`, `tpm2_createprimary`, `tpm2_create`, `tpm2_load`,
`tpm2_unseal`, `tpm2_flushcontext` and `tpm2_dictionarylockout` scripts that each `touch` a marker file; `env -u
TPM2TOOLS_TCTI -u TSWAP_TEST_REAL_TPM PATH=<that folder>:$PATH dotnet test TswapTests --no-build --filter
Category=Tpm` reports 28 skipped and 0 run, and the marker file doesn't exist. Then remove the folder.

Break it once:
- `SkipReason` returns null always. Rows 1, 7, 8, 11, 12 must fail.
- `IsSimulator` uses `StartsWith("swtpm", StringComparison.Ordinal)`. Row 8's `swtpmx:port=1` must fail.
- `TSWAP_TEST_REAL_TPM` compared ignoring case and trimmed. Row 11 must fail.
- One `[TpmFact]` back to `[Fact]`, then one `[TpmWindowsFact]` back to `[Fact]`. `EveryTpmTest_IsGated` must fail
  each time.
- `AuthValue_IsTheRaw32Bytes` as `[TpmFact]`. `EveryTpmTest_IsGated` must fail.
- `WindowsSkipReason` returns null always. Its unset row must fail.
- `simulatorOnly` ignored. Row 12 must fail.

Docs: `docs/design/hardware-backends.md:600-601` and `:1052-1064`: "The tests run only when `TPM2TOOLS_TCTI` names a
simulator (`./runtests.sh --tpm` sets swtpm at 127.0.0.1:2321) or `TSWAP_TEST_REAL_TPM=1` is set (#471); the six that
fail an authorisation or read the lockout need a simulator always." `:995` (Windows TPM): "The `Category=TpmWindows`
tests run only with `TSWAP_TEST_REAL_TPM=1` (`./runtests.sh --tpm-windows` sets it; #471)." The last sentence of the
Dev/test section (`:1063`, "Never point these tests
at the machine's real TPM...") stays.

Platforms: Linux (the gated tests); `TpmGateTests` run on all three OSes. Release note: none (tests only).

## Task 8 (#443): ValueKinds.Classify only for a new version (implement after T60 merges)

Written against `origin/brief/t60` at 6b1e9cd (checked again at 665edaf, its head on 2026-12-01: the cited lines are
unchanged); after the merge (File ownership above) find each place by the member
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

## Out of scope

- #468.
- Other culture-sensitive calls (`Prompt.cs:181` lower-cases hex, which holds no `I`; string comparisons without a
  `StringComparison`); enabling CA1304/CA1311 project-wide. Propose an issue in the report.
- An MSYS2 program elsewhere than beside `msys-2.0.dll` (T55 amendment 11, unchanged); Cygwin programs
  (`cygwin1.dll`); a copy of WSL's launcher placed in the shape of Git's launcher (declared in Task 2's docs).
- A non-English `LC_MESSAGES` for Task 6's probe: a translated `strerror` keeps today's text (fail safe); running
  `tpm2_getcap` under `LC_ALL=C` would change the shared tool runner (`Tpm2ToolsInterop.Start`), not done here.
- A stderr hint from `installscript` itself when the current folder isn't the binary's. The Windows copy into
  WindowsApps stays an in-place `Copy-Item` (the bash scripts copy and rename); not changed here.
- Broker templates whose placeholder is data a program runs as code (`psql -f {f}`, `git -C {repo}` with its hooks)
  or a program in no list: brief T68's (its Out of scope and proposed issue).
- `Validation.cs:844`'s wording ("msys-2.0.dll beside it") and the padded-wrapper reason's "Windows starts …" under
  the broker: both are `run`'s pinned texts; a later wording brief.
- The bash templates' non-ASCII text (Linux and macOS: bytes, not transcoded).

## Report

Give, per task: the commit sha, each test's first failure (quoted), each break-it-once mutation and the test that
failed under it, and the `./runtests.sh --unit` summary line; at the end, the full `./runtests.sh` summary. Also:
Task 2's `objdump -p` lines for the built images and the Release binary size before and after; the release-note
lines above (one per issue; "none" for #443); and the proposed issue (culture-sensitive calls and
CA1304/CA1311). Task 3: list every existing template in the repository's tests and docs that its check now refuses
(expected: none). The broker placeholder issue and its examples are brief T68's.

## Amendment history

- **Owner and controller answers, 2026-12-01.** #465: the Windows script falls back to the first `tswap.exe` on `PATH`
  (its path printed) and skips the copy when that is the installed copy, so a reinstall from `PATH` still works; tests
  for beside, on `PATH`, installed and none (controller). The Linux/macOS bash quoting stays in Task 5 (controller).
  The PEReader size is reported, no limit (controller). #461 sanctioned (owner): the stub became Task 6, with the
  `ChipProbeTests.cs:36-38` assertion change. A placeholder where a caller could choose the program is refused at load
  (owner): new Task 7, reusing `run`'s walks, after Tasks 2 and 3; #443 renumbered to Task 8.
- **Controller ruling, 2026-12-01: interpreters in Task 7.** A placeholder at an interpreter's script, module or code
  position, or before its script, is refused at load (rule D, reusing `run`'s interpreter list and inline-code walks;
  where the script can't be located, everything after the interpreter is refused); rows I1-I14 and IL1-IL5; the
  BROKER.md bullet names the accepted over-refusals. The Out of scope item and its proposed issue are gone.
- **Brief round 2 (GLM r1 + MiMo r1, both not ready; folded 2026-12-01).** GLM C1: Task 6's evidence is now what
  tswap's probe receives: #461's own line (the default TCTI loader passes `/dev/tpmrm0` as a configuration, so the
  "specified" branch is the real one, as MiMo M1 also read) and stderr captured with tpm2-tss 4.1.5; the regex also
  takes `default TCTI` (both reviewers), lines are trimmed (the captured lines end with a space), a denial on
  `/dev/tpm0` alone keeps today's text (`tss:root` there, so the group advice would be wrong), and a theory runs
  `Tpm2ToolsInterop.Probe()` under `UseRunner`. GLM I1: the stream form also catches `IOException` (lazy section
  reads) and disposes the reader. GLM I2: the PowerShell test cuts before `if ($CopyBinary)`. GLM I3 and MiMo I1/I2:
  rules E (nested subcommands), C extended to interpreters, F (sudo's folder options, chroot's folder) and G (programs
  `run` doesn't model, `java`/`dotnet`/`go`/`cargo` included); `npm install {pkg}` is now refused. GLM I4: rule D's
  `;`/`+` region end dropped (unobservable), its break-it-once replaced by an over-refusal one. MiMo I3: the bash test
  extracts the whole assignment. Minors folded: GLM M1 (scripts.md:49; `Validation.cs:844` recorded), M2, M3, M4, M6,
  M7, M8 (`-{flag}`), M9, M10 (Task 3 names #445; the parenthetical left the message), M12; MiMo M2, M3, M4
  (`FleetMachine.Verbose`), M5, M6, M7, M8, M9. Rebutted or declined: GLM C1's premise that the probe's real line is
  the "default TCTI" one (#461's line from tswap's own probe says "specified"); GLM M5 (atomic copy: pre-existing,
  Out of scope); GLM M11 (proposed as an issue); MiMo M10 (pinned `run` text). Rule B's `run` sentinel removed (rule E
  covers every subcommand slot it caught).
- **Brief round 3 (GLM r2 ready + MiMo r2 not ready; folded 2026-12-01).** GLM I1 (controller: fold, fail closed): a
  negative import-directory RVA or size, or a section whose data runs past the stream, gives "not MSYS2" before any
  `GetSectionData`; hostile rows for the directory RVA and a 2 GB section. MiMo I1 (controller: fold): rule H refuses
  a placeholder in any `ssh` option value other than `-l`, `-p`, `-i`, `-L`, `-R`, `-D`, `-W` (every `-o` spelling,
  `-F`, `-J`, `-I`, `-S`, …) and a dash-capable word after `ssh`; rule F gains `rsync -e`/`--rsh`/`--rsync-path` and
  dash words after `rsync`. MiMo I2, **controller ruling: keep the known-launcher list; unknown programs stay
  allowed** (refusing after every unmodelled program would refuse nearly every real template, and templates are the
  operator's own): `ProgramRunners` extended with MiMo's and GLM's names, `scp`, `sftp`, a `qemu-*` pattern and a
  wider loader pattern; the other named launchers were already covered (listed in rule G); BROKER.md and the threat
  model state the residual ("tswap refuses placeholders where a program it knows would run a caller-chosen program or
  code; it can't know every program that runs another program: review your templates"). New Task 9 (#471, controller):
  the Linux TPM tests skip unless `TPM2TOOLS_TCTI` names a simulator or `TSWAP_TEST_REAL_TPM=1`; `--tpm` sets swtpm.
  Minors folded: GLM M1 (a break-it-once that can fail), M2 (Task 1's invariant-mode precondition), M3 (the Release
  publish is the AOT gate), M4, M5 (install.md wording; the upgrade change in the release note and the "already
  installed" line), M6 (`BashOut`, stdout + stderr), M7, M8 (`TCTI device file` wording, row 11), M9, M10, and the
  whole-`broker.json` refusal in Tasks 3 and 7's release notes; MiMo M1 (exact `Installed to` text), M2
  (`WindowsTheoryAttribute`), M3 (rule E "before or after k"), M4, M5, M6 (temp folders deleted), and two citation
  drifts (`CommandRegistry.cs:55-59`, `install.md:314-315`). MiMo M7: no change (the rows are already conditional and
  the names checked are written to the test output).
- **Brief round 4 (GLM r3 + MiMo r3, both not ready; folded 2026-12-01).** MiMo I1: round 2's dash rule refused two
  existing templates (`BrokerSandboxTests.cs:570`, `--name={who}`; `BrokerTemplateCallTests.cs:417`, `--to={branch}`).
  Rather than move their placeholders, `dashWords` now means a word whose option name the caller can choose (a literal
  `-` prefix with no `=`, or a dash-allowed argument reachable through empty-matching ones, GLM M5); both load (L13, L14),
  so no test input or assertion changes and the Report's "expected: none" holds. MiMo I2: the Task 2 guard is on the raw
  extent (`PointerToRawData + SizeOfRawData`), so the `SizeOfRawData` row gives false; the allocation claim is corrected
  (MiMo M3). MiMo I3 (controller): Task 9 gates `Category=TpmWindows` too (`TSWAP_TEST_REAL_TPM=1`;
  `--tpm-windows` sets it; CI runs neither category, so no CI change). GLM I1: `AuthValue_IsTheRaw32Bytes` is the sixth
  simulator-only test. GLM I2 (controller: fail closed): rule F refuses a placeholder in sudo's `VAR=value` operand (R37,
  R38). Minors: GLM M1 (six members), M2 and MiMo M2 ("second" `Assert.Equal`; constructor check at `:34-35`; the
  Trait line is `:26`, as cited), M3 (`BROKER.md:722`), M4 (attached allowed ssh values; what `-l`/`-L`/`-R`/`-D`/`-W`
  still allow), M6 (rule G patterns ignore case), M7 (other install paths declared), M8 (`pip`, `pip3`; the proposed
  issue's examples); MiMo M4 (`docker build -f {f}` in the docs and the issue), M5 (a drive-path regex), the test-code
  changes listed in the rules paragraph, and the `Detail` line's placement. Rebutted: MiMo M1 (`npx` is not in
  `SubcommandTools`, `Validation.cs:1111-1114`; it is an untrusted wrapper, so rule A's every-later-word scan
  (`:1043-1046`) catches R6). No change: GLM M9 (the boxes are today's format, and the heading says "at least one").
- **Brief round 5 (GLM r4 + MiMo r4, both not ready; folded 2026-12-01). Task 7 moved to brief T68** (controller ruling:
  one task kept reopening the brief); its number is kept free, and its findings (GLM I1, M1-M5; MiMo I-1, I-2, M-2, M-3)
  are folded in T68's round 1. GLM I2: Git's launcher shape now reads the imports of the file that parses the command
  line (`usr\bin\<the launcher's name>`, which must exist), fail closed; two new rows, a named fixture addition
  (`usr\bin\sh.exe`), the security-model sentence rewritten. Minors folded: GLM M6 (Task 9's off-platform texts are
  constants, so those rows assert on every OS), M7 (`Detail` is the deciding line; row 10), M9 (`PeImports` all
  internal), M10 (stop and report if `-File` doesn't take the `[1]` path); MiMo M-1 (`[WindowsTheory]`), M-4 (a negative
  `PointerToRawData` or `SizeOfRawData` gives null; a row), M-5 (T60 checked again at 665edaf), M-6 (install.md
  wording). Rebutted: GLM M8, since the header's "run it in the shell that wrote it" and `AGENTS.md:28` are the
  controller's chosen text for #465 (its first instruction for this brief) and still true advice.
- **Brief round 6 (MiMo r5 break-it-once; final, 2026-12-01).** On 34422f6, GLM r5: ready; MiMo r5: ready once its
  Important 1 is folded. Folded: Important 1 (Task 2's launcher break-it-once names the exact conjuncts and rows, and the
  `FileExists(target)` half has its own mutation, which fails the planted-launcher row). Minors folded: 1 (where `native` sits), 2 (stop and report on the real-machine `Assert.False` rows),
  3 (temp folder deleted), 4 (the denied text is built per call; `Detail` is null at exit 0), 5 (Task 6's rows in
  order; the simulator-only tests cited by their `[Fact]` lines), 6 (`hardware-backends.md:1063`), 7 (the installed
  row compares the path ignoring case), 9 (the security-model sentence says "loads the MSYS2 runtime at startup"), 10
  (one swtpm string). Not folded: 8 (the list of `run` texts carried into broker messages belongs to the later wording
  brief already in Out of scope). No further review round (controller).
