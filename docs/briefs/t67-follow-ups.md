# Brief T67: follow-ups for 0.3.3: culture-free command words, MSYS2 by import table, bash.exe and placeholders at program positions in broker templates, init's checklist, an ASCII Windows install script, the TPM permission message, gated TPM tests, lazy ValueKinds (#464, #426, #445, #460, #465, #461, #471, #443)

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
2, 5, 8). Task 9 changes test attributes (`[Fact]` to gated ones) and removes one early return that reported a skip as a
pass (`LinuxTpmPasswordTests.cs:210-214`); no assertion. If any other existing test fails on an assertion, stop and list it. No message and no custom test failure
text contains a secret value.

**Test first, every task:** for each test below, write the test, run it and quote the failure, then write the code.
Where a test pins behaviour that already holds (named in its task), it passes as soon as it is written; then its
break-it-once mutation is the evidence: quote the failure under the mutation instead. Where a task changes only
comments or docs, show the grep that proves the result.

**One task per issue; each commit closes its issue** (`Closes #n`), except Task 7, which has no issue ("found while
writing T67", owner ruling 2026-12-01: fixed here, no separate issue). Order: Tasks 1 to 6 in any order (suggested 1,
2, 3, 4, 5, 6, 9); **Task 7 after Tasks 2 and 3** (it shares a file with each, below); Task 9 (#471) is independent
and shares no file; **Task 8 last, and after T60** (below).

## File ownership and order

Files two tasks of this brief share (no other file is shared):

| File | Tasks | What each changes |
|---|---|---|
| `TswapCore/Validation.cs` | 2, then 7 | Task 2 one call at `:947`; Task 7 adds six `internal` members after `ProgramPositions` (`:296`) |
| `TswapCore/Broker/Templates/BrokerTemplatePolicy.cs` | 3, then 7 | Task 3 the check at `:264-266`; Task 7 a new check after the arguments are parsed (after `:304`) and one private method |
| `TswapTests/BrokerTemplateConfigTests.cs` | 3, then 7 | new tests each |
| `docs/BROKER.md` | 3, then 7 | a bullet each after `:723` |
| `docs/broker-threat-model.md` | 3, then 7 | a sentence each at `:529-531` |

Files other briefs also edit:

| File | Task | Lines here | The other brief |
|---|---|---|---|
| `TswapCli/Commands/RunCommand.cs` | 2 | `:296` (one call) | T60 edits `:138-145` (the `CommandValues` initialiser); a text merge |
| `TswapCli/Commands/InitCommand.cs` | 4 | `:557-565` | T61 (brief only so far) will edit `:496-510` (`init --vault-dir`'s config); a text merge |
| `TswapCore/Keyring/RecordWrites.cs`, `TswapCore/RecordVaultStore.cs`, `TswapTests/RecordWritesTests.cs` | 8 | see Task 8 | T60 changes all three (on `origin/brief/t60`); T61 will change the first two after T60 |

No open brief edits `Validation.cs` now (T60's branch doesn't touch it). **Task 8** starts only after T60 is on
`origin/main`: then `git fetch origin && git merge origin/main` into `brief/t67` (a merge, AGENTS.md; stop and report
on a conflict), and build Task 8 on what T60 merged. If Tasks 1 to 7 and 9 are done and T60 hasn't merged, stop and report;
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
| Task 7 (no issue) | A template placeholder is refused in argv[0] only (`BrokerTemplatePolicy.cs:238-239`); the argv checks see the rest with placeholders as literal text (`:265`), so `["/usr/bin/timeout", "5", "{prog}"]` loads and the caller picks the program. Found while writing T67. |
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
    any section's raw extent, `PointerToRawData + SizeOfRawData` (computed as `long`), runs past the end of the
    stream (fail closed: a file whose sections claim more bytes than it holds is not a well-formed program; `PEReader`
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
  - `public static bool ImportsMsys2(string path)`: opens `new FileStream(path, FileMode.Open, FileAccess.Read,
    FileShare.ReadWrite | FileShare.Delete)` and calls the stream form; `IOException` and `UnauthorizedAccessException`
    give false (opening the file; the stream form handles the rest). No other catch.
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
  existing row keeps its outcome. `BashLauncherRefusalTests.Win32Probe` (`with`) keeps it. `Rows` gets a sixth column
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
| same theory (hostile values) | the import directory's RVA `0xFFFFFFFF`; its RVA `0x80000000`; a section with `VirtualSize` and `SizeOfRawData` both `0x7FFFFFFF`; `msys-2.0.dll`'s Name RVA `0xFFFFFFFF`; its Name RVA `0x80000000`; a Name RVA inside the headers (below the section's RVA); the section's `SizeOfRawData` `0x7FFFFFFF` (past the end of the file) | false, no exception |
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
  passes the MSYS2 test." with "A copy named `bash.exe` with a `msys-2.0.dll` planted beside it is refused (#426: the
  program must import that DLL), but one placed as `bin\bash.exe` in a folder whose `usr\bin` holds `msys-2.0.dll`,
  the shape of Git's launcher, still passes."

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
`GetBlockedInvocation` does today: not refused by this task; Task 7 refuses it.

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
| `ThePowerShellScript_FindsTheBinary(string shell, string where)` (`InstallScriptUpgradeTests`, `[WindowsFact]` per row; `shell` `powershell` or `pwsh`; `where` as below) | a fresh temp folder `S` = `<temp>\Björn [1]` holding `installTswap.ps1`: the script's text before the line that starts `if ($CopyBinary)` (so the cut ends outside every block), then `[System.IO.File]::WriteAllText([System.IO.Path]::Combine($PSScriptRoot, 'resolved.txt'), "$Binary|$CopyBinary")`, written as ASCII; a fresh folder `P` (`<temp>\path-x`, ASCII: Windows PowerShell 5.1 writes a redirected stdout in the OEM code page, so the stdout check below must not hold a non-ASCII path; `S`'s path reaches the test through `resolved.txt`, written as UTF-8`) and a fresh `USERPROFILE` folder `U`; run `<shell> -NoProfile -ExecutionPolicy Bypass -File <script>` with the working folder another fresh temp folder, and the child's `PATH` = the shell's own folder, `%SystemRoot%\System32`, then the row's extra folder; `USERPROFILE` = `U`. Rows: **beside**: a `tswap.exe` (any bytes) in `S` and in `P`, `P` on `PATH`; **on PATH**: a `tswap.exe` in `P` only, `P` on `PATH`; **installed**: a `tswap.exe` in `U\AppData\Local\Microsoft\WindowsApps` only, that folder on `PATH` | exit 0; `resolved.txt` (read as UTF-8) is **beside**: `S\tswap.exe|True`; **on PATH**: `P\tswap.exe|True`, and stdout contains `using the one on PATH: P\tswap.exe`; **installed**: `U\AppData\Local\Microsoft\WindowsApps\tswap.exe|False` |
| `ThePowerShellScript_FindsNoBinary_Stops(string shell)` (same) | as above with no `tswap.exe` anywhere, only the shell's folder and System32 on `PATH` | exit ≠ 0; stdout + stderr contain `There is no tswap.exe in this script's folder or on PATH` (`throw` under `-File` goes to stderr); no `resolved.txt` |
| `ThePowerShellScript_CopiesOnlyWhenNotInstalled` (`InstallScriptUpgradeTests`, `[Fact]`) | `GetPowerShellScript()` | the text from `if ($CopyBinary) {` to its `} else {` contains the running-agent check (`agent\s+serve`) and `Copy-Item`; the `else` branch contains neither |
| `BashWord_TakesThePathLiterally(string name)` (`InstallScriptUpgradeTests`, `[UnixTheory]`) | `path` = `<temp>/<name>/tswap` with `name` one of: ``a$(touch <temp>/pwned)``, ``a`touch <temp>/pwned` ``, `it's`, `a"b`, `a\b`, `a!b`, `$HOME`, `a\nb` (a line feed), `Bj\u00f6rn`; for `GetBashScript(path)` and `GetMacOSScript(path)`: the assignment, the text from `BINARY=` up to the next blank line (a single-quoted path with a line feed spans two lines; in both templates a blank line follows the assignment, `:20`, `:159`), run as `bash -c "<assignment>\nprintf '%s' \"$BINARY\""` | stdout equals `path`; `<temp>/pwned` doesn't exist |
| `BashWord_APlainPath_KeepsTodaysForm` (same file, `[Fact]`) | `GetBashScript("/home/u/tswap")` | contains the line `BINARY="/home/u/tswap"` (pins existing behaviour) |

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
as below (the script is ASCII, so either shell can read the other's file, but that keeps the two lines together)." Then: "The script is plain ASCII and holds no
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
stderr and for the "today's text" case. New texts (constants in `LinuxTpmProbeOutcome`):
- denied: `$"TPM found, but you can't open {device} (permission denied): add yourself to its group (tss on most distributions) with 'sudo usermod -aG tss $USER', then log out and in again"`;
- missing: `"no TPM found (no TPM device under /dev)"`.

New `internal static string? Detail(int exitCode, string stderr)`: the first non-empty stderr line (trimmed) when
`From` gives the denied or missing text, else null (today's text already holds it). The raw line goes behind the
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
| 11 | row 1's line with `Failed to open TCTI device file` (some tpm2-tss 3.x builds) | denied, `/dev/tpmrm0` | that line |
| 10 | row 3's two device lines swapped (the `/dev/tpm0` missing line first, the `/dev/tpmrm0` denied line second) | denied, `/dev/tpmrm0` | the first line, trimmed |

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

## Task 7 (found while writing T67): a broker template can't let a caller choose the program

Owner ruling 2026-12-01: fixed in this brief for 0.3.3, no separate issue. **After Tasks 2 and 3** (shared files above).

### What is wrong

`BrokerTemplatePolicy.Validate` refuses a placeholder in argv[0] (`BrokerTemplatePolicy.cs:238-239`) and checks the rest
of argv with the placeholders left as literal text (`:265`), so `["/usr/bin/timeout", "5", "{prog}"]`,
`["/usr/bin/sudo", "./bin/{tool}"]` or `["/usr/bin/find", ".", "-exec", "{prog}", ";"]` load, and the caller picks the
program that runs. A placeholder in a wrapper's option region can do the same: with `allow_leading_dash` (checked per
call, `BrokerTemplateCalls.cs:383`) a value can be an option that takes the next word, so the command starts
elsewhere; in `wsl`'s option region a value with a space is split by wsl.exe and the rest taken as its command line
(T65); in a subcommand tool's subcommand slot (`npm {sub} {x}`) a value such as `exec` makes a later word a program.
The same holds for an interpreter's script, module or code (`["/bin/bash", "{script}"]`, `python3 -m {mod}`, `perl -M
{mod} x.pl`): the caller picks the code that runs (controller ruling 2026-12-01: included here).

### The walk that decides (parser-first)

The check reuses `run`'s walks and sets; it adds only small lists of its own: rule F's `sudo`, `chroot` and `rsync` options, rule H's seven `ssh` options whose values are allowed, and rule G's launchers `run` doesn't model. What they read (`Validation.cs`):

| Form | How the walk finds the command | A placeholder there |
|---|---|---|
| argv[0] | itself | refused already (`BrokerTemplatePolicy.cs:238`) |
| trusted wrappers (`TrustedWrappers` `:1436-1438`: sudo, doas, timeout, nice, nohup, setsid, time, stdbuf, ionice, flock, chroot, taskset, chrt) | `WrappedCommand` (`:304-327`): options skipped, the `WrapperValued` options' values skipped (`:1078-1103`), a leading positional for timeout, flock, chroot, taskset, chrt (`:1107-1108`), `sudo VAR=value` skipped | at the command: refused (rule A); in the option region: refused if the word can start with `-` (rule C), or if it is `sudo`'s `-D`/`--chdir`/`-R`/`--chroot` value or `chroot`'s folder (rule F) |
| other wrappers in `Wrappers` (`:542-553`: npx, strace, nsenter, bwrap, systemd-run, firejail, unshare, runuser, xvfb-run, …) | options not known completely: `BashLauncherWalk` rule 2 checks every later word (`:1043-1046`) | anywhere after it: refused (rule A; the walk can't locate the command, so it fails closed) |
| subcommand tools (`SubcommandTools` `:1111-1114`: uv, npm, docker, kubectl, …) | an option before the subcommand: every later word (rule 3, `:1031-1033`); an `ExecSubcommands` word (`:1116-1117`): every word after it; another subcommand: no program | after an option or an exec subcommand: refused (rule A). The walk reads only the first word after the tool (`:1031-1035`), so a nested subcommand (`uv tool run`, `docker container run`) is invisible to it: rule E refuses a placeholder in the first two words after the tool, and every placeholder after the tool when any later literal word is an exec subcommand |
| `find -exec`/`-execdir`/`-ok`/`-okdir` (`:537-538`) | the word after the option, up to `;` or `+` | refused (rule A); a dash-allowed one in find's expression: refused (rule C) |
| taskset with an option it wouldn't accept as written (`TasksetOptionsUnclean`) | every later word | refused (rule A) |
| `wsl` / `wslg` (`WalkWsl` `:1321-1360`) | after `-e`/`--exec`/`--` or `--shell-type none` | at the command: refused (rule A); as an option's value: refused (rule B's space sentinel; wsl.exe would split a value with a space) |
| `command -v` | no program | not refused |
| `ssh` (`CheckSsh` `:1703-1732`, `SshValued` `:560`) | option clusters until a valued letter (value attached or next); the first other word is the destination, any word after it a remote command (refused already) | a dash-capable word anywhere after `ssh`, or any valued option's value except `-l -p -i -L -R -D -W`: refused (rule H) |
| `rsync` (in no `run` set) | not followed (a plain program to `run`) | the value of `-e`/`--rsh`/`--rsync-path`, or a dash-capable word: refused (rule F) |
| an interpreter (`IsInterpreter`, `:1496-1499`: `python*`/`pypy*`, the `Interpreters` table `:503-526` (sh, bash, zsh, dash, ksh, mksh, ash, tcsh, csh, fish, perl, ruby, node, nodejs, bun, php, lua, julia, rscript, osascript, expect, tclsh, wish, jshell), awk, gawk, mawk, nawk, pwsh, powershell, cmd, deno) | its script by `run`'s own inline-code walks: `CheckInterpreter` (`:1735-1790`: inline, valued and attached options, `-m` ending the options, `expect -f`), awk's `-f`/`--file` (`:728-775`); `pwsh`, `powershell` and `deno` refuse an input path anywhere after them (`:808-811`, `:1671`), so their script can't be located that way | at or before the script (the script, a module, an option's value such as `perl -M {mod}`): refused (rule D); after it: the script's own arguments, not refused, unless the word can start with `-` (rule C: awk and expect read options after their program file, `:753-760`, `:1764-1773`); where the script can't be located (`python -m`, which ends the walk; pwsh, powershell, deno): every placeholder after the interpreter refused (fail closed) |
| a program `run`'s sets don't model but that runs a later word or code (`prlimit`, `setpriv`, `capsh`, `fakeroot`, `gdb`, `apptainer`, the dynamic loader, `java`, `dotnet`, `go`, `cargo`, …: rule G's list) | not followed | every placeholder after it: refused (rule G) |
| any other program | none: its later words are its arguments | not refused, dash or not (declared: a program in no list is taken as plain) |

### Design

Six new `internal` members in `Validation.cs`, after `ProgramPositions` (`:296`), reading existing sets only:

```csharp
/// <summary>Brief T67 (found while writing T67): whether <paramref name="word"/>, at a program position, runs a later
/// word or reads options that decide where its command starts: <c>find</c>, or a <see cref="Wrappers"/> name.</summary>
internal static bool RunsALaterWord(string word) =>
    ProgramName(word) is var p && (p.Equals("find", StringComparison.OrdinalIgnoreCase) || Wrappers.Contains(p));

/// <summary>Brief T67: whether <paramref name="word"/> names an interpreter <c>run</c> checks for inline code
/// (<see cref="IsInterpreter"/>).</summary>
internal static bool IsInterpreterWord(string word) => IsInterpreter(ProgramName(word));

/// <summary>Brief T67: whether <paramref name="word"/> names a tool with subcommands (<see cref="SubcommandTools"/>)
/// or is one of their command-running subcommands (<see cref="ExecSubcommands"/>).</summary>
internal static bool IsSubcommandTool(string word) => SubcommandTools.Contains(ProgramName(word));
internal static bool IsExecSubcommand(string word) => ExecSubcommands.Contains(word);

/// <summary>Brief T67: <see cref="ProgramName"/> for the broker's own list of programs that run a later word.</summary>
internal static string ProgramNameOf(string word) => ProgramName(word);

/// <summary>Brief T67: whether ssh's option letter <paramref name="letter"/> takes a value (<see cref="SshValued"/>).</summary>
internal static bool SshTakesValue(char letter) => SshValued.Contains(letter);
```

In `BrokerTemplatePolicy.Validate`, after the unused-argument check (`:303-304`), a call of a new private
`ProgramPlaceholderRefusal(argv, placeholderWords, dashWords)`: `placeholderWords` the indices `i >= 1` whose `parts[i]`
holds an argument segment; `dashWords` those of them whose **option name** a caller's value can choose: (a) the
literal text before the word's first argument segment starts with `-` and holds no `=` (`-{flag}`, `--{name}`,
`-v{x}`, `-o{opt}`: the caller picks option letters, a name or an attached value); or (b) the word has no literal text
before some argument segment that allows a leading dash, every argument segment before that one having a pattern that
matches the empty string (so `{a}{b}`, `{a}` matching `""` and `{b}` dash-allowed, can start with `-`). A word such as
`--name={who}` or `--to={branch}` is not a dash word: its option is the template's literal, the caller supplies only
its value (brief round 4: this corrects round 2's M8 fold, which made every word starting with `-` a dash word and so
refused two existing templates, below). With `Check(a) =
Validation.GetBlockedInvocation(a) ?? Validation.BashLauncherRefusal(a, windows: false, probe: null)` (Task 3 guarantees
`Check(argv)` is null here), `S(k, w, others)` = argv with each argument segment of word `k` replaced by `w` and each
argument segment of every other placeholder word by `others`, literal text kept (`./bin/{tool}` becomes `./bin/bash.exe`,
`-{flag}` becomes `-bash.exe`), and `P(k)` = the greatest position `p < k` that `Validation.ProgramPositions(argv)` yields, the first `k`
(ascending) for which any rule holds:

- **A, program position:** `Check(S(k, "bash.exe", "arg"))` is not null. (A word at a program position, or behind a
  wrapper whose command can't be located, takes `bash.exe`, which `run`'s off-Windows rule refuses.)
- **B, a value wsl.exe would split:** `Check(S(k, "x y", "arg"))` is not null. (A value with a space in `wsl`'s or
  `wslg`'s option region is refused by T65's rule; wsl.exe would take what follows the space as its command line.)
- **C, a leading dash after a wrapper, `find` or an interpreter:** `k` is in `dashWords` and `argv[P(k)]` has
  `RunsALaterWord` or `IsInterpreterWord`. (A dash value among a wrapper's options can move its command; after an
  interpreter's script, awk (`-f prog.awk -e …`, `:753-760`), expect (`-f s.exp -c …`, `:1764-1773`) and GNU
  getopt's permuting parsers still read options, so the walk can't say it is the script's argument.)
- **D, an interpreter's script, module or code:** `argv[P(k)]` has `IsInterpreterWord`. With `T(j)` = argv with every
  placeholder word replaced by `arg` and word `j` by `/dev/stdin` (`run`'s checks refuse an input path at an
  interpreter's script and wherever else they read code):
  - the script index `s` is the smallest `j > P(k)` whose word doesn't start with `-` or `+` and for which
    `Check(T(j))` is not null;
  - the interpreter **reads past its script** when `Check` of argv with every placeholder word as `arg` and the word
    `/dev/stdin` appended is not null;
  - refused when `s` doesn't exist (the walk ended before a script, as at `python -m`), when it reads past its script
    (pwsh, powershell, deno), or when `k <= s`. A placeholder after a located script (and not a dash word, rule C)
    is that script's argument.
- **E, after a tool with subcommands:** `argv[P(k)]` has `IsSubcommandTool`, and `k` is `P(k) + 1` or `P(k) + 2` (a
  subcommand slot, nested or not), or a literal word at any position after `P(k)`, before or after `k`, has
  `IsExecSubcommand`. (`run`'s walk reads only the
  first word after the tool, `Validation.cs:1031-1035`, so `uv tool run {x}` and `docker container run img {cmd}`
  would pass rules A and B; fail closed.)
- **F, an option value that picks a folder, a command or the environment:** `argv[P(k)]` is `sudo` and word `k` lies
  before sudo's command (the next position `ProgramPositions` yields after `P(k)`, or the end) and its text holds `=`
  without starting with `/` or `-` (sudo(1)'s `VAR=value` operand, which `WrappedCommand` skips at `Validation.cs:319-320`;
  the caller would name or fill a variable the command runs with, such as `LD_PRELOAD`); or `argv[P(k)]` is `sudo` and word `k` is the value of `-D`,
  `--chdir`, `-R` or `--chroot` (the next word, or attached: `-D{d}`, `--chdir={d}`); or `argv[P(k)]` is `chroot` and
  `k` is its leading positional (its first word that isn't an option or an option's value, `WrapperValued["chroot"]`
  `:1093`); or `argv[P(k)]` is `rsync` and word `k` is the value of `-e`, `--rsh` or `--rsync-path` (next word, or
  `-e{x}`, `--rsh={x}`, `--rsync-path={x}`), or a word that can start with `-` anywhere after `rsync` (it could be one
  of those options). (The caller would pick which `./deploy.sh` runs, or rsync's remote shell. `wsl --cd {d}` is rule
  B's.)
- **H, ssh's options:** `argv[P(k)]` is `ssh` (`ProgramNameOf`, ignoring case), and word `k` is a word that can start
  with `-` anywhere after it (a value such as `-oProxyCommand=…` in the destination's slot is an option to ssh), or the value of any valued option (`SshTakesValue`: `-B -b -c -D -E -e -F -I
  -i -J -L -l -m -O -o -P -p -Q -R -S -W -w`) other than `-l`, `-p`, `-i`, `-L`, `-R`, `-D` and `-W` (login, port,
  identity file and forwardings: values that neither run nor load code), read as `CheckSsh` reads clusters
  (`Validation.cs:1706-1728`: letters until a valued one, whose value is the rest of the word or the next word). So
  every `-o` value is refused, in every spelling (`-o Key=Value`, `-oKey=Value`, `-o "Key Value"`, keys
  case-insensitive in ssh_config(5)), since the keys include `ProxyCommand`, `LocalCommand`, `PermitLocalCommand`,
  `KnownHostsCommand`, `Match exec`, `RemoteCommand`, `ProxyJump`, `PKCS11Provider`, `SecurityKeyProvider` and
  `Include`; so are `-F` (a config file, which can hold any of them), `-J` (ProxyJump), `-I` (a PKCS#11 library),
  `-S` (a control socket) and every other valued option not in the short list (fail closed: they aren't classified).
  Any word after the destination is a remote command to `CheckSsh` and refused already through the existing check
  (`:265`, `ssh host <command>`), so options after the destination never load either.
- **G, programs `run`'s sets don't model (a known-launcher list; controller ruling 2026-12-01):** some program
  position `q < k` has `ProgramNameOf(argv[q])` in the broker's own `ProgramRunners` set (in `BrokerTemplatePolicy`,
  ignoring case): `prlimit`, `setpriv`, `capsh`, `setarch`, `arch`, `linux32`, `linux64`, `chpst`, `envdir`,
  `envuidgid`, `softlimit`, `setuidgid`, `setlock`, `fakeroot`, `fakechroot`, `eatmydata`, `faketime`, `nocache`,
  `tsocks`, `torsocks`, `proxychains`, `proxychains4`, `gdb`, `lldb`, `apptainer`, `singularity`, `systemd-nspawn`,
  `cgexec`, `numactl`, `runcon`, `sg`, `newgrp`, `pkexec`, `pip`, `pip3`, `run0`, `please`, `run-parts`, `catchsegv`, `toybox`,
  `tmux`, `screen`, `at`, `batch`, `wine`, `proot`, `box64`, `box86`, `flatpak-spawn`, `nix`, `nix-shell`, `guix`,
  `pipx`, `rye`, `nu`, `scp`, `sftp`, `java`, `dotnet`, `mono`, `go`, `cargo`; a user-mode emulator (a name matching
  `^qemu-[a-z0-9_]+(-static)?$`); and the dynamic loader (a name matching `^ld([-.][a-z0-9_-]+)*\.so(\.[0-9]+)*$`,
  which takes `ld-linux-x86-64.so.2`, `ld-musl-x86_64.so.1`, `ld.so` and i386's `ld-2.31.so`). (Every word after one
  of them may be a program or code; the walk can't follow them, so it refuses after them.) The other launchers the
  controller named are already covered by `run`'s sets: `xargs` and `parallel` are refused outright (`CodeRunners`,
  `:531-532`, through `GetBlockedInvocation` at `:265`); `flock`, `nohup`, `setsid` (trusted wrappers) and
  `systemd-run`, `unshare`, `nsenter`, `firejail`, `bwrap` (`Wrappers`, rule A's every-later-word scan) by rules A and
  C; `docker exec`, `podman exec`, `kubectl exec` by rule E; `ssh` by rule H and `rsync -e` by rule F.

Refusal, through `Ex`: `$"argv[{k}] ('{BrokerPolicy.Printable(argv[k])}') holds a placeholder where a caller's value could
choose the program or the code that runs (a program position, an interpreter's script, a word that decides where a
command starts, or a word after a program the check can't follow). Write it as a literal."`. The sentinels never reach
a message.

A sentinel can make the walks refuse a word that no value of its pattern could misuse (an argument whose pattern
allows only digits after `npx tool`): an accepted over-refusal (fail closed); the operator writes it as a literal, or
calls the program directly. Rule G's two patterns are matched with `RegexOptions.IgnoreCase | CultureInvariant`, as
the set compares names ignoring case. **Unknown programs stay allowed** (controller ruling 2026-12-01): a program in none of
`run`'s sets and not in `ProgramRunners` is a plain program to this check, its later words its arguments. Refusing
every placeholder after an unmodelled program would refuse nearly every real template (`curl`, `psql`), and templates
are the operator's own; the residual is documented (below).

### Tests (`BrokerTemplateConfigTests`, `[LinuxTheory("templates are Linux only (bwrap)")]`; every argument `pattern` `[a-z0-9./ -]+`, `allow_leading_dash` false unless the row says so)

| # | argv | Outcome |
|---|---|---|
| R1 | `["/usr/bin/timeout", "5", "{prog}", "./x"]` | refused, message contains `argv[2] ('{prog}') holds a placeholder` |
| R2 | `["/usr/bin/sudo", "-u", "deploy", "{prog}"]` | refused, `argv[3]` |
| R3 | `["/usr/bin/sudo", "./bin/{tool}", "x"]` | refused, `argv[1]` |
| R4 | `["/usr/bin/nice", "-n", "5", "/usr/bin/timeout", "5", "{prog}"]` | refused, `argv[5]` |
| R5 | `["/usr/bin/find", ".", "-name", "x", "-exec", "{prog}", ";"]` | refused, `argv[5]` |
| R6 | `["/usr/bin/npx", "tool", "{a}"]` | refused, `argv[2]` (npx's options aren't known) |
| R7 | `["/usr/bin/docker", "run", "img", "deploy", "{a}"]` | refused, `argv[4]` |
| R8 | `["/usr/bin/uv", "--directory", "/x", "run", "{a}"]` | refused, `argv[4]` |
| R9 | `["/usr/bin/npm", "{sub}", "{a}"]` | refused, `argv[1]` (rule E) |
| R10 | `["/usr/bin/taskset", "-c0-3", "./x", "{a}"]` | refused, `argv[3]` |
| R11 | `["/usr/bin/wsl", "-d", "{distro}", "-e", "./deploy.sh"]` | refused, `argv[2]` (rule B) |
| R12 | `["/usr/bin/wsl", "-e", "{prog}"]` | refused, `argv[2]` |
| R13 | `["/usr/bin/timeout", "{opt}", "5", "./deploy.sh"]`, `opt` with `allow_leading_dash` | refused, `argv[1]` (rule C) |
| R14 | `["/usr/bin/find", ".", "-name", "{pat}"]`, `pat` with `allow_leading_dash` | refused, `argv[3]` (rule C) |
| R15 | `["/usr/bin/sudo", "-{flag}", "./deploy.sh", "{a}"]` (no `allow_leading_dash`) | refused, `argv[1]` (rule C: the word starts with `-`; `{flag}` = `s` would make sudo run a shell) |
| R16 | `["/usr/bin/uv", "tool", "run", "{x}"]` | refused, `argv[3]` (rule E) |
| R17 | `["/usr/bin/docker", "container", "run", "img", "{cmd}"]` | refused, `argv[4]` (rule E) |
| R18 | `["/usr/bin/npm", "install", "{pkg}"]` | refused, `argv[2]` (rule E: a package's install scripts are code; accepted) |
| R19 | `["/usr/bin/sudo", "--chdir", "{d}", "./deploy.sh"]` | refused, `argv[2]` (rule F) |
| R20 | `["/usr/bin/sudo", "-D{d}", "./deploy.sh"]` | refused, `argv[1]` (rules C or F) |
| R21 | `["/usr/sbin/chroot", "{d}", "./deploy.sh"]` | refused, `argv[1]` (rule F) |
| R22 | `["/usr/bin/prlimit", "--nproc=10", "{prog}"]` | refused, `argv[2]` (rule G) |
| R23 | `["/usr/bin/setpriv", "--reuid=1000", "./deploy.sh", "{a}"]` | refused, `argv[3]` (rule G: everything after it) |
| R24 | `["/lib64/ld-linux-x86-64.so.2", "{prog}"]` | refused, `argv[1]` (rule G) |
| R25 | `["/usr/bin/java", "-jar", "{j}"]` | refused, `argv[2]` (rule G) |
| R26 | `["/usr/bin/ssh", "-o", "{opt}", "host"]` | refused, `argv[2]` (rule H) |
| R27 | `["/usr/bin/ssh", "-o{opt}", "host"]` | refused, `argv[1]` (rule H: an attached `-o` value, in a word that starts with `-`) |
| R28 | `["/usr/bin/ssh", "-F", "{cfg}", "host"]` | refused, `argv[2]` (rule H) |
| R29 | `["/usr/bin/ssh", "-J", "{jump}", "host"]` | refused, `argv[2]` (rule H) |
| R30 | `["/usr/bin/ssh", "-vI", "{lib}", "host"]` | refused, `argv[2]` (rule H, a cluster) |
| R31 | `["/usr/bin/ssh", "{x}"]`, `x` with `allow_leading_dash` | refused, `argv[1]` (rule H: the destination's slot can hold an option) |
| R32 | `["/usr/bin/rsync", "-e", "{rsh}", "./src/", "host:/dst/"]` | refused, `argv[2]` (rule F) |
| R33 | `["/usr/bin/rsync", "-a", "./src/", "{x}"]`, `x` with `allow_leading_dash` | refused, `argv[3]` (rule F) |
| R34 | `["/usr/bin/qemu-x86_64", "{prog}"]` | refused, `argv[1]` (rule G, the emulator pattern) |
| R35 | `["/lib/i386-linux-gnu/ld-2.31.so", "{prog}"]` | refused, `argv[1]` (rule G, the loader pattern) |
| R36 | `["/usr/bin/tmux", "new-session", "{cmd}"]` | refused, `argv[2]` (rule G) |
| R37 | `["/usr/bin/sudo", "{v}={x}", "./deploy.sh"]` | refused, `argv[1]` (rule F: sudo's `VAR=value`) |
| R38 | `["/usr/bin/sudo", "BRANCH={b}", "./deploy.sh"]` | refused, `argv[1]` (rule F; fail closed for a literal name too) |
| R39 | `["/bin/bash", "./x.sh", "{a}{b}"]`, `a` pattern `x*`, `b` with `allow_leading_dash` | refused, `argv[2]` (rule C: the word can start with `-`) |
| R40 | `["/usr/bin/pip", "install", "{pkg}"]` | refused, `argv[2]` (rule G) |

| # | argv | Outcome |
|---|---|---|
| L1 | `["/usr/bin/sudo", "-u", "deploy", "./deploy.sh", "{a}"]` | loads |
| L2 | `["/usr/bin/timeout", "5", "./deploy.sh", "{a}"]` | loads |
| L3 | `["/usr/bin/timeout", "{secs}", "./deploy.sh"]`, no leading dash | loads (timeout's duration) |
| L4 | `["/usr/bin/sudo", "./deploy.sh", "{opt}"]`, `opt` with `allow_leading_dash` | loads (the command's own argument) |
| L5 | `["/usr/bin/find", ".", "-exec", "./x", "{a}", ";"]` | loads |
| L6 | `["/usr/bin/kubectl", "rollout", "restart", "deployment/{name}"]` | loads (after a non-exec subcommand, past its slots) |
| L7 | `["/usr/bin/git", "push", "origin", "{branch}"]` (the file's default) and `AWslArgvWithExec_Loads` (existing) | load |
| L8 | `["/usr/bin/sudo", "-u", "{user}", "./deploy.sh"]` | loads (`-u`'s value is no folder) |
| L9 | `["/usr/bin/ssh", "-p", "{port}", "-l", "{user}", "-i", "/keys/id", "host"]` | loads (allowed values) |
| L10 | `["/usr/bin/ssh", "{host}"]` | loads (a destination with no command; no dash) |
| L11 | `["/usr/bin/rsync", "-a", "./src/", "host:/dst/{dir}"]` | loads |
| L12 | `["/usr/bin/curl", "-sS", "https://example.org/{path}"]` | loads (a program in no list: the declared residual) |
| L13 | `["/bin/bash", "./x.sh", "--name={who}", "{who}"]` (the shape of `BrokerSandboxTests.cs:570`) | loads (`--name=` is the template's own option) |
| L14 | `["/bin/bash", "./x.sh", "--to={branch}"]` (the shape of `BrokerTemplateCallTests.cs:417`) | loads |

Interpreters (rules C and D), in the same theories:

| # | argv | Outcome |
|---|---|---|
| I1 | `["/bin/bash", "{script}"]` | refused, `argv[1]` |
| I2 | `["/usr/bin/python3", "{m}"]` | refused, `argv[1]` |
| I3 | `["/usr/bin/python3", "-m", "{mod}"]` | refused, `argv[2]` (no script: `-m` ends the walk) |
| I4 | `["/usr/bin/node", "{f}"]` | refused, `argv[1]` |
| I5 | `["/usr/bin/perl", "{f}"]` | refused, `argv[1]` |
| I6 | `["/usr/bin/ruby", "{f}"]` | refused, `argv[1]` |
| I7 | `["/usr/bin/pwsh", "-File", "{f}"]` | refused, `argv[2]` |
| I8 | `["/usr/bin/awk", "-f", "{f}", "data.txt"]` | refused, `argv[2]` |
| I9 | `["/usr/bin/perl", "-M", "{mod}", "./x.pl"]` | refused, `argv[2]` (before the script) |
| I10 | `["/usr/bin/sudo", "-u", "deploy", "/usr/bin/python3", "{s}"]` | refused, `argv[4]` |
| I11 | `["/usr/bin/timeout", "5", "/bin/bash", "{s}"]` | refused, `argv[3]` |
| I12 | `["/usr/bin/find", ".", "-exec", "/bin/bash", "{s}", ";"]` | refused, `argv[4]` |
| I13 | `["/usr/bin/pwsh", "-File", "./x.ps1", "{a}"]` | refused, `argv[3]` (pwsh reads past its script: accepted over-refusal) |
| I14 | `["/usr/bin/python3", "-m", "tool", "{a}"]` | refused, `argv[3]` (accepted over-refusal) |
| I15 | `["/usr/bin/awk", "-f", "prog.awk", "{opt}"]`, `opt` with `allow_leading_dash` | refused, `argv[3]` (rule C) |
| I16 | `["/usr/bin/expect", "-f", "s.exp", "{opt}"]`, `opt` with `allow_leading_dash` | refused, `argv[3]` (rule C) |
| IL1 | `["/bin/bash", "./deploy.sh", "{a}"]` | loads |
| IL2 | `["/usr/bin/python3", "-W", "ignore", "./x.py", "{a}"]` | loads |
| IL3 | `["/usr/bin/awk", "-f", "prog.awk", "{file}"]` | loads |
| IL4 | `["/usr/bin/sudo", "/usr/bin/node", "./x.js", "{a}"]` | loads |
| IL5 | `["/usr/bin/find", ".", "-exec", "/bin/bash", "./x.sh", "{a}", ";"]` | loads |

Break it once (each in the commit message):
- Drop the whole check. Every R and I row must fail.
- Drop rule B. R11 must fail.
- Drop rule C. R13, R14, R15, I15 and I16 must fail.
- Drop rule D. I1-I14 must fail.
- In rule D, refuse only `k == s` (not `k <= s`). I9 must fail.
- Drop rule D's "reads past" test. I13 must fail.
- In rule D, refuse every placeholder after the interpreter (drop the `k <= s` test). IL1-IL5 must fail (they are
  then refused).
- Drop rule E. R9, R16, R17 and R18 must fail.
- Drop rule F. R19 and R21 must fail.
- Drop rule G. R22-R25 and R34-R36 must fail.
- Drop rule H. R26-R31 must fail.
- In rule H, allow every valued option's value. R26 and R28-R30 must fail.
- Drop rule F's `rsync` part. R32 and R33 must fail.
- Drop rule F's `VAR=value` part. R37 and R38 must fail.
- Make every word whose literal text starts with `-` a dash word (round 2's definition). L13 and L14 must fail.
- Drop clause (b) of `dashWords`. R39 must fail.
- In rule A, replace the other placeholders by `bash.exe` instead of `arg`. L-rows still load, but say in the commit
  message which R row now names a different index, if any (rule A's attribution).

If an existing broker test's template is now refused, stop and list it.

### Docs

- `docs/BROKER.md:722`, "`{arg}` placeholders are allowed in `argv[1..]` only." becomes "`{arg}` placeholders are
  allowed in `argv[1..]` only, and only where they can't choose the program or the code (below)."
- `docs/BROKER.md`, after `:723` (after Task 3's bullet): "- A placeholder may not stand where a caller's value could
  choose the program or the code that runs: argv[0]; a wrapper's command (`timeout 5 {prog}`, `sudo {prog}`, `find
  -exec {prog}`, `wsl -e {prog}`); any word after a wrapper whose options the check doesn't know (`npx`, `strace`,
  `bwrap`, `prlimit`, `setpriv`, `java`, …); a subcommand tool's first two words after it, and everything after one
  of its command-running subcommands (`docker run`, `docker container run`, `uv run`, `uv tool run`); `wsl`'s option
  values, `sudo --chdir` and `--chroot` values, and `chroot`'s folder; an interpreter's script, module or anything
  before its script (`bash {script}`, `python3 -m {mod}`, `perl -M {mod} x.pl`; after `pwsh`, `powershell` or
  `deno`, any word); and a value that can start with `-` (`allow_leading_dash`, or a word such as `-{flag}`) after a
  wrapper, `find` or an interpreter. Write those words as literals. The check fails closed, so it also refuses some
  templates no value of the argument's pattern could misuse (`npx tool {a}`, `docker run img deploy {a}`, `npm
  install {pkg}`, `pwsh -File ./x.ps1 {a}`, `python3 -m tool {a}`, `deno run x.ts {a}`): write such a word as a
  literal, or call a script of your own that takes the value. It refuses option values of a subcommand tool too
  (`kubectl --context={ctx} rollout …`, `docker --host {h} run …`, `npm --prefix {p} …`, `kubectl get {res}`,
  `docker tag {a} {b}`, `npm view {pkg}`, `docker compose up {svc}`), a `sudo` `VAR=value` operand (`sudo
  BRANCH={b} ./deploy.sh`: pass it through the template's `env` instead), and `ssh`'s option values other than `-l`,
  `-p`, `-i` and the forwardings (`-o`, `-F`, `-J`, `-I`, …); write an allowed one as its own word (`-p {port}`, not
  `-p{port}`). The allowed ones still let the caller pick the remote account (`-l`) and open forwards or a stdio
  tunnel through the remote side (`-L`, `-R`, `-D`, `-W`); allow them only if that is intended. tswap refuses placeholders where a program it knows would run
  a caller-chosen program or code; it can't know every program that runs another program, or every option whose
  value is code (`docker build -f {f}`, `make -f {f}`, `psql -f {f}`): review your templates. A program the check
  doesn't know as a wrapper, a launcher or an interpreter is taken as a plain program, whose later
  words are its arguments."
- `docs/broker-threat-model.md:529-531`, after Task 3's sentence: "A placeholder where a caller's value could choose
  the program or the code (a wrapper's command, an interpreter's script, a word whose value could move them) is
  refused at load too, as far as the check knows the program (`BROKER.md`, templates). tswap refuses placeholders
  where a program it knows would run a caller-chosen program or code; it can't know every program that runs another
  program: review your templates."

Platforms: Linux (the broker's only platform). Release note: "The broker refuses at load a template where a
placeholder could choose the program or the code that runs: a wrapper's command (`timeout 5 {prog}`), a word after a
program it can't follow, an interpreter's script or module (`bash {script}`, `python3 -m {mod}`), or a word whose
value (a leading dash, a space, a folder, an `ssh -o` option) could move the command or choose code. Write those
words as literals. A template like that makes the broker refuse its whole `broker.json` at load: check yours before
upgrading."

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

`WindowsSkipReason`: off Windows, `PlatformFacts.SkipHere(PlatformRequirement.Windows, null)`'s reason; null when
`env("TSWAP_TEST_REAL_TPM")` is exactly `"1"`; otherwise `WindowsSkipText`.

`SkipReason`: off Linux, `PlatformFacts.SkipHere(PlatformRequirement.Linux, null)`'s reason; null when
`IsSimulator(env("TPM2TOOLS_TCTI"))`; with `simulatorOnly` false, also null when `env("TSWAP_TEST_REAL_TPM")` is exactly
`"1"`; otherwise `SimulatorOnlyText` or `SkipText`.

- Every `[Fact]` in the three Linux classes becomes `[TpmFact]`, except six that become `[TpmSimulatorFact]`:
  `AuthValue_IsTheRaw32Bytes` (its empty-auth `tpm2_unseal`, asserting `0x98E`, is a counted failure),
  `WrongPassword_OneTpmAttempt_RightMessage`, `StrippedHeader_StillNeedsThePassword`,
  `StrippedHeader_V020RsaSlot_StillNeedsThePassword` (each fails an authorisation), `LockoutProbe_ReadsTheFlag` and
  `Lockout_RightMessage` (`LinuxTpmPasswordTests.cs:85`, `:112`, `:167`, `:185`, `:199`, `:206`). No assertion
  changes; `Lockout_RightMessage`'s own swtpm check and early return (`:210-214`) go (the attribute replaces them, and
  the early return reported a skip as a pass). The constructor's swtpm check (`:34-35`) becomes
  `TpmGate.IsSimulator(...)`.
- Every `[Fact]` in the two Windows classes becomes `[TpmWindowsFact]` (17 tests). No assertion changes.
- `runtests.sh --tpm` (`:41`): when neither `TPM2TOOLS_TCTI` nor `TSWAP_TEST_REAL_TPM` is set, `export
  TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=2321"` and print to stderr `==> TPM tests against swtpm at 127.0.0.1:2321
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
| 14 | `swtpm:port=2321`, `linux: false` | unset | false | the Linux-only reason |

`WindowsSkipReason` (same file): `windows: true` with `TSWAP_TEST_REAL_TPM` unset → `WindowsSkipText`; `1` → null;
`true`, ` 1`, `0` → `WindowsSkipText`; `windows: false` with `1` → the Windows-only reason; `TPM2TOOLS_TCTI=swtpm:port=2321`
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
tests run only with `TSWAP_TEST_REAL_TPM=1` (`./runtests.sh --tpm-windows` sets it; #471)." The last sentence there ("Never point these tests
at the machine's real TPM...") stays.

Platforms: Linux (the gated tests); `TpmGateTests` run on all three OSes. Release note: none (tests only).

## Task 8 (#443): ValueKinds.Classify only for a new version (implement after T60 merges)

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
  or a program in no list (Task 7's declared limit). Propose an issue in the report.
- `Validation.cs:844`'s wording ("msys-2.0.dll beside it") and the padded-wrapper reason's "Windows starts …" under
  the broker: both are `run`'s pinned texts; a later wording brief.
- The bash templates' non-ASCII text (Linux and macOS: bytes, not transcoded).

## Report

Give, per task: the commit sha, each test's first failure (quoted), each break-it-once mutation and the test that
failed under it, and the `./runtests.sh --unit` summary line; at the end, the full `./runtests.sh` summary. Also:
Task 2's `objdump -p` lines for the built images and the Release binary size before and after; the release-note
lines above (one per issue and one for Task 7; "none" for #443); and the proposed issues (culture-sensitive calls and
CA1304/CA1311; broker placeholders that are data run as code, and programs in no list, with the family MiMo r2
named: `tar --checkpoint-action={a}`, `rsync` remote paths, `git -c {cfg}`, `make -f {f}`, `psql -f {f}`, and from
round 3: `docker build -f {f}`, `sed -e {x}` (GNU `e`), `apt install {pkg}`, `helm --post-renderer {x}`, `ncat -e {x}`,
`socat … EXEC:{x}`, `redis-cli --eval {x}`, `nmap --script {x}`). For Task 7, list every existing template in
the repository's tests and docs that the check now refuses (expected: none; round 4 traced the two that round 2's dash
rule would have refused, `BrokerSandboxTests.cs:570` and `BrokerTemplateCallTests.cs:417`, to load as L13 and L14).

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
