# Brief B3c: `sudo tswap extract rule add|move attach-setting` (#171)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.4 (GitHub milestone "0.4"). B3c is the last part of the design's B3 row: split from B3b on 2026-12-08
(controller, the owner's brief-sizing rule). **B3b** (`docs/briefs/b3b-extract-attach.md`) honours `attach_settings`
entries in a real run; **B3c**, this brief, adds the commands that make them: `sudo tswap extract rule add
attach-setting <location>` and `rule move attach-setting <old> <new>`, with the terminal and process checks.

**Base: after B3b merges.** Merge `origin/main` (holding B4b, merged at 07b3d73, and B3b) into `brief/b3c` first. Code
citations below are at 25792a4 (checked 2026-12-08). **In files B4b or B3b changed** (`ExtractScan.cs`,
`ExtractCommand.cs`, `ExtractReportTemplates.cs`, `ExtractRealRunTests.cs`, `StderrTemplatesTests.cs`, `SettingShapes.cs`
and the rest of each brief's file list), **line numbers are expected to have moved** (for example, at 07b3d73
`LoadRepository`'s call is at `ExtractScan.cs:187-191`, `Collect` at `:171-173`, and `ExtractReportTemplates.cs:312` no
longer holds `JsonNotInThisVersion(0)`; GLM r3 M3, MiMo r3 M7): re-cite them against the merged code and say so in the
task's commit message; that is not a stop. B3b's interfaces are named under "What B3c consumes" and are checked as built
after the merge: **an interface** that differs is a stop and report. Until B3c merges, both commands refuse with
`ExtractCommand.NotInThisVersion` (`TswapCli/Commands/ExtractCommand.cs:42-43`, thrown at `:679-680`).

**Which source wins.** The design (`docs/design/2026-12-171-bootstrap-design.md`, ruled through round 17) wins over B3a's
outline (B3a brief `:1207-1262`) wherever they differ, unless B3a's brief records a later decision:

| Point | Outline | Design | Followed |
|---|---|---|---|
| The read's outcomes | `Line`, `EndOfInput`, `Stopped` | line, end of input, stopped ("The read this needs, for B3") | the design's three, plus `NotForeground` for the before-check made inside the read **(B3c, D2)**: a tightening that closes the gap between the check and the handlers |
| `rule add`'s check order | lists the foreground check after the location read | step 5 (before the prompt) | step 5, and also once among step 1's checks **(B3c, D3)**, so a background run refuses before the vault opens |
| What an unattended run can do | not said | "An unattended run can't add or move an entry" (`:1096`) | **qualified** (controller ruling 2026-12-08, "The guarantee, exactly" below): it holds only under two conditions; the brief and its docs never state it unqualified |

Read first, in this order:

- AGENTS.md and CLAUDE.md;
- the design: "The command" (R5, "Process hardening" and "So the rules guarantee is conditional", `:85-325`), "Settings
  beside a secret" ("The operator rule" to "The operator is the check", `:854-1101`), "Rule files" (`:1288-1395`),
  "Threat model" (`:1817-1902`), and "Tests" (the `rule add attach-setting` and `rule move` rows, `:2104-2185`);
- B3b's brief, D1, D2 and D5 (the MAC, the verdicts, `Target` and `AttachTargets`), as built;
- the code: `TswapCore/Extract/SettingShapes.cs`, `AttachEntry.cs`, `DetectionRulesFile.cs` (`Location` `:131`,
  `Change` `:488-594`, `RealRulesFileSystem` `:626-852`), `NamespaceProbe.cs`, `ExtractInputs.cs` (`IExtractFileFacts`
  `:20-55`, `Judge` `:241-311`, `ReadFile` `:314-388`); `TswapCli/Commands/ExtractCommand.cs` (`Execute` `:71-89`,
  `Scan`, `Rule` `:672-726`), `TswapCli/ExtractReportTemplates.cs` (`BuildExceptions`), `TswapCli/ITerminal.cs`,
  `TswapCli/ControllingTerminal.cs` (all), `TswapCli/ChildProcesses.cs` (`:69-112`), `TswapCli/CliEnvironment.cs`
  (`SudoEscalated` `:51-56`, `:92-93`, `YubiKeyLockPath`), `TswapCli/CliHost.cs` (`:56-70`, `:96-99`);
  `TswapCore/Agent/PeerIdentity.cs` (`:305-330`, the `/proc/<pid>` directory descriptor);
- the tests: `TswapTests/Extract/ExtractRuleCommandTests.cs` (`:160-200`, `:470-486`),
  `TswapTests/Extract/StderrTemplatesTests.cs` (`:105-200`), `DetectionRulesFileTests.cs` (`RulesSeams` `:9-28`),
  `FakeRulesFileSystem.cs`; `TswapTests/ControllingTerminalPtyTests.cs`, `TswapTests/FakeTerminal.cs`,
  `TswapTests/EndToEndTests.cs` (`EnrolOnPty` `:1195-1330`), `TswapTests/RecordVaultTestSupport.cs` (`VaultKey` `:63`).

The standard rules hold:

- one commit per task, in the order given; **test first, every task**: write the task's tests, run them and quote the
  failures in your notes, then write the code. A test that pins behaviour that already holds passes as soon as it is
  written; its break-it-once mutation is then the evidence;
- a break-it-once check per key test: name in the commit message which line you changed and which test failed;
- `./runtests.sh --unit` after each task, the full `./runtests.sh` at the end;
- no hardware suites, `ykman`, `sudo`, real YubiKeys, FIDO2 keys, TPMs or Secure Enclaves, and never `~/.config/tswap`;
  test vaults only (`TSWAP_TEST_KEY`, `RecordVaultTestSupport.InitRecordVault`). **No test touches a terminal it didn't
  create** (only `openpty` pairs the test opens, or `FakeTerminal`), **never `/dev/tty` of the test process**, never the
  real `/proc/sys/dev/tty/legacy_tiocsti` as a decision input (a seam), never the real `/etc/tswap` (the
  `DetectionRulesFile.Location` seam), and never another process's `/proc/<pid>/environ` except processes the test
  started itself;
- commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` and name their paths
  (`git commit -F msg -- <paths>`); no push, merge (beyond the merge of `origin/main` above) or rebase;
- stop and report when the brief can't be built as written;
- **no existing test's assertion changes** except those named in "Existing tests"; any other is a stop and report;
- no message, report line, `--json` field, exception text, test failure text or log holds a value from a scanned file,
  the vault or a typed answer, or any form of one, beyond the design's disclosures (the one is `rule add|move`'s record
  line on the operator's terminal, D4); whole-text comparisons use `Assert.True(equal, "<case name>")`, never an
  assertion that prints both texts;
- tests use a fixed clock (`FleetMachine.Clock`) and no sleeps; a pty test waits on an event the code under test sets
  (as `ControllingTerminalPtyTests`' `ObservedTermios`) or on text on the pty's master, and bounds the wait only to fail
  a hung test, never to decide an outcome;
- **escapes are written byte-exactly** (brief-writer rule, 2026-12-07): test sources that must hold ESC (`\x1b`), a
  bracketed-paste marker, a BOM or any non-ASCII character are written with C# escapes or a script, never typed raw
  through an editor tool; before each commit run `git diff --cached -U0 | grep -nP '[^\x00-\x7F]'` and justify every hit
  in the commit message (the report templates' `✓`, `⚠` and `·` are deliberate).

## What is wrong (evidence)

After B3b, an `attach_settings` entry attaches a setting in a real run, but nothing can make one:

- `sudo tswap extract rule add attach-setting` and `rule move` refuse with `ExtractCommand.NotInThisVersion`
  (`TswapCli/Commands/ExtractCommand.cs:42-43`, thrown at `:679-680`, listed at `ExtractReportTemplates.cs:317`), so an
  entry can only be hand-written into the root file, with a MAC computed outside tswap;
- `ITerminal` (`TswapCli/ITerminal.cs:9-19`) has no read that refuses a paste, detects a stop or checks the foreground;
  `ControllingTerminal.UnixTty.ReadSecret` resumes after a stop (#295: `ResumedText`, `ControllingTerminal.cs:184-198`);
- nothing checks `dev.tty.legacy_tiocsti`, a multiplexer or an editor's terminal, or reads a location's file as root
  through a pinned descriptor;
- the docs say `rule add attach-setting` is "not in this version" (`docs/commands.md:1338`).

## The guarantee, exactly

(Controller ruling 2026-12-08 on GLM r1 I-2 and MiMo r1 F1; the design's boundary stands.) What B3c's checks establish is
that an entry is recorded only after its value was typed on a terminal, in that terminal's foreground, with no
bracketed-paste markers observed and printable ASCII only (not that it was typed by hand: a terminal without bracketed
paste, or one an agent switched it off in, shows no markers; Task 6's residual list), with `TIOCSTI` closed to non-root
processes, and with no multiplexer, editor terminal or remotely controllable terminal detected in the processes the
terminal and the command run under (D3's list; the terminals it can't detect are named in Task 6).

That the typing was the **operator's** holds only if **both**:

1. **the operator's terminal is not agent-driven**: no agent causes input to arrive in that terminal **by any means**
   (controller ruling 2026-12-08 on MiMo r3 C1 and GLM r3 M1): typing or pasting into it; wrapping the session (an
   `expect` or `script` it started, or a pty it opened itself); a multiplexer's or terminal's remote control; synthetic
   keys or keymap or key-binding changes; changing the terminal's line discipline (D2.3); or **replies the terminal
   itself generates in response to bytes the agent writes to it** (xterm's ENQ answerback, D4, is the ESC-free case);
   **or controlling the processes of the operator's session** (controller ruling 2026-12-08 on MiMo r4 F1): with
   ptrace rights over them (`kernel.yama.ptrace_scope` 0, Fedora's default), a same-user agent can rewrite the marker
   strings in an ancestor's `environ` region or inject `prctl(PR_SET_NAME)` to change its `comm`, so D3's chain check
   no longer sees the multiplexer or terminal; and no agent reads its screen; and
2. **sudo can't be automated by the agent**: no `NOPASSWD` rule that covers this command (or `ALL`), no
   `!authenticate`; credential caching per terminal (per-terminal tickets are the default since sudo 1.7.4 as
   `tty_tickets`; since 1.8.21 the option is `timestamp_type`, default `tty`, or `kernel`), never `global` or `ppid`;
   and no password the agent knows.

Where either fails, an agent can run `sudo tswap extract rule add attach-setting …` inside a pty it controls and type
the value it read from the file: every check passes there (its own processes carry no multiplexer or editor marker).
`comm` can be written only by the process's own thread group and another process's `environ` only through ptrace, so
**without ptrace** the chain markers can't be forged; **with ptrace** over the operator's session they can, which is
condition 1's territory, not a barrier tswap provides (Task 6 recommends `kernel.yama.ptrace_scope` 1 or more).
**tswap does not defend against that**; it is a sandbox's or an MCP layer's job (design "What it can't detect"). So the
design's sentence "An unattended run can't add or move an entry" (`:1096`) is true only under conditions 1 and 2, and
**no text this brief adds (code, message, docs) states it, or any equivalent, without them**. What holds without the
conditions: nothing is read from stdin, so `echo … | sudo …` or a piped `possiblySettings[].rule` writes nothing.

## What B3c consumes (B3b as built)

- `RecordKeyDerivation.DeriveAttachKey`, `AttachMacKey` (`Derive`, `Dispose`), `AttachMac.Compute` and `Matches` (B3b D1).
- `SettingShapes.Verdicts`, `AttachVerdict`, `Target` with `SecretName` and `KeyPath`, and `SettingShapes.AttachTargets`
  (B3b D2); this brief adds `SettingShapes.LocationVerdict`, the part of `Verdicts` before `no-target`, and makes
  `Verdicts` call it. **Visibility** (GLM r2 I1, controller ruling): B3b declares `AttachTargets` `internal`, and
  TswapCore grants internals to `TswapTests` only (`TswapCore.csproj:18`, `<InternalsVisibleTo Include="TswapTests" />`), while `AttachLocationRead` is in
  TswapCli. So B3c makes `SettingShapes.AttachTargets` **public** when it lands, and declares `LocationVerdict`
  **public**; nothing else of B3b's changes. `Target` and `AttachVerdict` are public already (B3b round 3).
- **Every TswapCore member TswapCli calls is public** (controller ruling 2026-12-08 on MiMo r3 I1; **no
  `InternalsVisibleTo` grant to TswapCli**), each beside its public siblings (`Change`, `Validate`, `Refusal` and
  `Current` are public today):

  | Member | Today | B3c |
  |---|---|---|
  | `SettingShapes.AttachTargets` | internal (B3b) | public |
  | `SettingShapes.LocationVerdict` (new) | | public |
  | `DetectionRulesFile.ReadTrusted` (`:222`) | internal | public |
  | `DetectionRulesFile.ChangeAttach` (new, D6) | | public |
  | `ContentChange` (new, D6) | | public sealed record |
  | `RealRulesFileSystem.LinuxX64NoFollow`, `LinuxArmNoFollow`, `LinuxArm64NoFollow`, `LinuxNonBlock`, `LinuxNoCtty`, `LinuxCloexec`, `LinuxOpenFlags` (`:661-666`, `:681-692`) | internal, in an internal class | the values move into a new `public static class LinuxFileFlags` (`X64NoFollow`, `ArmNoFollow`, `Arm64NoFollow`, `NonBlock`, `NoCtty`, `Cloexec`, `OpenFlags(Architecture) → int?`) in `DetectionRulesFile.cs`; **every old name stays** as a forwarding member (`internal const int LinuxNonBlock = LinuxFileFlags.NonBlock;` and so on, `LinuxOpenFlags(a) => LinuxFileFlags.OpenFlags(a)`), so `RulesOpenFlagsTests` (`DetectionRulesFileTests.cs:371-377`, `:395-396`) compiles and passes unchanged (GLM r4 C); the class stays internal; the `Mac*` members are untouched |
  | `DetectionRulesFile.Location` (`:131`) | internal field | stays internal; the Debug switch uses a new **`public static void UseTestLocation(string path, uint owner)`** that exists **only under `#if DEBUG`** in TswapCore |
  | `NamespaceProbe.Calls` (`:72`) | internal field | stays internal; the Debug switch uses a new **`public static void UseTestProof()`** (calls that prove both namespaces), **only under `#if DEBUG`** |
  | `Exclusions.YamlMarker`, `JsonMarker`, `MarkerWords`; `NamespaceProbe.Probe()`, `CatchAllReason`; `AttachEntry.Parse`, `LocationReason`, `ParseKeyPart`; `ExtractInputs.MaxFileBytes`; `RulesContent`; `IRulesFileSystem` | public | unchanged |

  `DebugSwitch_ReleaseHasNone` pins both Debug-only methods absent from Release, as it pins the switch's variables.
  B3b's frozen brief declares `PlannedRecord.ShownName`/`ShownPath` `internal` while TswapCli's `ExtractWrite.Stage`
  reads them; B3b's build settles that (by this same rule they would be public); B3c uses neither.
- `ExtractVaultView` with an optional `AttachMacKey` (B3b D1); `ExtractScan.Run` and `ExtractRequest` (B3a, B3b).
- The B3a interfaces B3b's brief lists under "What B3b consumes" that this brief names: `AttachEntry.Parse`,
  `LocationReason`, `ParseKeyPart`; `DetectionRulesFile.ReadTrusted`, `Validate`, `Change`, `IRulesFileSystem`,
  `RealRulesFileSystem.LinuxOpenFlags`; `NamespaceProbe.Probe()`; `ExtractCommand.Scan`'s unlock, `HeldOutput`,
  `FingerprintRedaction.Matcher` and `FlushAll`.

## Design decisions

Decisions the design left open, or that tighten it toward fail-closed, are marked **(B3c)**.

### D1. `extract rule add attach-setting <location>`: the order

`TswapCli/Commands/ExtractAttachRule.cs` (new, `internal static class ExtractAttachRule`), called from `ExtractCommand.Rule`
for `["add", "attach-setting", _]` and `["move", "attach-setting", _, _]` (replacing `:679-680`). Every refusal is a
`TswapException`, exit 1, with nothing written to the rules file or the vault; a cancel is exit 1 with
`cancelled; nothing was recorded.` Each text is fixed prose whose only hole is a location (printable ASCII, checked by
`AttachEntry.LocationReason`). **Where each text is listed** (GLM r2 I2, redesigned so no existing assertion changes):
a refusal made **before the vault opens** (D1.1's checks and rules-file read, D7's checks before the vault) is listed in
`ReportTemplates.ExceptionLines` and produced by a new `ExtractRuleCommandTests.ExceptionRowList` row, which passes
`Refusal_IsExact_AndChangesNothing` and `StderrTemplatesTests.ExceptionLines_EachProduced_NoneExtra` unchanged on Linux
and macOS (exit 1, stdout empty, nothing written; every check a seam, no location read, no terminal read); every other
text (after the vault opens: D4, D5, D6, D7's MAC text, `RecordedNotShown` with its exit 3, the cancel) is listed in a
new `ReportTemplates.AttachRuleLines`, pinned by its own drift test, `AttachRuleTemplatesTests.EachProduced_NoneExtra`
[Linux] (every template produced through Tasks 4 and 5's harness, none extra). **`ForegroundRefusal` is in both lists**
(GLM r3 M5, MiMo r3 M4): the early check produces it before the vault opens and the read's `NotForeground` after. In this order (design "`rule add`", steps 1-7):

1. **Checks** (D3), in this order: the platform (first, as `Rule` checks it today before the grammar, `:699-704`, so
   Windows always gets `WindowsRefusal`; MiMo r4 F5); the location's grammar (`AttachEntry.LocationReason`, the existing
   `The location isn't valid: it <reason>.` text, `ExtractCommand.cs:719-721`); both R5 proofs;
   `ctx.RequireSudo(…)` with the verb's own name (`"extract rule add"` or `"extract rule move"`, MiMo r1 F8: its text
   then tells a `rule move` user to run `rule move`); `SudoEscalated`; `legacy_tiocsti`; the controlling terminal
   (`AttachRuleChecks.Terminal`, D3); the foreground **(B3c, the early check)**; the process chains; the open flags
   (GLM r3 M6: `LinuxFileFlags.OpenFlags(AttachRuleChecks.Architecture())` null refuses here (`Architecture`, a
   `Func<Architecture>` seam, default `RuntimeInformation.ProcessArchitecture`), before anything is
   read, with `ArchitectureRefusal` = `rule add|move attach-setting doesn't know this processor's open flags, so it
   can't read the location safely. Nothing was read or written.`, listed in `ExceptionLines`). Then **the rules
   file, before the vault and the prompt** (GLM r2 M8): `ReadTrusted` and `Validate` on the current file, as D7 already
   does for `rule move`; an untrusted, ignored or invalid file refuses with its existing text
   (`DetectionRulesFile.Refusal(…)`), so the operator never types a value that can't be written.
2. **The vault, read-only** (design step 2): `ctx.Storage.LoadConfig()`, `ctx.Unlock`, `ctx.OpenVault(key, held)` with a
   `HeldOutput` as `ExtractCommand.Scan` holds it (`:107-121`), `FingerprintKeys.Derive`, `AttachMacKey.Derive`,
   `FingerprintRedaction.Matcher(ctx, view, keys, "extract rule add" | "extract rule move", changesFile: false)` (the
   verb's own name; refuses unfingerprinted records, `FingerprintTexts.Refusal`), held lines flushed through
   `RedactName` as `FlushAll` does. No `VaultWriter` is opened. Keys and views disposed in a `finally`. **B6's
   post-matcher rule** (GLM r2 M11, as `ExtractCommand.Scan` does at `:148-152`): once the matcher exists, every
   `TswapException` leaving `ExtractAttachRule` is rethrown with `matcher.RedactName(ex.Message)` and its exit code.
3. **The location, read once** (D5).
4. **The suggestion, with the vault** (D5): the location's own refusals, then every condition of "Suggested, exactly"
   but the target, then `FieldRules.ValidateValue`.
5. **The typed answer** (D2, D4).
6. **The write under the lock** (D6).
7. **The record line** on the terminal, then the stdout line (D4), after the write. **Any exception after the rename
   returns** (GLM r2 M3: writing either line, flushing the held lines, disposing the view or keys in the `finally`) is
   caught in `ExtractAttachRule`, never by `ExtractCommand.Execute`'s catch-all (`:85-88`, whose text says "nothing was
   changed"): `TswapException(RecordedNotShown, 3)` with `RecordedNotShown` =
   `'<location>' was recorded in attach_settings, but its confirmation couldn't be shown; check it with tswap extract rule
   list.` (GLM r1 minor 9).

### D2. The terminal read: `ITerminal.ReadAnswer`

`ITerminal` gains (default interface members, so `FakeTerminal` and other implementations compile unchanged until they
override):

```csharp
public enum AnswerOutcome { Line, EndOfInput, NotForeground, TakenOver }

/// <summary>A read's outcome; Line holds the bytes (the caller zeroes them). ToString prints the outcome only.</summary>
public sealed record TerminalAnswer(AnswerOutcome Outcome, byte[]? Line)
{
    public override string ToString() => $"TerminalAnswer({Outcome})";   // explicit: the synthesised one would print Line (MiMo r3 M5)
}

TerminalAnswer ReadAnswer(string prompt) => throw new NotSupportedException();
/// <summary>The terminal's session id (tcgetsid), or null when it can't be read.</summary>
int? SessionId() => null;
/// <summary>Whether this process's group is the terminal's foreground group; null when it can't be told.</summary>
bool? InForeground() => null;
```

`ControllingTerminal.UnixTty.ReadAnswer(prompt)` (Linux and macOS compile it; only Linux calls it: on macOS it throws
`PlatformNotSupportedException` before any call, since `pipe2` doesn't exist there, MiMo r1 F11), in this order:

1. **`saved` first, then the handlers** (GLM r4 M7, as `ReadSecret` reads it first): `tcgetattr` into `saved` (a
   failure gives `EndOfInput`, nothing written; `tcgetattr` from a background group sends no SIGTTOU), so no handler can
   ever restore an unread, all-zero mode. Then `PosixSignalRegistration` for SIGINT, SIGTERM, SIGQUIT and SIGHUP (each: bracketed paste off,
   then the saved terminal settings put back; the default action then ends the process, as `ReadSecret` documents,
   `:160-171`); and SIGCONT (under the same lock-and-finished pattern as `ReadSecret`, `:183-198`): set `stopped`, write
   the paste-off sequence, put back the saved settings with `TCSANOW` (`TcsaNow`, as `ReadSecret`'s `Restore`,
   `:158`), write one byte to a self-pipe, `context.Cancel = true`. **No
   `ResumedText`, and the quiet mode is not set again.** SIGTSTP stays unintercepted (`:160-167`: a handler would swallow
   the stop).
2. **Foreground, before anything is written:** `InForeground()`, which is `tcgetpgrp(fd) > 0 && tcgetpgrp(fd) ==
   getpgrp()` (Linux `tiocgpgrp` returns `pid_vnr` of the foreground group, 0 when there is none or it is outside the
   caller's PID namespace, and `-ENOTTY` when the fd isn't the caller's controlling terminal, `drivers/tty/tty_jobctrl.c`
   at v6.17). On Linux it is **null** when `tcgetpgrp` or `getpgrp` fails (an error, `-ENOTTY` included) and **false**
   when they answer and differ or the foreground group is 0 (GLM r3 M7); false or null gives `NotForeground` and
   nothing is written. Why first (MiMo r1 F7): `tcsetattr` from a
   background process group goes through `__tty_check_change` (`tty_jobctrl.c`), which sends SIGTTOU and stops the
   process unless SIGTTOU is ignored or blocked (then the call proceeds) and returns `-EIO` for an orphaned group; this
   check refuses every one of those cases before any `tcsetattr`, which is stricter than relying on any of them. Don't
   remove it as redundant.
3. **Settings: a known-clean mode, never the inherited one** (GLM r3 I1, controller ruling). `AnswerMode(saved)` (new,
   beside `LineMode`, `:231-240`, which stays as it is for `ReadSecret`), set with `TCSAFLUSH`; a failure gives
   `EndOfInput` (fail closed: nothing is read with the echo on), as `ReadSecret` does (`:149-150`). `AnswerMode` **starts
   from `LineMode(saved, echo: false)`** (MiMo r4 F3: so it sets `ICANON | ISIG | ICRNL`, clears `ECHO`, `ECHONL`,
   `INLCR` and `IGNCR`, as `LineMode` does), then:
   - clears in `c_iflag` `IGNBRK` (`0x1`), `PARMRK` (`0x8`), `INPCK` (`0x10`), `ISTRIP` (`0x20`), `IUCLC` (`0x200`),
     `IXON` (`0x400`), `IXANY` (`0x800`), `IXOFF` (`0x1000`), and in `c_lflag` `IEXTEN` (`0x8000`) and `EXTPROC`
     (`0x10000`; GLM r4 M6: with it set `n_tty` queues raw and CR doesn't end the line);
   - sets `c_cc` (at offset 17 of `struct termios`) to the defaults: `VINTR` (index 0) `0x03`, `VQUIT` (1) `0x1c`,
     `VERASE` (2) `0x7f`, `VKILL` (3) `0x15`, `VEOF` (4) `0x04`, `VSUSP` (10) `0x1a`; and to `_POSIX_VDISABLE` (`0` on
     Linux) `VSTART` (8), `VSTOP` (9), `VEOL` (11), `VREPRINT` (12), `VDISCARD` (13), `VWERASE` (14), `VLNEXT` (15),
     `VEOL2` (16).
   The flag values and `c_cc` indices are Linux's `include/uapi/asm-generic/termbits.h` and `termbits-common.h`
   (x86-64 and arm64 share them); the default `c_cc` values are `INIT_C_CC` in `include/linux/termios_internal.h`, and
   the disabled value is `__DISABLED_CHAR` (`'\0'`) in `include/linux/tty.h` (MiMo r4 F4: the second group is a
   deliberate disable, not the kernel's default). Check each against those files at v6.17; a difference is a stop and
   report, never a guess. Why: the kernel's
   `n_tty` applies `ISTRIP`, `IUCLC`, `VLNEXT` (with `IEXTEN`), the erase and kill characters and flow control to the
   input before the line is read (`drivers/tty/n_tty.c` v6.17, `:1265`, `:1364-1370`, `:1578-1581`), and any process
   of the terminal's session can set them (a background `tcsetattr` with SIGTTOU ignored or blocked proceeds); under
   default `use_pty`, sudo copies the operator's terminal's input flags and special characters into its pty
   (`lib/util/term.c`, `sudo_term_copy`). Inherited, they would let a typed line be compared stripped, lower-cased or
   thinned.
4. **Bracketed paste on, then the prompt** (GLM r1 minor 11: no unbracketed window between them): `ESC [ ? 2 0 0 4 h`
   (bytes `1b 5b 3f 32 30 30 34 68`) written raw through `Write`'s byte path, never through `TerminalSafeLine`, then the
   prompt; `Write` writes straight to the fd (no buffer), so both are on the terminal before the read starts.
5. **The read:** `poll` on the terminal fd and the self-pipe's read end (both `POLLIN`, no timeout, `EINTR` retried);
   the pipe readable, or `stopped` set, gives `TakenOver`; otherwise one byte is read (as `ReadBytesLine`, `:254-292`) and
   the loop polls again; LF ends the line (a trailing CR is dropped); end of input with no byte gives `EndOfInput`.
6. **Every exit path** (`finally`, exceptions included): `ESC [ ? 2 0 0 4 l` (`1b 5b 3f 32 30 30 34 6c`) raw, the saved
   settings back, `"\n"`, the handlers disposed, both pipe ends closed. A line already read is zeroed on any outcome but
   `Line`.
7. **After the read:** `stopped` set, or `InForeground()` not true, gives `TakenOver` (the line zeroed); and a
   `tcgetattr` (into a zero-initialised buffer of the length `ITermiosCalls.Get` fills) whose **forced fields** differ
   from step 3's (MiMo r4 F8, GLM r4 M8: `c_iflag`, `c_lflag` and `c_cc[0..16]`, not the whole buffer, which holds
   speed bits and unused `c_cc` the kernel or libc may fill differently) gives `TakenOver` too (GLM r3 I1.2: a session member
   changed the line discipline during the read; this matters under `!use_pty`, where tswap's terminal is the
   operator's). **Racy, stated:** a change made and undone within the read is not seen. **Residuals, stated** (GLM r2 M7,
   MiMo r3 C1): a whole line read in the instant between the resume and the managed SIGCONT handler setting `stopped`
   is returned as `Line` (`TCSAFLUSH` at step 3 discarded anything older); it is input that arrived after the prompt,
   which is the operator's typing only under condition 1 (a terminal's own reply to bytes an agent wrote is input too,
   D4).

**The zeroing observer** (GLM r4 M2): `UnixTty.ZeroedForTests` (`internal static Action<byte[]>?`) is called with each
line buffer just after it is zeroed (`TakenOver_ForegroundAfter`, `TermiosChanged_DuringRead`).

**The handler seam** (GLM r3 M6): `UnixTty.AnswerHandlers(Action<byte[]> write, Action restore)` (internal static)
returns the `(PosixSignal Signal, Action<PosixSignalContext> Handler)` list step 1 registers, so a unit row can check
each signal is there and each handler writes the paste-off bytes and restores, without delivering the signal.

**The read seam** (MiMo r2 I1 and minor 3): `UnixTty.OpenPath` gains an optional `IAnswerCalls? answerCalls` beside
`termios` and `foreground`: `internal interface IAnswerCalls { int Pipe2(Span<int> fds, int flags); int Poll(int fd,
int pipeReadFd); int Read(int fd, Span<byte> into); int Write(int fd, ReadOnlySpan<byte> bytes); }`, default
`LibcAnswerCalls` (libc `pipe2`, `poll`, `read`, `write`). Steps 4-6 go through it, and nothing else: `ReadSecret` and
`ReadLine` keep their own `ReadBytes`. A test wraps the default to throw from `Read` after the prompt
(`Exception_PasteOff`) or to record the fds `Pipe2` returns (`SelfPipe_NonBlocking`).

The self-pipe is `pipe2(O_CLOEXEC | O_NONBLOCK)` on Linux (`LinuxFileFlags.Cloexec` = `0x80000`, `NonBlock` = `0x800`,
from `include/uapi/asm-generic/fcntl.h`, which x86-64 and arm64 both use), so the SIGCONT handler's write never blocks
(GLM r1 minor 6); a full pipe (`EAGAIN`) already signals. `SessionId()` is `tcgetsid(fd)` (Linux `tiocgsid`: `-ENOTTY`
when the fd isn't the caller's controlling terminal or when the tty has no session, MiMo r1 F6); a result of 0 or less,
or an error, is null. `ReadSecret` and `ReadLine` keep #295's and #296's behaviour, byte for byte.
`WindowsConsole.ReadAnswer` throws `InvalidOperationException(NeverReads)` as its other reads do (`:348-350`); it is
never reached (D3). For in-process pty tests, `UnixTty.OpenPath` gains an optional `Func<bool?>? foreground` seam
replacing `InForeground` (a pty the test opened is not the test process's controlling terminal, so the real query
answers `-ENOTTY`).

### D3. The checks (step 1), per platform

`TswapCli/AttachRuleChecks.cs` (new). **Seams**, each an `internal static` field reset by a test fixture in `finally`
(`StaticSeamCollection`):

- `Platform` (via `DetectionRulesFile.Location.Platform`, as today) and `NamespaceProbe.Calls` (as today);
- **`Scope()`** (new, `internal static IDisposable`): saves every seam below and puts each back on `Dispose`, so a test
  row (including a shared `ExceptionRowList` row, Task 2) resets them by disposing it;
- `SudoEscalated` (`Func<CommandContext, bool>`, default `ctx.Env.SudoEscalated`);
- **`InvokingUid`** (`Func<CommandContext, uint?>`, default the uid `CliEnvironment.CheckInvokingUser` returns for
  `SUDO_USER`/`SUDO_UID`; null refuses with `NoInvokingUserRefusal` = `rule add|move
  attach-setting couldn't tell which user ran sudo. Nothing was read or written.`);
- `LegacyTiocsti` (`Func<byte[]?>`), `Processes` (`IProcessTable`, below, which also reads `/proc/self/stat`'s pid
  through `SelfPid()`, so the namespace check is a seam too), `Architecture` (`Func<Architecture>`, D1.1);
- `AttachLocationRead.Calls` (D5.3) and `AttachLocationRead.ValidateValue` (`Func<string, string?>`, default
  `FieldRules.ValidateValue`; Task 3's `ValidateValue` row, so no TswapCore change), `ExtractAttachRule.AfterRename`
  (`Action?`, called inside the post-rename block, D1.7; `RecordedNotShown`'s second case throws from it),
  `UnixTty.ZeroedForTests` (D2): all reset by `Scope()` too (GLM r4 M2);
- **`Terminal`** (`Func<CommandContext, ITerminal?>`, default `ctx => ctx.Terminal?.Invoke()`): **the one place the
  command gets its terminal.** In-process tests set it to a `FakeTerminal`, or to a `UnixTty` opened on the slave side
  of a pty the test created (`UnixTty.OpenPath(slavePath, termios, foreground)`);
- **the rules location**: `DetectionRulesFile.Location` (`DetectionRulesFile.cs:131`), set in-process through
  `RulesSeams` (`DetectionRulesFileTests.cs:9-28`), as every rules test does.

**`CliHost`'s rule stays** (GLM r1 Critical, controller ruling): in test mode the context has no terminal
(`Terminal = testKey is null ? ControllingTerminal.Open : null`, `CliHost.cs:96-99`, "a test's own may never answer"),
and B3c doesn't change it: the test process's real controlling terminal is never opened. **The Debug switch**, in a
Debug build only, inside `CliHost`'s existing `#if DEBUG` block (`:64-70`), when `TSWAP_TEST_KEY` is set and
`TSWAP_TEST_ATTACH_CHECKS=1`, for the end-to-end rows (Task 5):

- `NamespaceProbe.UseTestProof()` (Debug-only, above), `SudoEscalated` true, `LegacyTiocsti` `30 0a`, `Processes` a table that answers every pid
  with parent 1, `comm` `bash` and `environ` `PATH=/usr/bin` (clean and readable; no real `/proc` read), `InvokingUid` this process's effective uid;
- `Terminal` = `_ => ControllingTerminal.UnixTty.OpenPath(getEnv("TSWAP_TEST_ATTACH_TERMINAL"))` when that variable is a
  path, else `_ => null` (so `NoTerminalRefusal`). The path is the slave of a pty the **test** created; the test's helper
  child made it the binary's controlling terminal (Task 5's harness), so `InForeground()` and `SessionId()` answer with
  the real ioctls. `/dev/tty` is never opened;
- `DetectionRulesFile.UseTestLocation(getEnv("TSWAP_TEST_RULES_PATH"), <effective uid>)` (Debug-only, above), which
  sets `Location` to `new RulesLocation(path, new RealRulesFileSystem(), ProcessHardening.Current, new HashSet<uint> {
  owner }, <the folder two levels above the file>)`, when that variable is an absolute path; else `Location` is
  unchanged (the real `/etc/tswap`, which the test never uses).

A Release build has no such path (`DebugSwitch_ReleaseHasNone` pins every occurrence of the three variable names and of
`UseTestLocation` and `UseTestProof`, in TswapCli and TswapCore).

| Check | Linux | macOS | Windows |
|---|---|---|---|
| platform | runs on | refuses: `rule add|move attach-setting needs Linux: macOS can't turn off TIOCSTI, so a process started from this terminal could type the answer.` (design text; XNU's `ttioctl_locked`, `case TIOCSTI:`, lets a non-root caller push a byte into its controlling terminal open for reading, and no sysctl turns that off) | refuses with `ExtractCommand.WindowsRefusal`, as every `rule add` does (`:699-704`): no operator rules file exists there. Nothing is opened: no terminal, no vault, no file. This is Windows' compromise: entries can't be made or applied there; a real run stores every setting as a secret, and the report's rule line reads `(operator rules aren't applied here: not supported on Windows)` |
| both R5 proofs | `NamespaceProbe.Probe()`, by outcome (`NamespaceProbe.cs:27`): `KernelTooOld` the existing `KernelRefusal`; `ForeignUser` the existing `ForeignNamespaceRefusal`; `Incomplete` **(B3c, GLM r1 minor 3)** `IncompleteRefusal` = `rule add|move attach-setting need tswap to prove this is the system's own namespaces, and ` + `NamespaceProbe.CatchAllReason` + `. Nothing was read or written.`; `MountUnproved` `MountRefusal` = `rule add|move attach-setting need tswap to prove this is the system's own mount namespace (Linux 6.17 or later, outside any container): the checks it makes read /proc by path. Nothing was read or written.` | not reached | not reached |
| sudo | `ctx.RequireSudo("extract rule add" \| "extract rule move")` (its existing text, the verb's own name), then `SudoEscalated` true, else `SudoUserRefusal` = `rule add|move attach-setting runs under sudo from the vault user's own login: as root without SUDO_USER (a root login, su, or a service) there is no vault user whose key could check the value. Nothing was read or written.` (GLM r3 M4: from a `sudo -i` root shell `SUDO_USER` is set, `SudoEscalated` is true, `CliEnvironment.cs:259-263`, #178, and the command runs); then `InvokingUid` not null | | |
| `legacy_tiocsti` | `/proc/sys/dev/tty/legacy_tiocsti` read whole; passes only when its bytes are exactly `30 0a` (`"0\n"`). Parser-first: the entry's handler is `proc_dobool` (`drivers/tty/tty_io.c` at v6.17, `tty_table`), which prints the value through `proc_dointvec`'s `proc_put_long` (`"%s%lu"`) and a line feed; with it 0, `tiocsti()` returns `-EIO` to any caller without `CAP_SYS_ADMIN` in the initial user namespace (`if (!tty_legacy_tiocsti && !capable(CAP_SYS_ADMIN))`). A missing file (before Linux 6.2), an unreadable one, `"1\n"`, or any other bytes (a second line, white space, a sign) refuse: `TiocstiRefusal` = `rule add|move attach-setting needs dev.tty.legacy_tiocsti set to 0, so no process but root can type into this terminal: run sudo sysctl -w dev.tty.legacy_tiocsti=0 and keep it in a file under /etc/sysctl.d/. Nothing was read or written.` | | |
| controlling terminal | `AttachRuleChecks.Terminal(ctx)` (the binary's `ControllingTerminal.Open()`, `/dev/tty`); null refuses: `NoTerminalRefusal` = `rule add|move attach-setting asks for the value on a terminal, and this process has none. Nothing was read or written.` | | |
| foreground (early, B3c) | `InForeground()` not true (false or null) refuses with D4's foreground text | | |
| process chains | `IProcessTable` (below); a detection refuses with `MultiplexerRefusal` = `rule add|move attach-setting refuses to run inside a terminal multiplexer, an editor's terminal or a terminal other programs can type into (tmux, screen, zellij, dtach, abduco, VS Code, JetBrains, kitty, WezTerm, Konsole, Neovim, Vim, Emacs): another program can type there. Run it in a plain terminal. Nothing was read or written.`; anything unreadable with `ChainUnreadableRefusal` = `rule add|move attach-setting couldn't check the processes this terminal runs under. Nothing was read or written.` | | |

**sudo, as this brief relies on it** (GLM r1 I-1; checked against sudo 1.9.17p2's `sudo(8)`, `sudoers(5)` and `NEWS`
on Fedora 44, and GLM's reading of sudo main's `src/exec_pty.c` and `src/exec_monitor.c`):

- **`use_pty` is on by default from sudo 1.9.14** (`NEWS` for 1.9.14: "The use_pty sudoers option is now enabled by
  default"; `sudoers(5)`, `use_pty`). sudo then runs the command in a new pty: a second sudo process, the **monitor**,
  "creates a new terminal session with itself as the leader and the pty as its controlling terminal" (`sudo(8)`,
  "Process model") and relays the operator's terminal to it. So under default sudo, tswap's `/dev/tty` is **sudo's
  pty**: `InForeground()` and `SessionId()` are asked of it, and tswap's session leader is the monitor. The session chain
  (monitor → sudo → the operator's shell → … → 1) then overlaps the own chain; both reach the operator's shell, which is
  where `TERM_PROGRAM` and the multiplexer variables are set. `env_reset` drops them from tswap's environment only;
  sudo's own `environ`, and the monitor's (a fork of sudo), still hold what the operator's shell exported.
- **sudo starts the command in the background of its pty** when sudo itself is in the background of the operator's
  terminal (`sudo … &`), when its standard input or output is a pipe or a socket, or when sudo is in the foreground but
  not a process-group leader and its standard input isn't a terminal (`exec_pty.c` at sudo main, `:1210`, `:1221-1266`,
  as GLM read it in rounds 1 and 2): then `InForeground()` is false and the command refuses with D4's foreground text.
  Fail-closed whichever way sudo decides.
- **`sudo timeout 30 tswap …` is not refused under `use_pty`**: the monitor makes the command (`timeout`) a process-group
  leader and the pty's foreground group, so `timeout`'s `setpgid(0, 0)` (coreutils `src/timeout.c`, without
  `--foreground`) changes nothing and tswap, in that group, is in the foreground; the prompt appears and the operator
  answers. Under `Defaults !use_pty`, `timeout` without `--foreground` moves itself out of the operator's terminal's
  foreground group, and the command refuses.
- **Under `Defaults !use_pty`**, tswap's `/dev/tty` is the operator's terminal and its session leader the shell that
  terminal started; the session chain then covers a tswap whose own chain no longer passes through that shell (one
  re-parented to PID 1, say).
- **Credential caching** (the guarantee's condition 2): `timestamp_type` defaults to `tty` ("one time stamp record is
  used for each terminal", `sudoers(5)`, sudo 1.8.21 and later; `plugins/sudoers/timestamp.c`), so a pty an agent opens
  needs the password again, unless sudo is configured otherwise (`global`, `ppid`, `NOPASSWD`, `!authenticate`). The
  ticket of the **operator's** terminal is shared by every process of the user in that terminal's session, and
  `rule add` itself refreshes it (GLM r2 M1). What stops an agent process in that session from running `sudo tswap
  extract rule add …` there is, under `use_pty`, **sudo's relay** (the command's input is the operator's terminal,
  `exec_pty.c:1198-1207`, not the agent's) together with `TIOCSTI` being closed; **not** the foreground check alone
  (MiMo r4 F2): a session member that blocks SIGTTOU can `tcsetpgrp` its own group to the foreground
  (`tty_jobctrl.c`, `tiocspgrp` and `is_ignored`, which counts a blocked signal as ignored). Task 6 says so and advises
  `sudo -k` after a `rule add`.
- **A re-parented sudo** (GLM r2 design note 2, a residual, stated): under `use_pty`, if sudo's parent is gone before
  the walk (sudo re-parented to PID 1 or a subreaper), the operator's shell is in neither chain. What the shell
  exported is still in sudo's own `environ` (above), so the variable markers still refuse; what is lost is a `comm`
  marker above the shell (a `screen`, `dtach` or `abduco` server) and anything the shell held without exporting. Named
  in Task 6's docs, not closed.

**The process chains, parser-first** (design step 1, last bullet). `IProcessTable.Read(int pid) → ProcessFacts?`
(`ProcessFacts(int Pid, int ParentPid, byte[] Comm, byte[] Environ)`, `ToString` printing the pid only), null when
anything can't be read. The real Linux table:

- opens `/proc/<pid>` with `O_RDONLY | O_DIRECTORY | O_CLOEXEC` and reads `stat`, `comm` and `environ` with `openat`
  relative to that descriptor, as `PeerIdentity` pins a peer (`PeerIdentity.cs:307`): once the directory is open, the
  inode holds the process's `struct pid`, so a process that has gone never has another process answer for it: once
  reaped it fails the `openat` (`ENOENT`); exited but not yet reaped (a zombie, no memory map), the open of `environ`
  fails (`ESRCH`, `environ_open` through `mm_access`), and a read on an `environ` opened before it exited gives 0
  bytes, which the zero-byte rule below makes null (MiMo r3 M3); any failure is null;
- `stat`: the parent is the second field after the **last** `)` (`comm` may hold spaces and `)`; as
  `ChildProcesses.cs:105-106`), decimal digits only, else null;
- `comm`: at most 16 bytes; one trailing LF removed;
- `environ`: read whole, at most `ExtractInputs.MaxFileBytes` bytes (more is null); **a read of zero bytes is null**
  **(B3c, MiMo r1 F5)**: the kernel returns 0 bytes, not an error, for a process with no user memory map yet
  (`fs/proc/base.c`, `environ_read`), so an empty `environ` is unreadable, never "no markers". Entries are the
  NUL-separated byte strings (a final empty piece after the last NUL is ignored). An entry's **name** is its bytes
  before the first `=`, or the whole entry when it has none. Compared as bytes, never decoded.

Detection, refusing when **any** process of either chain has:

- an entry whose name is exactly `TMUX`, `STY` or `ZELLIJ` (any value, empty included, and an entry without `=`); names
  are case-sensitive on Linux, compared ordinally; also, by the same rule (MiMo r3 I3, controller ruling; these survive
  D3's re-parented-sudo residual, where a `comm` marker above the shell is lost):
  - zellij: `ZELLIJ_SESSION_NAME` and `ZELLIJ_SESSION_ID` (set by `zellij-utils/src/envs.rs`, `set_session_name`,
    `set_session_id`), and `ZELLIJ_SOCKET_DIR` (read there by `get_socket_dir`; a user sets it, zellij doesn't, so an
    operator who exports it everywhere must run `rule add` without it: fail-closed);
  - abduco: `ABDUCO_SESSION` and `ABDUCO_SOCKET` (`abduco.c`, `set_socket_name`, `setenv`; `abduco.1`, ENVIRONMENT);
  - dtach sets no variable (its sources call no `setenv`), so it stays a `comm` check;
- an entry whose name is `TERM_PROGRAM` and value `vscode`, or `TERMINAL_EMULATOR` and value `JetBrains-JediTerm`, the
  value compared ignoring ASCII case **(B3c: a tightening)**; every such entry is looked at, not only the first, so a
  second `TERM_PROGRAM` can't hide behind a first;
- a `comm` that starts, ignoring ASCII case, with `tmux`, `screen`, `zellij`, `dtach` or `abduco` (covers `SCREEN`);
  and **(B3c, controller ruling on MiMo r4 F1)** with `kitty`, `konsole`, `wezterm` (covers `wezterm-gui` and
  `wezterm-mux-ser`, the 15-byte form of `wezterm-mux-server`), `nvim`, `vim`, `gvim` or `emacs` (covers a versioned
  `emacs-29.4`): these own the shell when it runs in them, so they are its ancestors, and a `comm` can't be changed
  from outside without ptrace. A process's `comm` is the base name of the file it executed, at most 15 bytes
  (`fs/exec.c` v6.17, `begin_new_exec`: `__set_task_comm(me, kbasename(bprm->filename), true)`); the names are the
  executables each project installs (kitty: `kitty`; Konsole: `konsole`; WezTerm: `wezterm`, `wezterm-gui`,
  `wezterm-mux-server`; Neovim: `nvim`; Vim: `vim`, `gvim`; Emacs: `emacs`, and on some distributions a versioned
  `emacs-<version>` the `emacs` link points at). Check each against the project's build or package file list; a name
  that differs is a stop and report. Fedora's `vi` (vim-minimal, built without `+terminal`) is not in the list;
- **a terminal other programs can type into** **(B3c, controller ruling 2026-12-08 on GLM r2 design note 1)**: an
  entry whose name is exactly one of these (any value, empty included, and an entry without `=`), each verified from
  the project's own source or documentation (parser-first: the name the program sets, not a guess):
  - kitty (remote control, `kitten @ send-text`): `KITTY_WINDOW_ID`, `KITTY_PID`, `KITTY_LISTEN_ON`,
    `KITTY_PUBLIC_KEY` (kitty docs, "Glossary", "Variables that kitty sets when running child programs");
  - WezTerm (`wezterm cli send-text`): `WEZTERM_PANE` (WezTerm docs, `wezterm cli`: "If the $WEZTERM_PANE environment
    variable is set, it will be used"; `ExecDomain`: "WEZTERM_PANE is the pane id that will be used for the newly
    spawned pane") and `WEZTERM_UNIX_SOCKET` (`wezterm-client/src/client.rs`; WezTerm's author, discussion #1017:
    "Processes spawned by that wezterm have environment variables set that `wezterm cli` can use", listing
    `WEZTERM_PANE` and `WEZTERM_UNIX_SOCKET`; GLM r3 M2, MiMo r3 I3);
  - Konsole (D-Bus `sendText`): `KONSOLE_DBUS_SERVICE`, `KONSOLE_DBUS_SESSION` (`src/session/Session.cpp`,
    `addEnvironmentEntry`, under `HAVE_DBUS`), `KONSOLE_DBUS_WINDOW` (`src/ViewManager.cpp`, `createSession`), and
    `KONSOLE_VERSION` (`src/session/SessionManager.cpp`, `applyProfile`, KDE review D12621, 2018; set with or without
    D-Bus; MiMo r3 I2);
  - Neovim's `:terminal` and `jobstart()` (RPC `nvim_chan_send`): `NVIM` (neovim PR #11009, merged 2022-05-03, backported
    to 0.7: "$NVIM is available to all child processes of Nvim started by jobstart() and :terminal"), and
    `NVIM_LISTEN_ADDRESS`, which older Neovim exported to `:terminal` children (neovim issue #6764);
  - Vim's `:terminal` (`term_sendkeys`): `VIM_TERMINAL` (Vim `runtime/doc/terminal.txt`, `terminal-unix`:
    "VIM_TERMINAL v:version");
  - Emacs' `shell`, `term`, `ansi-term`, `vterm` and the like: `INSIDE_EMACS` (GNU Emacs manual, "Interactive Shell":
    "Emacs sets the environment variable INSIDE_EMACS in the subshell"; emacs-libvterm sets `INSIDE_EMACS=vterm`).
  An operator whose everyday terminal is one of these runs `rule add` in another. (Round 2 left `KONSOLE_VERSION` out
  because its setter was looked for in `Session.cpp` only; it is in `SessionManager.cpp`, and it is in the list now.)

The chains: **own**, from this process's parent up to PID 1 inclusive; **session**, from the terminal's session id
(`SessionId()`) up to PID 1 inclusive. Before either, `/proc/self/stat` is read and its first field must equal
`Environment.ProcessId`, else `ChainUnreadableRefusal` **(B3c)**: the pids `getpid`, `tcgetsid` and the `stat` files give
are then in one PID namespace numbering, so the chains name the processes they mean. Each walk stops after PID 1, ends at
a parent of 0, and refuses beyond 256 steps (a loop or a corrupted table). **Refusing with `ChainUnreadableRefusal`**
**(B3c, MiMo r1 F5, GLM r1 minor 5)**: `SessionId()` null; the session leader's `/proc/<pid>` gone (the walk can't
start); any process of either chain whose `Read` is null (a zero-length `environ` included). A stated consequence: a
process of either chain started with an empty environment (`env -i sudo …` makes sudo, and under `use_pty` its monitor,
such a process) refuses; run `rule add` without `env -i`. Nothing read is printed, logged or kept after the check; the
`Environ` arrays are zeroed.

**Between two steps of a walk** (MiMo r1 F9, stated): the pinned descriptor covers one process's reads, not the step
from a child's `stat` to opening `/proc/<parent>`. An ancestor that dies in that window has its children re-parented
(to PID 1 or a subreaper), and its pid could in theory be reused; in practice every marker sits on the terminal's own
shell or above it, and that shell's death hangs up the terminal and ends the read. Named in Task 6's docs, not closed.

**Keystroke-transforming settings, a residual class** (the design lists X11 keymap remapping): besides the line
discipline (D2.3 closes tswap's own terminal; the operator's terminal under `use_pty` stays adjustable, Task 6),
**Alacritty's live configuration** belongs here (controller ruling on GLM r3 M2): `alacritty msg config` changes the
running terminal's configuration, key bindings included (`extra/man/alacritty-msg.1.scd`), which can rewrite what a
key sends; it doesn't inject input on its own, so Alacritty gets no marker, and the class falls under condition 1.

What else this can't detect is the design's list ("What it can't detect") and "The guarantee, exactly" above: restated
in the docs task, not graded here.

### D4. The prompt, the answer and the record line

- **The prompt** (design step 5, the design's text): five lines, each through `Validation.TerminalSafeLine`:
  `Type the setting value you expect at <location>, by hand and from memory (don't paste).` /
  `If you have to open the file or the repository to find it, you are trusting what is there: cancel,` /
  `and take it from a source the agent can't write.` /
  `It will be kept as a field on its secret, visible to anyone who can run 'tswap field show'.` /
  `It isn't echoed; an empty line cancels: `.
- **The answer**, in this order: `EndOfInput`, or a `Line` of length 0, is the cancel; `NotForeground` refuses with
  `ForegroundRefusal` = `rule add|move isn't in its terminal's foreground: run it directly from an interactive shell, not
  in the background (&), not in a pipeline, and not under a wrapper that starts its own process group; nothing was
  recorded.` (GLM r1 I-1: under default sudo a pipeline is the usual cause; GLM r2 M5: no `timeout` example, since
  under default `use_pty` `timeout` prompts);
  `TakenOver` refuses with `the terminal was taken over during the read; nothing was recorded.`; a line holding
  `1b 5b 32 30 30 7e` or `1b 5b 32 30 31 7e` (`ESC[200~`, `ESC[201~`) or **any byte outside `20`-`7e`** refuses with
  `that answer was pasted or held control characters; type the value by hand. Nothing was recorded.` (every setting
  shape is printable ASCII, so the byte rule costs nothing and makes the marker rule a subset). **The byte rule also
  refuses a terminal's replies** (GLM r3 M1, MiMo r3 C1): a reply to a query another process wrote to the terminal
  arrives as input, and every ESC-led one carries `1b`: the cursor-position report to `CSI 6 n` (`ESC [ r ; c R`), the
  device-attributes reply to `CSI c` (`ESC [ ? … c`), XTVERSION (`ESC P > | … ESC \`), an OSC 52 clipboard read
  (`ESC ] 52 ; …`). **One reply class is ESC-free**: a terminal's **answerback** to ENQ (`05`): xterm's
  `answerBackString` ("the string that xterm sends in response to an ENQ (control/E) character from the host",
  `xterm(1)`) is settable from the user's own X resources, so it can be printable ASCII and pass this rule. That class
  is a residual under condition 1, never claimed closed (Task 6). Then
  `ExtractAttachRule.AnswerMatches(byte[] answer, string value)` (internal) decodes the bytes as ASCII, normalises both
  sides to NFC and compares them ordinally; the NFC step is defence in depth (through the command both sides are ASCII,
  so it never changes anything; GLM r2 M4, MiMo r2 minor 5) and is pinned by a unit row on `AnswerMatches`; a difference
  refuses with `the value typed doesn't match the value at <location>; nothing was recorded. If you typed it from the
  file, the file may have been changed: check it against a source the agent can't write.` The answer's bytes are zeroed
  in a `finally`; the strings made from them can't be (a stated parser residual).
- **`rule move` only:** `AttachMac.Matches(key, oldEntry, value)` must hold, else `the value typed doesn't match the
  value recorded for <old location>, or the vault key changed; nothing was recorded. Use rule add at the new location.`
- **The record line**, after the write, written to the terminal only (never stdout or stderr), through
  `TerminalSafeLine`: `Recorded <location> = <value>, beside <key path>[, <key path>…].`, the key paths being B3b D2's
  `Target.KeyPath` texts (redacted, from the file); with no target, `Recorded <location> = <value>, beside no secret yet
  (it attaches once one is there).` `rule move`: `Moved <old location> to <new location> = <value>, beside …`. The value
  has passed the printable-ASCII rule.
- **stdout**, after the write: `Added '<location>' to attach_settings in <rules path>.` / `Moved '<old>' to '<new>' in
  attach_settings in <rules path>.` (no value); a re-add with an equal MAC writes nothing and prints `'<location>'
  already holds this value in attach_settings; nothing changed.` (exit 0, no record line). A failure printing either
  line after a write is D1.7's `RecordedNotShown`.

### D5. The location, read once, and the suggestion

`TswapCli/AttachLocationRead.cs` (new, Linux), from the parsed location's `<file>`:

1. `realpath(<file>)` must equal `<file>` byte for byte, else `<location>'s file isn't its own real path (a link or a
   moved file); nothing was read.`
2. **Type before any open:** `statx(AT_FDCWD, <file>, AT_SYMLINK_NOFOLLOW (0x100), STATX_TYPE | STATX_MODE |
   STATX_NLINK | STATX_UID | STATX_INO | STATX_SIZE (0x1 | 0x2 | 0x4 | 0x8 | 0x100 | 0x200))`; the returned `stx_mask`
   must hold every requested bit, and `stx_mode & 0xF000` must be `0x8000` (a regular file), else `<location> isn't a
   regular file; nothing was opened.` (a FIFO, a device, a socket, a folder, a link). Offsets in `struct statx`
   (`include/uapi/linux/stat.h`): `stx_mask` 0, `stx_nlink` 16, `stx_uid` 20, `stx_mode` 28 (`u16`), `stx_ino` 32,
   `stx_size` 40, `stx_dev_major` 136, `stx_dev_minor` 140; the existing `FStat` (`DetectionRulesFile.cs:733`) reads
   mode and uid at the same offsets (`:744-745`). `stx_dev_major`/`_minor` are copied whatever the mask (`fs/stat.c`,
   `cp_statx`, v6.17: verified by both round-1 reviewers).
3. **Open:** `open(<file>, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC)` with
   `LinuxFileFlags.OpenFlags` (moved from `RealRulesFileSystem.LinuxOpenFlags`, `:681-692`); an unknown architecture
   never gets here (D1.1's `ArchitectureRefusal`). **The syscall seam** (GLM r3 M6): `AttachLocationRead.Calls`
   (`internal static ILocationCalls`, reset by `Scope()`): `RealPath`, `StatxPath`, `Open`, `StatxFd`, `ReadLink`,
   `Read`, `Close`, default libc; `Fifo_NoHang`, `Device_And_Socket` and `ParentSwapped` wrap it ("the `open` seam").
4. **The descriptor:** `statx(fd, "", AT_EMPTY_PATH (0x1000), same mask)` must give a regular file with the same
   device and inode as step 2, and `readlink("/proc/self/fd/<fd>")` must equal `<file>` byte for byte (a parent swapped
   for a link, or the file deleted and shown with ` (deleted)`, refuses). Refusal text as step 2's.
5. **Extract's admission** (GLM r2 M2: this is the `Collect` that `ExtractScan.Run` makes itself, `ExtractScan.cs:178-180`,
   at step 6; there is no second pass) with a pinned `IExtractFileFacts`
   (`PinnedFileFacts`, new) that answers from the descriptor: `LinkCount` its `stx_nlink`, `Owner` its `stx_uid`,
   `EffectiveUid` the **invoking** user's uid (`AttachRuleChecks.InvokingUid`; null refuses), `Mode`, `FileId` (dev, ino),
   `EntryType` regular, `IsLink` false, `IsReadOnlyAttribute` false (Linux has no such attribute; MiMo r2 minor 4),
   `RealPath` `<file>`, and `OpenRead` a read-only `MemoryStream` over one buffer read
   from the descriptor (at most `MaxFileBytes + 1` bytes). **A second `OpenRead` throws `InvalidOperationException`**: the
   file is read once. **For any path but `<file>`, every nullable member answers null (as for a missing file),
   `IsLink` and `IsReadOnlyAttribute` answer true, and `OpenRead` throws** (GLM r1 minor 4). The not-read reason comes
   from the one `InputEntry` of step 6's result (`result.Files[0].Entry.Reason`); any not-read reason refuses: `<location>'s file isn't one extract reads (<reason text>);
   its entry would never act. Nothing was recorded.`, the reason text from `ReportTemplates.FileReason`.
6. **The scan:** `ExtractScan.Run` over that one path with the pinned facts, `Vault` an `ExtractVaultView` over the
   read-only view (no `AttachMacKey`) and `RealRun` false. **The repository file is never opened as root** (this
   process is root, and the file is agent-writable): `PinnedFileFacts` answers null for every path but `<file>`, so
   `ExtractInputs.DisplayFor` and `WorkTreeOf` (`ExtractInputs.cs:513-543`) find no work tree, `entry.WorkTreeRoot` is
   null, and `LoadRepository` (`ExtractScan.cs:192-198` at 25792a4) is never reached. That is the closure; no flag is
   added (GLM r4 A: a `RepositoryWords` flag would be dead code). Stated consequence: a location that is a K hit only
   through the repository's `key_words` can't get an entry (`not-a-setting-key`, the safe direction). The buffer is zeroed after the scan, and the result's `Planned`
   (`PlannedIndex`) is disposed in the same `finally` (GLM r1 minor 10).
7. **The location's item** (the same lookup as `Verdicts`): with the file's scalar at the key part, in order:
   - the scalar's line holds a valid tswap marker after it (YAML: `Exclusions.YamlMarker` on a comment of that line,
     found as `Markers` finds one, `:293-301`, **whatever its words**: a `:previous` or `:discarded` marker, which
     `Markers` then skips as a target, refuses here too, MiMo r3 M6): `<location> holds a tswap marker: an earlier run stored this value. Take it back
     first (see "Taking a stored value back").` (design text, the docs section's title);
   - no such scalar: `not-in-file`;
   - `not-a-setting-key`, `never-suggest`, `no-shape`: the verdict's own computation, without the target condition
     (`public static string? SettingShapes.LocationVerdict(ExtractItem? item, ScannedScalar scalar,
     IReadOnlyList<ExtractItem> items, OutputRedaction redaction, IExtractVault vault)`, returning `not-a-setting-key`,
     `never-suggest`, `no-shape` or null, the part of `Verdicts` before `no-target`, shared so the two can't drift; GLM
     r3 M6);
   - `FieldRules.ValidateValue(value)` refusing: `field-value`.
   Each refuses with `<location> can't have an attach entry: <text>. Nothing was recorded.`, `<text>` from a new
   `ReportTemplates.LocationRefusalTexts` (GLM r4 M3: the existing note constants don't hold these as sentences):
   `not-in-file`: `there is no value at this location in the file`; `not-a-setting-key`: `NoteTexts["not-a-setting-key"]`;
   `never-suggest`: `the value there may be a secret`; `no-shape`: `NoteTexts["no-shape"]`; `field-value`: `the value
   there can't be held in a field`. All in `AttachRuleLines`. The value itself is never shown.
8. **The targets for D4's record line** (GLM r1 minor 2): `Verdicts` visits only locations that have an entry, and this
   one may have none yet, so the targets come from `SettingShapes.AttachTargets(item, items, redaction, vault)` (B3b D2:
   the same function `Verdicts` uses, live filter and dedupe included), possibly none.

### D6. The write under the lock

`DetectionRulesFile.Change` (`:488-594`) is split into its lock-and-write core and the list edit (GLM r2 M9):
`private static string ChangeCore(Func<RulesContent, ContentChange> decide, bool validateOutput, Action<string> warn)`
does what `Change` does today (folder, lock, stale temporaries, the trusted read and validation, the write), and hands
`decide` the whole current `RulesContent` (`DetectionRulesFile.cs:82`) **under the lock**. `public sealed record
ContentChange(RulesContent? NewContent, string Line)`: `NewContent` null means "no change" and `Line` is then the note;
otherwise `Line` is the stdout line; a refusal is a `TswapException` thrown from `decide`. `Change(list, text, add,
warn)` keeps its signature and calls `ChangeCore` with its own word-list edit as `decide` and `validateOutput: false`;
`public static string ChangeAttach(Func<RulesContent, ContentChange> decide, Action<string> warn)` calls it with
`validateOutput: true`. **The split is behaviour-preserving for `Change`**: it keeps its signature and its behaviour, and
its tests (`DetectionRulesFileTests`, `ExtractRuleCommandTests`) stay green unchanged.

- **add:** an entry with this location keeps its `id`; its new MAC (computed now, from D5's NFC value, never a re-read)
  equal to the stored one is "no change" (D4's note); otherwise its `value_mac` is replaced. No entry: an `id` is drawn
  (`AttachRuleChecks.RandomId`, a seam; default 8 bytes of `RandomNumberGenerator` as 16 lower-case hex) and drawn again
  while it equals an `id` in the file under the lock; the entry `{ id, location, value_mac }` is appended.
- **move:** the old location must still have an entry whose `id` and `value_mac` equal those read before the prompt, and
  the new location none, else `the rules changed while rule move ran; nothing was recorded. Run it again.`; only the
  entry's `location` is replaced.
- **`ChangeAttach` only** (`validateOutput`; new behaviour, not part of the split, GLM r1 minor 8): the text it is about
  to write must pass `Validate` before the rename, called with a no-op `warn` (GLM r4 M12: the first validation already
  printed any duplicate or built-in warning); a failure is an internal error, nothing renamed. `Change` doesn't
  gain this check.

### D7. `extract rule move attach-setting <old> <new>`

D1's steps with these changes: both locations pass `LocationReason`; `old == new` (ordinal) refuses before anything is
read: `rule move needs two different locations; to confirm a location's value again, use rule add.`; `RequireSudo`
names `extract rule move`; after step 1's checks, **before the vault and the prompt**, the current rules file is read
(`ReadTrusted` and `Validate`) and the old location must have an entry (`<old location> has no attach entry; nothing was
recorded.`) and the new none (`<new location> has an attach entry already; remove it first or use rule add there.
Nothing was recorded.`); steps 2-5 run on the **new** location; then D4's MAC check against the old entry; then D6's
move and D4's lines.

### D8. Usage

`RuleUsage` (`ExtractCommand.cs:668-670`) gains `| sudo <prefix> extract rule add attach-setting <location> | sudo
<prefix> extract rule move attach-setting <old location> <new location>` before the help sentence; `HelpUsage` (`:17-18`)
gains `| extract rule move attach-setting <old> <new>`. **Their pinned copies change in the same commit** (GLM r1 minor
1): `ReportTemplates.BuildExceptions`' `ScanUsage` constant (`ExtractReportTemplates.cs:307`, `"Usage: tswap " +` the
help usage) and its rule-usage string (`:315-316`); the drift test (`StderrTemplatesTests.ExceptionLines_EachProduced_NoneExtra`)
fails otherwise. **All of D8 is Task 5's** (GLM r4 M5: the usage shouldn't advertise `rule move` while it still
refuses), and the same commit **regenerates `docs/commands.md`'s generated command block** (`:956`), since
`CommandReferenceTests.CommandReferenceIsCurrent` (a plain `[Fact]`, `TswapTests/Docs/CommandReferenceTests.cs:44-57`)
compares it with `CommandReference.Generate()`, which embeds `HelpUsage` (GLM r4 B). The `ExtractRuleCommandTests.Usage`
change is owner-sanctioned ("Existing tests" item 2).

### Task 1: `ITerminal.ReadAnswer`

Files: `TswapCli/ITerminal.cs`, `TswapCli/ControllingTerminal.cs`; tests `TswapTests/ControllingTerminalAnswerTests.cs`
(new, [Linux]: pty rows send SIGCONT to the test process as `ReadSecret_Resume_DiscardsWhatWasTypedBeforeTheStop` does,
`ControllingTerminalPtyTests.cs:91-108`), `TswapTests/FakeTerminal.cs` (a scripted `ReadAnswer`, `SessionId`,
`InForeground`), and `TswapTests/PtyTestSupport.cs` (new): `ControllingTerminalPtyTests`' private `Pty` and
`ObservedTermios` move there as `internal` types (GLM r4 M14: a change to existing test code, not to an assertion; the
existing rows use them unchanged).

Write the tests, run them and quote the failures, then write the code (D2). Each pty row opens its own `openpty` pair,
opens the slave side with `UnixTty.OpenPath(slavePath, termios, foreground, answerCalls)`, and reads what the code wrote from the
master. The pty is never the test process's controlling terminal; the `foreground` seam stands in for `tcgetpgrp`.

| Test | Input | Expected |
|---|---|---|
| `Line` | type `bearer\r` | `Line` with `bearer`; written: `1b 5b 3f 32 30 30 34 68`, then the prompt, later `1b 5b 3f 32 30 30 34 6c`; echo off during the read; settings put back (flags equal before and after) |
| `PasteMarkers_Returned` | type `1b 5b 32 30 30 7e` `x` `1b 5b 32 30 31 7e` `\r` | `Line` holding those bytes (the caller refuses) |
| `EndOfInput` | Ctrl+D (`04`) at line start | `EndOfInput`; paste off written |
| `NotForeground_Before` | `foreground` seam false; and null | `NotForeground` each; nothing written to the master; no `tcsetattr` call |
| `TakenOver_Cont` | after the mode is set, `kill(getpid(), SIGCONT)` | `TakenOver` at once (no further typing), no `ResumedText`, paste off written, settings restored |
| `TakenOver_ForegroundAfter` | seam true before, false after the line; and true before, null after | `TakenOver` each, the line zeroed (a buffer seam observes it) |
| `SettingsFail` | `tcgetattr` seam fails | `EndOfInput`, nothing read |
| `Exception_PasteOff` | an `IAnswerCalls` wrapping the default whose `Read` throws `IOException` on its first call (after the paste-on bytes and the prompt are written) | the exception propagates; the master shows the paste-off bytes after the paste-on bytes; settings restored; the pipe's fds closed |
| `SelfPipe_NonBlocking` | an `IAnswerCalls` wrapping the default that records the fds `Pipe2` returns; type `x\r` | while the read waits, `fcntl(F_GETFL)` on the write end holds `O_NONBLOCK` (`0x800`) and `O_CLOEXEC` on both (`F_GETFD`) |
| `CleanLineMode` | the test pre-sets the pty to `istrip iuclc iexten ixon erase x kill y lnext z` (through the slave's `tcsetattr`); type `XyzQ\r` | `ObservedTermios` shows step 3's mode (every listed flag cleared, every listed `c_cc` at its default or `0`); `Line` is exactly `XyzQ` |
| `TermiosChanged_DuringRead` | a `termios` seam whose `Get` after the read returns a mode with `ISTRIP` set | `TakenOver`, the line zeroed |
| `Handlers_Listed` | `UnixTty.AnswerHandlers` with a recording writer | SIGINT, SIGTERM, SIGQUIT, SIGHUP and SIGCONT listed; each of the first four writes the paste-off bytes and restores |
| `MacOs_Throws` [macOS] | `ReadAnswer` on any `UnixTty` | `PlatformNotSupportedException`, nothing written |
| `ReadSecret_Unchanged` | every `ControllingTerminalPtyTests` row | green unchanged |

The SIGINT, SIGQUIT and SIGHUP handlers are pinned by `Handlers_Listed` (above), since those signals end the process. The end-to-end signal rows
(`Signal_PasteOff`, `StopThenCont`) are in Task 5, after the prompt exists.

Break-it-once: write `ResumedText` and resume in the SIGCONT handler → `TakenOver_Cont` fails (the read waits); drop the
`finally`'s paste-off → `EndOfInput` and `Exception_PasteOff` fail; write the prompt before paste-on → `Line` fails;
use `LineMode` instead of `AnswerMode` → `CleanLineMode` fails.

### Task 2: the checks

Files: `TswapCli/AttachRuleChecks.cs` (new, with `IProcessTable`, the Linux table and the seams), `TswapCli/CliHost.cs`
(the Debug switch); tests `TswapTests/Extract/AttachRuleChecksTests.cs` (new; the table rows over a fake
`IProcessTable`; the real table read only for processes the test started).

Write the tests, run them and quote the failures, then write the code (D3).

| Test | Seams | Expected |
|---|---|---|
| `Order` | each check made to fail in turn, the earlier ones passing | the refusal of the first failing check; later seams never asked |
| `Windows` | platform Windows | `WindowsRefusal`; `AttachRuleChecks.Terminal`, `ctx.Storage` and every check seam never asked |
| `MacOs` | platform Mac | the macOS text; nothing else asked |
| `R5_Each` | `FakeNamespaceCalls` giving each outcome: kernel too old, foreign user, incomplete, proved user with mount `0xF0000002` | `KernelRefusal`, `ForeignNamespaceRefusal`, `IncompleteRefusal`, `MountRefusal` |
| `RootShell` | `RequireSudo` passes, `SudoEscalated` false | `SudoUserRefusal` |
| `NoInvokingUser` | `InvokingUid` null | `NoInvokingUserRefusal` |
| `RequireSudo_VerbName` | sudo bypass off, not privileged; `add` and `move` | the existing text naming `extract rule add` and `extract rule move` respectively |
| `Tiocsti` | bytes `0a30`, `31 0a`, `30`, `30 0a 30 0a`, `20 30 0a`, null; and `30 0a` | each refuses with `TiocstiRefusal` except `30 0a` |
| `NoTerminal` | `AttachRuleChecks.Terminal` returns null | `NoTerminalRefusal` |
| `Background_Early` | `FakeTerminal.InForeground` false; and null | the foreground text each; no process read |
| `Chain_EachMarker` | own chain `[self → 900 → 1]`, one row each: `TMUX=` (empty), `TMUX` (no `=`), `STY=x`, `ZELLIJ=0`, `TERM_PROGRAM=vscode`, `TERM_PROGRAM=VSCode`, `TERMINAL_EMULATOR=JetBrains-JediTerm`, a second `TERM_PROGRAM=vscode` after `TERM_PROGRAM=x`, comm `tmux: server`, `SCREEN`, `zellij`, `dtach`, `abduco`; and each programmable-terminal name: `KITTY_WINDOW_ID=1`, `KITTY_PID=9`, `KITTY_LISTEN_ON=unix:/tmp/k`, `KITTY_PUBLIC_KEY=x`, `WEZTERM_PANE=0`, `KONSOLE_DBUS_SERVICE=:1.2`, `KONSOLE_DBUS_SESSION=/Sessions/1`, `NVIM=/run/user/1/nvim.1.0`, `NVIM_LISTEN_ADDRESS=/tmp/n`, `VIM_TERMINAL=901`, `INSIDE_EMACS=29.1,comint`, `WEZTERM_UNIX_SOCKET=/run/w`, `KONSOLE_VERSION=241202`, `KONSOLE_DBUS_WINDOW=/Windows/1`, `ZELLIJ_SESSION_NAME=s`, `ZELLIJ_SESSION_ID=1`, `ZELLIJ_SOCKET_DIR=/tmp/z`, `ABDUCO_SESSION=a`, `ABDUCO_SOCKET=/tmp/a`, and `NVIM` without `=`; and each terminal or editor comm: `kitty`, `konsole`, `wezterm-gui`, `wezterm-mux-ser`, `nvim`, `vim`, `gvim`, `emacs`, `emacs-29.4`, `Kitty` (case) | `MultiplexerRefusal` |
| `Chain_SessionOnly` | the marker only in the session chain, the own chain clean (the `!use_pty` case of a tswap re-parented away from the operator's shell: own chain `[self → 1]`, session leader `700 → 600 (TERM_PROGRAM=vscode) → 1`) | refused |
| `Chain_UsePty_Overlap` | the default-sudo shape: own chain `[self → 820 (monitor) → 810 (sudo) → 800 (shell, TMUX=x) → 1]`, session id 820 | refused once (the shell is in both chains) |
| `Chain_Clean` | `TERM_PROGRAM=gnome-terminal`, `TMUXX=1`, `XTMUX=1`, `NVIM_APPNAME=x`, `KITTY=1`, `kitty_window_id=1` (names are case-sensitive), `INSIDE_EMACSX=1`, comm `bash` | passes |
| `Chain_Unreadable` | `Read` null for one ancestor; an ancestor whose `environ` has zero bytes; `SessionId()` null; the session leader's `Read` null (its `/proc` gone); `/proc/self/stat` pid differs from the process id; a loop of 257 | `ChainUnreadableRefusal` each |
| `Chain_NoValueKept` | a seam environment holding a stored value | not in any output; arrays zeroed after the check |
| `RealTable_OwnChild` [Linux] | the real table over a `sleep` child the test starts with `TMUX=t` in its environment | `Read(child)` finds the name; its parent is the test process |
| `Stat_ParentAfterLastParen` | `stat` texts `1234 (a) b (c)) S 77 …` and `1234 (sp ace) S 78 …` through the table's parser (a seam on the reader) | parents 77 and 78 |
| `Comm_16Bytes` | a `comm` of 16 bytes and LF, and one of 17 | the 16 bytes kept (LF removed); the 17-byte one null |
| `RealTable_ZeroEnviron` [Linux] | a test-made `ProcessFacts` reader over a file of zero bytes standing for `environ` (a seam on the reader) | null |
| `DebugSwitch_ReleaseHasNone` | a source test over `TswapCli/**/*.cs` and `TswapCore/**/*.cs` | every occurrence of `TSWAP_TEST_ATTACH_CHECKS`, `TSWAP_TEST_ATTACH_TERMINAL`, `TSWAP_TEST_RULES_PATH`, `UseTestLocation` and `UseTestProof` lies between an `#if DEBUG` and its `#endif` |
| `TestMode_NoContextTerminal` | `CliHost` with `TSWAP_TEST_KEY` set, with and without `TSWAP_TEST_ATTACH_CHECKS=1` | `ctx.Terminal` null each (CliHost's rule unchanged) |

Break-it-once: compare `TERM_PROGRAM` only on the first entry → the second-entry row fails; drop `KITTY_WINDOW_ID` from
the list → its `Chain_EachMarker` row fails; skip the session chain →
`Chain_SessionOnly` fails; treat a zero-byte `environ` as empty → `Chain_Unreadable`'s zero-byte case fails.

### Task 3: the location read and the suggestion

Files: `TswapCli/AttachLocationRead.cs` (new), `TswapCore/Extract/SettingShapes.cs` (`LocationVerdict`),
tests `TswapTests/Extract/AttachLocationReadTests.cs` (new, [Linux]: real files
in a temp folder owned by the test user, the `InvokingUid` seam set to that user; no root needed).

Write the tests, run them and quote the failures, then write the code (D5).

| Test | Location | Expected |
|---|---|---|
| `Reads_Once` | a good file; a facts wrapper that counts `OpenRead` | one read; a second `OpenRead` throws |
| `PinnedFacts_OtherPath` | `PinnedFileFacts` asked about another path | null for every nullable member, `IsLink` and `IsReadOnlyAttribute` true; `OpenRead` throws |
| `Fifo_NoHang` | a FIFO at the path | refused before any open (the `open` seam never called), no hang |
| `Device_And_Socket` | `/dev/null#token_url@1`; a Unix socket the test binds in the temp folder | each refused with the regular-file text before any open (the `open` seam never called) |
| `Folder`, `Symlink`, `HardLinked`, `Oversized`, `OtherOwner` (`InvokingUid` seam = another uid) | | each refused with its text |
| `NotItsRealPath` | `<file>` through a folder link | refused (realpath) |
| `ParentSwapped` | an `open` seam that swaps a parent folder for a link between `statx` and `open` | refused by the descriptor's real path |
| `DeletedAfterOpen` | an `open` seam that unlinks the file just after `open` (and puts a new file at the path) | refused: `readlink` shows ` (deleted)` (GLM r4 M10) |
| `HelmTemplate`, `ConfigLike`, `ExcludedPath` | | refused, naming the reason |
| `Marker` | `token_url: ""  # tswap: x` | the marker text |
| `NotInFile`, `NotSettingKey`, `NoShape` | | each text |
| `NeverSuggest_Vault` | the value stored in the vault; one containing a stored value; one holding a stored value percent-encoded (B3b D2's decoded copies); an F hit (a planned value equal); a key holding a stored value | the never-suggest text each, before any prompt |
| `ValidateValue` | a shape-passing value `ValidateValue` refuses (a seam: no real shape can) | the field-value text |
| `RepositoryWordsIgnored` | (a) a K hit only through a regular `.tswap/detection.json` holding that key word; (b) the same work tree with `.tswap/detection.json` a **symlink** to that file (MiMo r2 I2: `TryLoadRepository` refuses a symlink, `DetectionRulesFile.cs:306-307`, and `LoadRepository` throws it as a `TswapException`, `:288-293`, so opening it at all would fail the command) | (a) `not-a-setting-key`; (b) the same, and no `is a symlink; detection.json must be a regular file` text: the file was never loaded |
| `Targets_NoEntryYet` | a good location with no entry, two targets of one secret beside it, and a marker naming an absent secret | `AttachTargets` gives the one secret (dedupe), not the absent marker |
| `PlannedDisposed` | a good location | the scan's `PlannedIndex` disposed after D5 (an internal accessor) |
| `NoValueInText` | every row | no value in any refusal |

Break-it-once: drop the descriptor `readlink` check → `ParentSwapped` fails; allow a second `OpenRead` → `Reads_Once`
fails; open before the type check → `Device_And_Socket` fails (the `open` seam called); let `PinnedFileFacts` fall
through to the real facts for other paths → `RepositoryWordsIgnored` (b) fails with the symlink text (GLM r4 A).

### Task 4: `rule add attach-setting`

Files: `TswapCli/Commands/ExtractAttachRule.cs` (new), `ExtractCommand.cs` (`Rule` for `add`),
`TswapCore/Extract/DetectionRulesFile.cs` (`ChangeCore`, `ChangeAttach`), `TswapCli/ExtractReportTemplates.cs`
(`ExceptionLines`, `AttachRuleLines`, `LocationRefusalTexts`); tests `TswapTests/Extract/AttachRuleAddTests.cs`
(new; in process: `FakeTerminal` through `AttachRuleChecks.Terminal` with scripted `ReadAnswer` outcomes, `RulesSeams`
over `FakeRulesFileSystem`, every D3 seam passing unless the row says, a `FleetMachine` vault),
`TswapTests/Extract/AttachRuleTemplatesTests.cs` (new), and new `ExceptionRowList` rows. `rule move` keeps refusing with
`ExtractCommand.NotInThisVersion` until Task 5, so this commit removes only the `not-in-this-version-add` row.

**Platform** (GLM r2 I3; chosen: [Linux] marks, not a D5 seam): every row below but `AnswerMatches_Nfc`,
`Unfingerprinted` and the `ExceptionRowList` rows is **[Linux]**, since it reads a real location through D5
(`statx`, `open`, `readlink` of `/proc/self/fd`, all Linux). A D5 seam would let these rows run on macOS and Windows,
but D5 is the root-side read the command's safety rests on, so the rows exercise the real one; macOS and Windows reach
neither D5 nor the prompt (Task 2's `MacOs` and `Windows` rows).

**`ExceptionRowList` rows added** (input only: each passes the two existing tests' unchanged assertions on Linux and
macOS): one row per pre-vault refusal, its `Setup` putting an `AttachRuleChecks.Scope()` into
`ExtractRuleCommandTests.Held` (which both tests already dispose; its declared type widens from `FileStream?` to
`IDisposable?`, `:283`, MiMo r3 M2: a change to existing test code, not to an assertion, and both use sites compile
unchanged) and setting the seams, the platform seam to Linux for every row past the platform check (macOS CI runs them
too; GLM r3 section 5): the macOS text (platform Mac),
`IncompleteRefusal`, `MountRefusal`, `SudoUserRefusal`, `NoInvokingUserRefusal`, `TiocstiRefusal`, `NoTerminalRefusal`,
`ForegroundRefusal` (the early check, `FakeTerminal.InForeground` false), `MultiplexerRefusal`,
`ChainUnreadableRefusal`, `ArchitectureRefusal` (the `Architecture` seam answering one with no flags), and an untrusted
rules file (D1.1's read, its existing `Refusal` text). Each row's `Setup` also sets `AttachLocationRead.Calls` to one
that throws on any call (GLM r4 M11), so "no location read" is proved by the row passing, not just claimed.

Write the tests, run them and quote the failures, then write the code (D1, D4, D6, D8).

| Test | Setup | Expected |
|---|---|---|
| `Adds` | a good location, answer = the value | exit 0; the rules file holds `{ id, location, value_mac }` with B3b D1's MAC under the vault key, and **neither the value nor its unkeyed SHA-256 (hex or base64)** (MiMo r1 F3); stdout the added line; the terminal the record line naming the target's key path; the value nowhere on stdout or stderr |
| `Prompt_Exact` | | paste-on, then the five prompt lines, before the read; nothing about the value written before the answer |
| `Cancel` | `EndOfInput`; empty line | exit 1, cancel text, nothing written |
| `Pasted` | a line with `1b 5b 32 30 30 7e`; a line with `09`; with `7f` | the pasted text, nothing written |
| `Mismatch` | another value; a planted value (the file changed before the read, answer the expected one) | the mismatch text, no hint of either value, nothing written |
| `AnswerMatches_Nfc` (unit) | `ExtractAttachRule.AnswerMatches` with the bytes of `e` + U+0301 against U+00E9, and the reverse (C# escapes; the command's byte rule would refuse such an answer first, so only a unit row reaches it) | true each; `ab` against `ac` false |
| `RulesFile_BeforePrompt` | the rules file group-writable | its existing refusal; `ReadAnswer` never called; the vault never opened |
| `NotForeground`, `TakenOver` | those outcomes | `ForegroundRefusal`, the take-over text; nothing written |
| `ReAdd_Same` | `Adds` twice | second: no write (the file's bytes unchanged), the "already holds" note, exit 0, no record line |
| `ReAdd_New` | `Adds`, then the file's value and answer changed | same `id`, new `value_mac` |
| `IdRedrawn` | `RandomId` seam returns an existing `id` then a fresh one | the fresh one |
| `Concurrent` | the `decide` callback sees an entry at this location added after the prompt (a `FakeRulesFileSystem` seam) | that entry's `id` kept |
| `ChangeAttach_ValidatesOutput` | a `decide` seam returning an entry `Validate` refuses | internal error, nothing renamed; `Change`'s own rows unchanged |
| `NoTarget` | a location with no target | the record line ends `beside no secret yet (it attaches once one is there).` |
| `TargetPath_Safe` | a target key path holding LF and ESC (C# escapes) | one escaped line |
| `Unfingerprinted` | a record without fingerprints | the `FingerprintTexts.Refusal` text, before any read |
| `NoStdinRead` | `ctx.Console` input `bearer\n` (a pipe) and no terminal answer (cancel) | nothing written: stdin never read |
| `RecordedNotShown` | stdout that throws on write, after a good answer; and a held vault line whose flush throws in the `finally` after the rename | exit 3, `RecordedNotShown` on stderr, the entry in the rules file; never the internal-error text, each |
| `Redacted_AfterMatcher` | a refusal after the matcher exists whose text would hold a stored secret's name (a target key path equal to a stored value, through D5.7's refusal) | the text through `RedactName`: the name masked |
| `UserFolderUntouched` | run as the test user with the vault opened once before (as a user's vault has been) | every file under the config folder byte-identical, none new; a change is a stop and report (never a narrowed assertion). The hardware-lock folder is Task 5's `Foreground_Prompts` (MiMo r2 minor 7: the in-process harness never takes `CliHost.HardwareLock`) |
| `ThenRunAttaches` | `Adds`, then a real `extract` | attached (B3b Task 3's `Attaches`) |
| `ThenValueChanged` | `Adds`, then the file's value changed, then a real run | `value-changed`, stored, suggested |
| `ReKeyed` | `Adds`, then the run against another vault | `value-changed`; `rule add` again keeps the `id` and the run attaches |
| `TakeBack` | the design's scenario: a run stored the value as `S`; `rule add` refuses (marker); `get`, put back, `delete S`, `rule add`, run | attached; field label `extract:<id>` |
| `RuleAdd_Json`, `RuleAdd_JsonMarker` | the JSON section's rows (GLM r4 M13) | as stated there |
| `AttachRuleTemplates_EachProduced_NoneExtra` | every post-vault text of D1, D4, D5 and D6 produced through this table's rows | equal to `ReportTemplates.AttachRuleLines` as far as `rule add` produces it; Task 5 completes it with `rule move`'s |

Break-it-once: drop the NFC step on one side of `AnswerMatches` → `AnswerMatches_Nfc` fails; write before the
mismatch check → `Mismatch` fails (a file written); let the catch-all handle a post-write failure → `RecordedNotShown`
fails.

### Task 5: `rule move attach-setting`, the end-to-end rows

Files: `TswapCli/Commands/ExtractAttachRule.cs`, `ExtractCommand.cs` (`Rule` for `move`; `NotInThisVersion` removed;
`RuleUsage` and `HelpUsage`, D8), `TswapCli/ExtractReportTemplates.cs` (its `ExceptionLines` entry, `:317`, removed;
`rule move`'s texts added; the two pinned usage copies, D8), `docs/commands.md` (the generated command block only,
regenerated in this commit; GLM r4 B), `TswapTests/Extract/ExtractRuleCommandTests.cs` (`Usage`, owner-sanctioned);
tests
`TswapTests/Extract/AttachRuleMoveTests.cs` (new), `TswapTests/EndToEndTests.cs` (the [Linux, end-to-end] rows below
and their harness), `AttachRuleTemplatesTests` completed, and `ExceptionRowList`: the `not-in-this-version-move` row
removed (with `rule add`'s, "Existing tests" item 3) and rows for D7's pre-vault refusals added (`Same`, no old entry,
new location taken, and the `extract rule move` sudo text with `NeedsUnprivileged`). Every in-process row below is
[Linux] (it reads a real location through D5, as Task 4 explains).

**The end-to-end harness** (GLM r1 Critical, controller ruling): the test opens a pty pair (`openpty`, as `EnrolOnPty`,
`:1291-1305`) and starts a **helper child**, `/usr/bin/setsid --ctty` (util-linux: `setsid()`, then `ioctl(0,
TIOCSCTTY, 1)` on its standard input), with standard input, output and error on the slave. `ProcessStartInfo` can't
hand a child an fd, so the test starts a small wrapper script (as `EnrolOnPty` does, `:1291-1305`) that redirects
its standard input, output and error to the slave's path and then `exec`s `/usr/bin/setsid --ctty bash` (`set -m`
where a row needs job control; GLM r4 M4). That pty is then the controlling terminal of the helper's session, so the binary's
`InForeground()` and `SessionId()` answer with the real ioctls. tswap is started from that bash with `TSWAP_TEST_KEY`,
`TSWAP_TEST_SUDO_BYPASS=1`, `TSWAP_TEST_ATTACH_CHECKS=1`, `TSWAP_TEST_ATTACH_TERMINAL=<the slave's path, ptsname>`,
`TSWAP_TEST_RULES_PATH=<temp>/tswap/detection.json` (folder 0755, file 0644, both the test user's) and a test vault in
`TSWAP_CONFIG_DIR`. A missing `/usr/bin/setsid` fails the row with that reason (never a skip). The test waits on text
on the master, bounded only to fail a hung run, and the harness kills the session in a `finally`.

Write the tests, run them and quote the failures, then write the code (D7).

| Test | Setup | Expected |
|---|---|---|
| `Moves` | an entry at L1; the clone moved to L2; answer = the value | same `id` and `value_mac`, `location` L2; the next run attaches with the same label |
| `Same` | `move L L` | refused before anything is read |
| `NoOld`, `NewTaken` | | refused before the vault opens and before any prompt |
| `MacMismatch` | the file's value at L2 changed and typed (matching the file, not the MAC) | the MAC text, nothing written |
| `Concurrent_Removed` | the old entry removed under the lock (seam) | the "rules changed" text, nothing written |
| `EchoPipe` | stdin `v\n`, terminal cancel | nothing written |
| `CloneMoved_Scenario` (MiMo r1 F10; design "a clone moved", steps 1-4, one ordered test) | 1. before any run at L2: `rule move` keeps the label and the next run attaches; or `rule add` at L2 plus `field set NAME token_url=<value> --by extract:<new id>` before the run, which then attaches; 2. after a run stored it at L2: `rule add` and `rule move` refuse with the marker text; take-back, then step 1; 3. `rule add` at L2 without the handover (the field held by `extract:<old id>`): the next run gives `field-kept` once and converts the value once, later runs find a marker; 4. `field set` of the value before the take-back: refused by `FieldSecretCheck`; `field unset` instead of the handover: the delete marker is kept, `field-kept` as in 3 | each step as stated |
| `Background` [Linux, end-to-end] | bash with `set -m`: `tswap extract rule add attach-setting <L> & wait` | exit 1, the foreground text, no prompt text and no paste-on bytes on the master |
| `Foreground_Prompts` [Linux, end-to-end] | the same in the foreground, a good file, `HOME` a test folder and `TSWAP_TEST_YUBIKEY_LOCK=1` (the existing seam that takes `CliHost.HardwareLock` in test mode); the test types the value after the prompt shows | exit 0, the record line on the master, the rules file at `TSWAP_TEST_RULES_PATH` holds the entry; under `HOME`, no file is new or changed but the hardware lock at the path `CliEnvironment.YubiKeyLockPath` gives, and **every file and folder under `HOME` new or changed since the run started is owned by the test user** (MiMo r2 minor 7, MiMo r4 F7; under the test's bypass the run isn't root, so the real-sudo case stays controller check 8) |
| `Signal_PasteOff` [Linux, end-to-end] | `Foreground_Prompts` up to the prompt, then SIGTERM to tswap | the master shows the paste-off bytes after the paste-on bytes; tswap ends by the signal; the rules file unchanged |
| `Usage` | `rule --help`, `extract --help` | D8's forms; `ExceptionLines`' pinned copies equal them (the drift test); `docs/commands.md`'s block equals `CommandReference.Generate()` (`CommandReferenceIsCurrent` green) |
| `StopThenCont` [Linux, end-to-end] | at the prompt, type Ctrl+Z (`1a`), wait for bash's stopped line, type `fg\r` | the take-over text, exit 1, no `ResumedText`, the paste-off bytes after the resume, the rules file unchanged |

Break-it-once: drop the early foreground check and the read's before-check → `Background` fails (the prompt appears);
resume in the SIGCONT handler → `StopThenCont` fails.

### Task 6: docs (last)

Files: `docs/commands.md` (`rule add|move attach-setting` with every check and its remedy, what can't be detected, the
record line; the generated command block is Task 5's; `:1338`'s "not in this version" removed), `docs/security-model.md` (the
operator's terminal condition and its residuals), `AGENTS.md` (the command list: `extract rule add|move attach-setting`
under sudo), `TswapTests/Docs/us-spellings-allowed.txt` if needed. They state:

- **"The guarantee, exactly"** in its own words: what the checks establish, and that the operator typed it only if the
  operator's terminal isn't agent-driven **and** sudo isn't automatable (no `NOPASSWD` for it, no `!authenticate`,
  `timestamp_type` `tty` or `kernel`, no password the agent knows); otherwise an agent can run the command in a pty it
  controls, which tswap doesn't defend against (a sandbox's or MCP layer's job). The design's "An unattended run can't
  add or move an entry" is **not** copied as it stands; nothing in either file claims it, or an equivalent, without both
  conditions;
- the sudo facts of D3 (with `use_pty` on by default from sudo 1.9.14: the checks look at sudo's pty; pipelines and
  `&` refuse; `timeout` prompts under `use_pty` and refuses without `--foreground` under `!use_pty`);
- what the checks establish about the typing: no paste markers seen and printable ASCII, not "typed by hand" (a
  terminal without bracketed paste, or one switched off by a program writing to it, shows no markers);
- the terminals the chain check refuses (D3's list, with the reason: other programs can type into them), and those it
  **can't detect**: a terminal or editor that accepts input from other programs but sets none of D3's variables (tswap
  can't list them all; using one breaks condition 1), one of D3's terminals started by a launcher, wrapper or new-window
  command that scrubbed its variables (`env -u`, or a terminal configuration an agent edited; GLM r3 M8: `/proc/<pid>/
  environ` is the exec-time environment, so a later `unset` in a shell changes nothing it shows), and synthetic
  keyboard input through the display server (`xdotool`, `ydotool`), which reaches every terminal; possibly also Warp
  (`TERM_PROGRAM=Warp`), Terminator and Guake, not verified (GLM r4 M15);
- **ptrace over the operator's session** (MiMo r4 F1, controller ruling): a same-user process with ptrace rights can
  rewrite an ancestor's `environ` or force its `comm`, hiding D3's markers; condition 1 rules it out. The docs
  **recommend `kernel.yama.ptrace_scope` 1 or more** (`sysctl kernel.yama.ptrace_scope=1`, kept under
  `/etc/sysctl.d/`) for operators who use `rule add`; Fedora defaults to 0. tswap doesn't refuse at 0 (an open owner
  question);
- **the foreground check is not a barrier on its own** (MiMo r4 F2): a session member that blocks SIGTTOU can make its
  own group the foreground; under `use_pty` sudo's relay and the closed `TIOCSTI` are what keep its input out;
- **terminal replies** (MiMo r3 C1, GLM r3 M1): a terminal answers some bytes written to it with input; the ESC-led
  replies are refused by the byte rule (D4), but an ENQ **answerback** (xterm's `answerBackString`, settable from the
  user's own X resources) can be printable ASCII and pass; condition 1 rules it out, tswap can't;
- **keystroke-transforming settings**: X11 keymap remapping (the design's), Alacritty's live configuration
  (`alacritty msg config`, key bindings included), and, under `use_pty`, the operator's own terminal's line discipline
  (`stty iuclc`, a changed `erase` or `lnext`): sudo's raw mode (`sudo_term_raw`, which calls `cfmakeraw`) clears
  `ISTRIP` on the operator's terminal but keeps `IUCLC`, so lower-casing still acts before sudo relays the keys (GLM r3
  I1.4, GLM r4 M9); tswap's own terminal is set clean (D2.3), and under `!use_pty`, where
  it is the operator's, a change during the read refuses (racy);
- **root-owned files**: the evidence that `rule add` leaves none in the user's home under real sudo is manual
  (controller check 8), **accepted explicitly** (MiMo r4 F7); the automated rows run as the test user (GLM r3 M9). The hardware lock is already made as the invoking user under
  sudo (`YubiKeyLock.cs:13-15`, `:190-192`);
- the tickets (D3, GLM r2 M1): the operator's terminal's sudo ticket is shared by every process of the user in that
  terminal's session, and `rule add` refreshes it; what stops an agent there is sudo's relay with `TIOCSTI` closed, and
  `sudo -k` after a `rule add` ends the ticket;
- an interrupted read: after SIGKILL or a power loss during the prompt, the terminal stays in the answer mode with
  bracketed paste on until `reset` (MiMo r4 checklist; `ReadSecret` has the same exposure);
- the residuals: the design's "What it can't detect" list; the walk's step-to-step pid window (D3); a re-parented sudo
  under `use_pty` (D3: a `comm` marker above the operator's shell, and anything not exported, is then not seen); the
  resume race of D2.7 (only the operator's own line); the strings made from the typed answer; and that a real VT's `TIOCLINUX` paste needs `CAP_SYS_ADMIN` on the kernels this command
  runs on (`drivers/tty/vt/vt.c`, `tioclinux`, `TIOCL_PASTESEL`, at v6.17; MiMo r1), so it is no way in.

The test: the existing doc-link, command-reference and spelling tests pass. No security advisory or CVE id.

## Platforms

CI runs the unit suite on Linux, macOS and Windows. Rows are marked [Linux], [macOS] or [Windows] as stated; the rest
run everywhere.

- **Linux:** everything. Pty rows, the end-to-end rows and the real process table only on Linux.
- **macOS:** `rule add|move` refuse with the TIOCSTI text before anything is opened. `ReadAnswer` compiles but throws
  `PlatformNotSupportedException` there before any call (`MacOs_Throws`); its pty rows are [Linux] (the self-pipe uses
  `pipe2`, Linux-only).
- **Windows:** no operator rules file, so no entry can be made: `rule add|move` refuse with `WindowsRefusal` before the
  terminal, the vault or any file is touched (Task 2's `Windows` row, run in Windows CI). This is the owner's Windows
  compromise: it works, it is tested, and it makes nothing.

## JSON

B4b merges before B3c in every plan. If `origin/main` doesn't hold B4b when B3c starts, stop and report (GLM r2 M10);
never build these rows against an unmerged B4b. With B4b merged, B3c adds:

1. **The marker check at `rule add`** (D5 step 7) also recognises a JSON marker at the location: the scalar's value
   matching `Exclusions.JsonMarker` with `json` among its words, as `Markers` does (`SettingShapes.cs:302-306`).
2. **Rows:** `RuleAdd_Json` (Task 4's `Adds` on a JSON file, incl. a key holding `.` written `auth\.token_url`) and
   `RuleAdd_JsonMarker`.

## Existing tests

**Owner-sanctioned** (recorded on #171, 2026-12-08; the commit that makes each change names it as "owner-sanctioned
2026-12-08"):

1. `ExtractRuleCommandTests.RuleAddAttachSetting_RefusesInThisVersion` (`:471-485`): deleted; Tasks 4 and 5 replace it.
2. `ExtractRuleCommandTests.Usage` (`:173-175`), the expected usage text of five refusal rows: gains D8's two forms
   (Task 5).

3. `ExtractRuleCommandTests.ExceptionRowList` (`:178-200`): rows `not-in-this-version-add` and `-move` (`:185-186`)
   removed, with `ExtractCommand.NotInThisVersion` and its `ExceptionLines` entry (`ExtractReportTemplates.cs:317`):
   the two cases `Refusal_IsExact_AndChangesNothing` and `StderrTemplatesTests.ExceptionLines_EachProduced_NoneExtra`
   pin for them go with the behaviour, as item 1 goes (GLM r2 I2: a removal of pinned cases, so under the sanction, not
   input only; sanctioned with items 1 and 2). Task 4 removes `-add`, Task 5 `-move`.

**Input only** (redesign, GLM r2 I2; D1): the rows **added** to `ExceptionRowList` are pre-vault refusals only, each
passing both existing tests' unchanged assertions on Linux and macOS; the post-vault texts, `RecordedNotShown`'s exit 3
included, go to `ReportTemplates.AttachRuleLines` and their own new drift test, never to these rows. Neither existing
test's assertions or attributes change. **Test code that changes without an assertion change**: `Held`'s declared type
(Task 4) and the move of `Pty`/`ObservedTermios` into `PtyTestSupport.cs` (Task 1). `RulesOpenFlagsTests` is unchanged
(the forwarding names, "What B3c consumes").

Any other assertion that would change is a stop and report.

## File ownership

| File | B3c |
|---|---|
| `TswapCore/Extract/SettingShapes.cs` (`LocationVerdict`), `DetectionRulesFile.cs` (`ReadTrusted` public, `ChangeAttach`, `ContentChange`, `LinuxFileFlags`, `UseTestLocation`), `NamespaceProbe.cs` (`UseTestProof`) | edits |
| `TswapCli/ITerminal.cs`, `ControllingTerminal.cs` | D2 |
| `TswapCli/AttachRuleChecks.cs`, `AttachLocationRead.cs`, `Commands/ExtractAttachRule.cs` | new |
| `TswapCli/Commands/ExtractCommand.cs` (`Rule`, `RuleUsage`, `HelpUsage`), `ExtractReportTemplates.cs`, `CliHost.cs` (the Debug switch only) | edits |
| `docs/commands.md` (the generated block: Task 5; the rest: Task 6), `docs/security-model.md`, `AGENTS.md` | Tasks 5, 6 |
| `TswapTests/…` | the new files above; the changes under "Existing tests" |

## Out of scope

- Fill-time attach (B3b).
- An agent that drives the operator's terminal or a pty of its own while sudo is automatable ("The guarantee,
  exactly"), and the other terminal residuals the design lists under "What it can't detect": a sandbox's or an MCP
  layer's job.
- Hardening `rule list` or `rule remove attach-setting` (unchanged: no vault, no terminal).

## Checks for the controller

Manual, after the build, on the spare test machine (Linux 6.17 or later, outside any container, real sudo 1.9.14 or
later with its defaults; never the owner's keys):

1. `sysctl dev.tty.legacy_tiocsti=1`: `rule add` refuses with the remedy; at `0` it proceeds.
2. Inside tmux, screen and a VS Code terminal (`sudo` with its default `env_reset` and `use_pty`): refused.
3. A paste in GNOME Terminal and kitty at the prompt: refused, the terminal usable afterwards.
4. Ctrl+Z then `fg` during the prompt: the take-over text, the terminal usable, bracketed paste off.
5. `sudo tswap extract rule add … &`, `echo v | sudo tswap extract rule add …` and `sudo tswap extract rule add … | cat`:
   the foreground text (default `use_pty`). `sudo timeout 30 tswap extract rule add …`: the prompt appears (default
   `use_pty`; cancel it); with `Defaults !use_pty` in a sudoers drop-in, the same command gives the foreground text,
   and `timeout --foreground` prompts.
6. `echo v | sudo tswap extract rule add …` writes nothing (5's run), and stdin is never read.
7. A successful add, then a real run attaches; a changed value gives `value-changed`; `rule move` after `mv` of the clone.
8. Before and after a successful `rule add`: `touch <marker>`, then `find ~ -newer <marker> -user root` is empty (no
   root-owned file in the vault user's home, the `slot merge` bug class; MiMo r1 F4).
9. Terminal replies (GLM r3 M1): at the prompt, from another shell of the same user, `printf '\033[6n' > /dev/pts/N`
   (the operator's terminal): the pasted-or-control-characters text, nothing recorded. In xterm with an
   `answerBackString` set, `printf '\005' > /dev/pts/N` shows the residual (the answerback arrives as typed input); the
   docs say so.
10. Line discipline (GLM r3 I1.5): `stty istrip iuclc` in the operator's shell, then `sudo tswap extract rule add …`
    for a value with upper-case letters, typed exactly: refused as a mismatch under default `use_pty` (the operator's
    terminal lower-cased it before sudo's relay, `IUCLC` surviving `cfmakeraw`: the stated residual), never recorded as another value; with
    `Defaults !use_pty`, typed correctly: recorded (step 3's clean mode); and `stty iuclc` run from another shell of the
    session during the prompt under `!use_pty`: the take-over text.
11. ptrace (MiMo r4 F1): with `kernel.yama.ptrace_scope` 1, a same-user process can't attach to the operator's shell
    (`gdb -p <shell pid>` refused); at 0 it can, which is the docs' stated residual.

## Questions for the owner

1. **Refuse `rule add` and `rule move` when `kernel.yama.ptrace_scope` is 0?** Default: **no** (controller,
   2026-12-08). Refusing would close MiMo r4 F1's ptrace path, but Fedora defaults to 0, so a stock install would
   refuse; the docs recommend 1 or more instead (Task 6). "Existing tests" items 1-3 were sanctioned on #171 on
   2026-12-08.

## Amendment history

- 2026-12-08: split from B3b (controller, brief-sizing rule): B3b's D8-D15 became D1-D8 here and its Tasks 6-10 became
  Tasks 1-5, with their docs as Task 6; base "after B3b merges"; "What B3c consumes" added.
- 2026-12-08, round 1 (GLM `b3c-brief-r1-glm.md`, MiMo `b3c-brief-r1-mimo.md`; controller rulings). Applied:
  - GLM Critical (ruling): `CliHost`'s no-terminal rule in test mode is kept (row `TestMode_NoContextTerminal`).
    In-process pty rows open a test-made pty's slave through `UnixTty.OpenPath`; the command gets its terminal only
    through the named seam `AttachRuleChecks.Terminal`; the end-to-end rows use a helper child (`setsid --ctty`) that
    makes the test's pty the controlling terminal, with the Debug-only `TSWAP_TEST_ATTACH_TERMINAL`; the rules-location
    seam (`DetectionRulesFile.Location`, and `TSWAP_TEST_RULES_PATH` for the binary) and `InvokingUid` are named;
    `Signal_PasteOff` moved to Task 5, after the prompt exists.
  - MiMo F1 and GLM I-2 (ruling: the design's boundary stands): new section "The guarantee, exactly", stating both
    conditions (terminal not agent-driven; sudo not automatable: no `NOPASSWD`, per-terminal tickets, no known
    password); the design's "An unattended run can't add or move an entry" is qualified in the source table and must
    not be copied unqualified (Task 6); out-of-scope line restated.
  - GLM I-1: the sudo facts restated with version and source (sudo 1.9.14 `use_pty` default, `sudo(8)`'s monitor,
    background start for `&` and pipelines, `timeout` under `use_pty` and `!use_pty`); `Chain_SessionOnly`'s label
    corrected and `Chain_UsePty_Overlap` added; the foreground text names pipelines; the docs task and controller
    check 5 corrected.
  - MiMo F2: row `Device_And_Socket`. F3: `Adds` checks the rules file holds no value or SHA-256. F4:
    `UserFolderUntouched` widened to the lock folder; controller check 8. F5 (ruling): a null `SessionId()`, a gone
    session leader and a zero-byte `environ` all refuse with `ChainUnreadableRefusal`; rows in `Chain_Unreadable` and
    `RealTable_ZeroEnviron`; the `env -i` consequence stated.
  - MiMo F6: the `tiocgsid` sentence. F7: the SIGTTOU reasoning. F8: `RequireSudo` names the verb; row
    `RequireSudo_VerbName`. F9: the step-to-step pid window stated (D3, Task 6). F10: `CloneMoved_Scenario`,
    `StopThenCont`, `Exception_PasteOff`. F11: null rows for `InForeground`; `MacOs_Throws`.
  - GLM minors: 1 the pinned usage copies (D8); 2 `AttachTargets` for a location with no entry (D5.8,
    `Targets_NoEntryYet`); 3 `IncompleteRefusal`; 4 `PinnedFileFacts` for other paths; 5 a null `SessionId()` refuses; 6
    `O_NONBLOCK` self-pipe; 7 `HelpUsage` in Task 4; 8 `ChangeAttach`'s output check is new and its own, `Change`
    unchanged; 9 `RecordedNotShown`; 10 `Planned` disposed; 11 paste-on before the prompt.
  - Reviewer notes taken as corrections: a pinned `/proc/<pid>` gives `ENOENT` or `ESRCH` (GLM); `Change` ends at
    `:594`, `IExtractFileFacts` at `:55` (MiMo); `TIOCLINUX` paste line in the docs (MiMo).
  - Rejected: none.
- 2026-12-08, round 2 (GLM `b3c-brief-r2-glm.md`, MiMo `b3c-brief-r2-mimo.md`; controller rulings). Applied:
  - GLM I1 (ruling): "What B3c consumes" says B3c makes `SettingShapes.AttachTargets` public and declares
    `LocationVerdict` public (TswapCli calls both; TswapCore's internals go to `TswapTests` only). B3b's brief untouched.
  - GLM I2 (ruling, redesign chosen): pre-vault refusals become `ExceptionRowList` rows that pass the two existing tests
    unchanged on Linux and macOS (seams reset through the new `AttachRuleChecks.Scope()` in `Held`); every other text
    goes to the new `ReportTemplates.AttachRuleLines` with its own [Linux] drift test. The removal of the two
    `not-in-this-version` rows is restated as needing sanction ("Existing tests" item 3); Task 4 removes `-add`, Task 5
    `-move`, so `rule move` refuses as before until Task 5.
  - GLM I3 (ruling, [Linux] marks chosen over a D5 seam, reason in Task 4): Tasks 4 and 5's in-process rows are [Linux].
  - MiMo I1 and minor 3: the read seam `IAnswerCalls` (`Pipe2`, `Poll`, `Read`, `Write`) on `UnixTty.OpenPath`;
    `Exception_PasteOff` and `SelfPipe_NonBlocking` use it.
  - MiMo I2: `RepositoryWordsIgnored` proves the file unread with a symlinked `.tswap/detection.json`, which
    `LoadRepository` would refuse; break-it-once added.
  - GLM design note 1 (ruling, fail-closed): D3 refuses kitty (`KITTY_WINDOW_ID`, `KITTY_PID`, `KITTY_LISTEN_ON`,
    `KITTY_PUBLIC_KEY`), WezTerm (`WEZTERM_PANE`), Konsole (`KONSOLE_DBUS_SERVICE`, `KONSOLE_DBUS_SESSION`), Neovim
    (`NVIM`, `NVIM_LISTEN_ADDRESS`), Vim (`VIM_TERMINAL`) and Emacs (`INSIDE_EMACS`), each cited from the project's
    source or docs; `MultiplexerRefusal` names them; Task 6 names what still can't be detected. `KONSOLE_VERSION` (the
    ruling's example) is left out: no source for it was found, and the D-Bus pair covers Konsole's input path.
  - GLM design note 2 (ruling): the re-parented sudo under `use_pty` stated as a residual (D3, Task 6), with the
    correction that sudo's own `environ` still holds what the shell exported (`env_reset` acts on the command only).
  - GLM M12 (ruling): item 1 marked a precondition; owner question 1 covers items 1-3.
  - GLM minors: M1 ticket sharing and `sudo -k` (D3, Task 6); M2 one `Collect`, inside `Run`; M3 any exception after the
    rename; M4 and MiMo minor 5 `AnswerMatches_Nfc` as a unit row; M5 verb-neutral texts (`rule add|move`), the
    matcher's command by verb, no `timeout` example in `ForegroundRefusal`; M6 the pinned-directory sentence; M7
    `TCSANOW` in the SIGCONT handler, the flush wording, the resume race stated; M8 the rules file read before the vault
    and the prompt; M9 `ChangeCore`, `ContentChange` over `RulesContent`; M10 JSON rows: stop and report; M11 B6's
    post-matcher rule; the `ReadBytesLine` citation; sudo's third background rule.
  - MiMo minors: 4 `IsReadOnlyAttribute`; 6 the guarantee says "no paste markers observed"; 7 the hardware-lock check
    moved to `Foreground_Prompts` with `TSWAP_TEST_YUBIKEY_LOCK=1`.
  - Rejected: none (one ruling example, `KONSOLE_VERSION`, not added for want of a source, as recorded above).
- 2026-12-08, round 3 (GLM `b3c-brief-r3-glm.md`, MiMo `b3c-brief-r3-mimo.md`; controller rulings). Applied:
  - MiMo C1 and GLM M1 (ruling): "nothing else can type" removed from D2.7; condition 1 widened to "no agent causes
    input by any means", terminal replies to bytes an agent writes included; D4 says the byte rule refuses the ESC-led
    replies (`CSI 6 n`, `CSI c`, XTVERSION, OSC 52) and names the ESC-free ENQ answerback; Task 6 names it as a
    residual; controller check 9.
  - MiMo I1 (ruling): every TswapCore member TswapCli calls is public, listed per member in "What B3c consumes"
    (`ReadTrusted`, `ChangeAttach`, `ContentChange`, the open flags moved into a new public `LinuxFileFlags` since
    `RealRulesFileSystem` is an internal class); no `InternalsVisibleTo` for TswapCli; the Debug switch sets the rules
    location and the namespace proof through `UseTestLocation` and `UseTestProof`, public and Debug-only, pinned by
    `DebugSwitch_ReleaseHasNone` over both assemblies. B3b's `PlannedRecord.ShownName`/`ShownPath` (internal in its
    frozen brief, read from TswapCli) are noted for B3b's build; B3c uses neither.
  - MiMo I2, I3 and GLM M2 WezTerm (ruling): `KONSOLE_VERSION` (`SessionManager.cpp`) and `KONSOLE_DBUS_WINDOW`
    (`ViewManager.cpp`), `ABDUCO_SESSION`/`ABDUCO_SOCKET`, `ZELLIJ_SESSION_NAME`/`ZELLIJ_SESSION_ID`/`ZELLIJ_SOCKET_DIR`
    (the last read, not set, by zellij: noted), `WEZTERM_UNIX_SOCKET`, each cited; round 2's recorded Konsole reason
    corrected (its setter is in `SessionManager.cpp`, not `Session.cpp`).
  - GLM M2 Alacritty (ruling): no marker; Alacritty's live configuration named in the keystroke-transforming residual
    (D3, Task 6).
  - GLM I1 (ruling): D2.3 sets a known-clean `AnswerMode` (flags and `c_cc` named with values, to be checked against
    `termbits.h`); after the read a changed mode refuses (racy, stated); rows `CleanLineMode`,
    `TermiosChanged_DuringRead`; Task 6 residual; controller check 10.
  - GLM minors: M3 citations in B4b- and B3b-touched files are re-cited, not a stop; M4 `SudoUserRefusal` text; M5 and
    MiMo M4 `ForegroundRefusal` in both lists; M6 `LocationVerdict`'s signature, the D5 syscall seam
    (`AttachLocationRead.Calls`), the handler seam and row, `ArchitectureRefusal` in step 1; M7 `InForeground()`'s null
    and false; M8 the scrubbed-launcher residual; M9 manual evidence for root-owned files stated, rows
    `Stat_ParentAfterLastParen` and `Comm_16Bytes`; the `ExceptionRowList` rows set the platform seam to Linux; the
    1.7.4 `tty_tickets` precision.
  - MiMo minors: M2 `Held` widened to `IDisposable?`; M3 the `proc_put_long` format and the zombie's `environ` open;
    M5 `TerminalAnswer.ToString`; M6 any marker, `:previous` and `:discarded` included, refuses at D5.7; M7 (as GLM M3).
  - Rejected: none.
- 2026-12-08, round 4 (GLM `b3c-brief-r4-glm.md`, the rerun; MiMo `b3c-brief-r4-mimo.md`; controller rulings).
  Applied:
  - MiMo F1 (ruling): ptrace over the operator's session is condition-1 territory, named in "The guarantee, exactly"
    and in Task 6's residuals; the chain check also refuses the `comm` of kitty, konsole, wezterm (incl. `wezterm-gui`),
    nvim, vim, gvim and emacs (names from `fs/exec.c`'s `comm` rule and each project's executables); the docs recommend
    `kernel.yama.ptrace_scope` 1 or more; refusing at 0 is an owner question, default no.
  - GLM A (ruling): the dead `RepositoryWords` flag dropped; D5.6 names the real closure (`PinnedFileFacts` hides the
    work tree); the mutation is "pinned facts fall through to the real facts".
  - GLM B (ruling): the Usage change, the test's deletion and the `ExceptionRowList` row removal are owner-sanctioned
    (#171, 2026-12-08); D8 and the regenerated `docs/commands.md` block move to Task 5's commit together (also GLM M5).
  - GLM C (ruling): the old `RealRulesFileSystem.Linux*` names, the three `NoFollow` members included, forward to
    `LinuxFileFlags`, so `RulesOpenFlagsTests` is unchanged.
  - GLM minors: 1 the csproj citation; 2 the seams named and reset by `Scope()`; 3 `LocationRefusalTexts`; 4 the
    harness's wrapper script; 5 D8 in Task 5; 6 `EXTPROC` cleared; 7 `saved` read before the handlers; 8 the compared
    fields; 9 `cfmakeraw` clears `ISTRIP`, `IUCLC` survives; 10 row `DeletedAfterOpen`; 11 a throwing
    `AttachLocationRead.Calls` in the `ExceptionRowList` rows; 12 a no-op `warn` for `ChangeAttach`'s second
    `Validate`; 13 the JSON rows in Task 4; 14 `PtyTestSupport.cs`; 15 Warp, Terminator and Guake in the docs'
    unverified list.
  - MiMo F2 the relay, not the foreground check, as the barrier (D3, Task 6); F3 `AnswerMode` starts from `LineMode`; F4
    `INIT_C_CC` and `__DISABLED_CHAR` cited; F5 the platform check first; F6 as GLM M1; F7 `Foreground_Prompts` checks
    ownership under `HOME`, and the manual evidence is accepted in the docs; F8 as GLM M8; the interrupted-read line.
  - Rejected: none.
  - **Frozen after this entry** (controller, 2026-12-08): remaining issues go to code review.
- 2026-12-29, a correction after the code review of PR #546 (#549); the text above stays as it was frozen:
  - Controller check 10 and Task 6's keystroke bullet: under sudo's default `use_pty`, `stty istrip iuclc` **before** sudo
    has no effect, and a value typed exactly is recorded as itself. What can transform the typing there is `stty` on the
    operator's terminal from another shell **during** the prompt: a mismatch while the file holds the original value,
    recorded if the file holds the transformed one (condition 1's residual). Under `Defaults !use_pty`, `stty` before the
    command changes nothing either, and `stty iuclc` from another shell during the prompt gives the take-over text.
