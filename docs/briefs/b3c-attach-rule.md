# Brief B3c: `sudo tswap extract rule add|move attach-setting` (#171)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.4 (GitHub milestone "0.4"). B3c is the last part of the design's B3 row: split from B3b on 2026-12-08
(controller, the owner's brief-sizing rule). **B3b** (`docs/briefs/b3b-extract-attach.md`) honours `attach_settings`
entries in a real run; **B3c**, this brief, adds the commands that make them: `sudo tswap extract rule add
attach-setting <location>` and `rule move attach-setting <old> <new>`, with the terminal and process checks.

**Base: after B3b merges.** Merge `origin/main` (holding B3b) into `brief/b3c` first. Code citations below are at 25792a4
(checked 2026-12-08) for files B3b doesn't touch; B3b's interfaces are named under "What B3c consumes" and are checked as
built after the merge: a difference is a stop and report. Until B3c merges, both commands refuse with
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
that an entry is recorded only after its value was typed on a terminal, in that terminal's foreground, by hand (no
bracketed paste, printable ASCII only), with `TIOCSTI` closed to non-root processes, and with no multiplexer or editor
terminal detected in the processes the terminal and the command run under.

That the typing was the **operator's** holds only if **both**:

1. **the operator's terminal is not agent-driven**: no agent types into it, reads its screen, or wraps the session (an
   `expect` or `script` the agent started, or a pty the agent opened itself); and
2. **sudo can't be automated by the agent**: no `NOPASSWD` rule that covers this command (or `ALL`), no
   `!authenticate`; credential caching per terminal (`timestamp_type` `tty`, the default since sudo 1.8.21, or `kernel`;
   `tty_tickets` on releases before that), never `global` or `ppid`; and no password the agent knows.

Where either fails, an agent can run `sudo tswap extract rule add attach-setting …` inside a pty it controls and type
the value it read from the file: every check passes there (its own processes carry no multiplexer or editor marker;
`comm` can be written only by the process's own thread group, and another process's `environ` only through ptrace).
**tswap does not defend against that**; it is a sandbox's or an MCP layer's job (design "What it can't detect"). So the
design's sentence "An unattended run can't add or move an entry" (`:1096`) is true only under conditions 1 and 2, and
**no text this brief adds (code, message, docs) states it, or any equivalent, without them**. What holds without the
conditions: nothing is read from stdin, so `echo … | sudo …` or a piped `possiblySettings[].rule` writes nothing.

## What B3c consumes (B3b as built)

- `RecordKeyDerivation.DeriveAttachKey`, `AttachMacKey` (`Derive`, `Dispose`), `AttachMac.Compute` and `Matches` (B3b D1).
- `SettingShapes.Verdicts`, `AttachVerdict`, `Target` with `SecretName` and `KeyPath`, and `SettingShapes.AttachTargets`
  (B3b D2); this brief adds `SettingShapes.LocationVerdict`, the part of `Verdicts` before `no-target`, and makes
  `Verdicts` call it.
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
`AttachEntry.LocationReason`), listed in `ReportTemplates.ExceptionLines`. In this order (design "`rule add`", steps 1-7):

1. **Checks** (D3), in this order: the location's grammar (`AttachEntry.LocationReason`, the existing
   `The location isn't valid: it <reason>.` text, `ExtractCommand.cs:719-721`); the platform; both R5 proofs;
   `ctx.RequireSudo(…)` with the verb's own name (`"extract rule add"` or `"extract rule move"`, MiMo r1 F8: its text
   then tells a `rule move` user to run `rule move`); `SudoEscalated`; `legacy_tiocsti`; the controlling terminal
   (`AttachRuleChecks.Terminal`, D3); the foreground **(B3c, the early check)**; the process chains.
2. **The vault, read-only** (design step 2): `ctx.Storage.LoadConfig()`, `ctx.Unlock`, `ctx.OpenVault(key, held)` with a
   `HeldOutput` as `ExtractCommand.Scan` holds it (`:107-121`), `FingerprintKeys.Derive`, `AttachMacKey.Derive`,
   `FingerprintRedaction.Matcher(ctx, view, keys, "extract rule add", changesFile: false)` (refuses unfingerprinted
   records, `FingerprintTexts.Refusal`), held lines flushed through `RedactName` as `FlushAll` does. No `VaultWriter` is
   opened. Keys and views disposed in a `finally`.
3. **The location, read once** (D5).
4. **The suggestion, with the vault** (D5): the location's own refusals, then every condition of "Suggested, exactly"
   but the target, then `FieldRules.ValidateValue`.
5. **The typed answer** (D2, D4).
6. **The write under the lock** (D6).
7. **The record line** on the terminal, then the stdout line (D4), after the write. **A failure after the rename**
   (writing either line throws) is caught in `ExtractAttachRule`, never by `ExtractCommand.Execute`'s catch-all
   (`:85-88`, whose text says "nothing was changed"): `TswapException(RecordedNotShown, 3)` with `RecordedNotShown` =
   `'<location>' was recorded in attach_settings, but its confirmation couldn't be shown; check it with tswap extract rule
   list.` (GLM r1 minor 9).

### D2. The terminal read: `ITerminal.ReadAnswer`

`ITerminal` gains (default interface members, so `FakeTerminal` and other implementations compile unchanged until they
override):

```csharp
public enum AnswerOutcome { Line, EndOfInput, NotForeground, TakenOver }

/// <summary>A read's outcome; Line holds the bytes (the caller zeroes them). ToString prints the outcome only.</summary>
public sealed record TerminalAnswer(AnswerOutcome Outcome, byte[]? Line);

TerminalAnswer ReadAnswer(string prompt) => throw new NotSupportedException();
/// <summary>The terminal's session id (tcgetsid), or null when it can't be read.</summary>
int? SessionId() => null;
/// <summary>Whether this process's group is the terminal's foreground group; null when it can't be told.</summary>
bool? InForeground() => null;
```

`ControllingTerminal.UnixTty.ReadAnswer(prompt)` (Linux and macOS compile it; only Linux calls it: on macOS it throws
`PlatformNotSupportedException` before any call, since `pipe2` doesn't exist there, MiMo r1 F11), in this order:

1. **Handlers first:** `PosixSignalRegistration` for SIGINT, SIGTERM, SIGQUIT and SIGHUP (each: bracketed paste off,
   then the saved terminal settings put back; the default action then ends the process, as `ReadSecret` documents,
   `:160-171`); and SIGCONT (under the same lock-and-finished pattern as `ReadSecret`, `:183-198`): set `stopped`, write
   the paste-off sequence, put back the saved settings, write one byte to a self-pipe, `context.Cancel = true`. **No
   `ResumedText`, and the quiet mode is not set again.** SIGTSTP stays unintercepted (`:160-167`: a handler would swallow
   the stop).
2. **Foreground, before anything is written:** `InForeground()`, which is `tcgetpgrp(fd) > 0 && tcgetpgrp(fd) ==
   getpgrp()` (Linux `tiocgpgrp` returns `pid_vnr` of the foreground group, 0 when there is none or it is outside the
   caller's PID namespace, and `-ENOTTY` when the fd isn't the caller's controlling terminal, `drivers/tty/tty_jobctrl.c`
   at v6.17); false or null gives `NotForeground` and nothing is written. Why first (MiMo r1 F7): `tcsetattr` from a
   background process group goes through `__tty_check_change` (`tty_jobctrl.c`), which sends SIGTTOU and stops the
   process unless SIGTTOU is ignored or blocked (then the call proceeds) and returns `-EIO` for an orphaned group; this
   check refuses every one of those cases before any `tcsetattr`, which is stricter than relying on any of them. Don't
   remove it as redundant.
3. **Settings:** `tcgetattr` and the quiet line mode with `TCSAFLUSH` (`LineMode(saved, echo: false)`, `:231-240`); a
   failure of either gives `EndOfInput` (fail closed: nothing is read with the echo on), as `ReadSecret` does (`:149-150`).
4. **Bracketed paste on, then the prompt** (GLM r1 minor 11: no unbracketed window between them): `ESC [ ? 2 0 0 4 h`
   (bytes `1b 5b 3f 32 30 30 34 68`) written raw through `Write`'s byte path, never through `TerminalSafeLine`, then the
   prompt, then the flush.
5. **The read:** `poll` on the terminal fd and the self-pipe's read end (both `POLLIN`, no timeout, `EINTR` retried);
   the pipe readable, or `stopped` set, gives `TakenOver`; otherwise one byte is read (as `ReadBytesLine`, `:254-301`) and
   the loop polls again; LF ends the line (a trailing CR is dropped); end of input with no byte gives `EndOfInput`.
6. **Every exit path** (`finally`, exceptions included): `ESC [ ? 2 0 0 4 l` (`1b 5b 3f 32 30 30 34 6c`) raw, the saved
   settings back, `"\n"`, the handlers disposed, both pipe ends closed. A line already read is zeroed on any outcome but
   `Line`.
7. **After the read:** `stopped` set, or `InForeground()` not true, gives `TakenOver` (the line zeroed).

The self-pipe is `pipe2(O_CLOEXEC | O_NONBLOCK)` on Linux (`O_CLOEXEC` = `0x80000`, `RealRulesFileSystem.LinuxCloexec`,
`DetectionRulesFile.cs:666`; `O_NONBLOCK` = `0x800` on x86-64 and arm64), so the SIGCONT handler's write never blocks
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
- `SudoEscalated` (`Func<CommandContext, bool>`, default `ctx.Env.SudoEscalated`);
- **`InvokingUid`** (`Func<CommandContext, uint?>`, default the uid `CliEnvironment.CheckInvokingUser` returns for
  `SUDO_USER`/`SUDO_UID`; null refuses with `NoInvokingUserRefusal` = `rule add
  attach-setting couldn't tell which user ran sudo. Nothing was read or written.`);
- `LegacyTiocsti` (`Func<byte[]?>`), `Processes` (`IProcessTable`, below);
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

- `NamespaceProbe.Calls` proved, `SudoEscalated` true, `LegacyTiocsti` `30 0a`, `Processes` a table that answers every pid
  with parent 1, `comm` `bash` and `environ` `PATH=/usr/bin` (clean and readable; no real `/proc` read), `InvokingUid` this process's effective uid;
- `Terminal` = `_ => ControllingTerminal.UnixTty.OpenPath(getEnv("TSWAP_TEST_ATTACH_TERMINAL"))` when that variable is a
  path, else `_ => null` (so `NoTerminalRefusal`). The path is the slave of a pty the **test** created; the test's helper
  child made it the binary's controlling terminal (Task 5's harness), so `InForeground()` and `SessionId()` answer with
  the real ioctls. `/dev/tty` is never opened;
- `DetectionRulesFile.Location` = `new RulesLocation(getEnv("TSWAP_TEST_RULES_PATH"), new RealRulesFileSystem(),
  ProcessHardening.Current, new HashSet<uint> { <effective uid> }, <the folder two levels above the file>)` when that
  variable is an absolute path, else unchanged (the real `/etc/tswap`, which the test never uses).

A Release build has no such path (`DebugSwitch_ReleaseHasNone` pins every occurrence of the three variable names).

| Check | Linux | macOS | Windows |
|---|---|---|---|
| platform | runs on | refuses: `rule add attach-setting needs Linux: macOS can't turn off TIOCSTI, so a process started from this terminal could type the answer.` (design text; XNU's `ttioctl_locked`, `case TIOCSTI:`, lets a non-root caller push a byte into its controlling terminal open for reading, and no sysctl turns that off) | refuses with `ExtractCommand.WindowsRefusal`, as every `rule add` does (`:699-704`): no operator rules file exists there. Nothing is opened: no terminal, no vault, no file. This is Windows' compromise: entries can't be made or applied there; a real run stores every setting as a secret, and the report's rule line reads `(operator rules aren't applied here: not supported on Windows)` |
| both R5 proofs | `NamespaceProbe.Probe()`, by outcome (`NamespaceProbe.cs:27`): `KernelTooOld` the existing `KernelRefusal`; `ForeignUser` the existing `ForeignNamespaceRefusal`; `Incomplete` **(B3c, GLM r1 minor 3)** `IncompleteRefusal` = `rule add attach-setting and rule move need tswap to prove this is the system's own namespaces, and ` + `NamespaceProbe.CatchAllReason` + `. Nothing was read or written.`; `MountUnproved` `MountRefusal` = `rule add attach-setting and rule move need tswap to prove this is the system's own mount namespace (Linux 6.17 or later, outside any container): the checks it makes read /proc by path. Nothing was read or written.` | not reached | not reached |
| sudo | `ctx.RequireSudo("extract rule add" \| "extract rule move")` (its existing text, the verb's own name), then `SudoEscalated` true, else `SudoUserRefusal` = `rule add attach-setting runs under sudo from the vault user's own login: from a root shell there is no vault user whose key could check the value. Nothing was read or written.`; then `InvokingUid` not null | | |
| `legacy_tiocsti` | `/proc/sys/dev/tty/legacy_tiocsti` read whole; passes only when its bytes are exactly `30 0a` (`"0\n"`). Parser-first: the entry's handler is `proc_dobool` (`drivers/tty/tty_io.c` at v6.17, `tty_table`), which prints the boolean as `%d` and a line feed; with it 0, `tiocsti()` returns `-EIO` to any caller without `CAP_SYS_ADMIN` in the initial user namespace (`if (!tty_legacy_tiocsti && !capable(CAP_SYS_ADMIN))`). A missing file (before Linux 6.2), an unreadable one, `"1\n"`, or any other bytes (a second line, white space, a sign) refuse: `TiocstiRefusal` = `rule add attach-setting needs dev.tty.legacy_tiocsti set to 0, so no process but root can type into this terminal: run sudo sysctl -w dev.tty.legacy_tiocsti=0 and keep it in a file under /etc/sysctl.d/. Nothing was read or written.` | | |
| controlling terminal | `AttachRuleChecks.Terminal(ctx)` (the binary's `ControllingTerminal.Open()`, `/dev/tty`); null refuses: `NoTerminalRefusal` = `rule add attach-setting asks for the value on a terminal, and this process has none. Nothing was read or written.` | | |
| foreground (early, B3c) | `InForeground()` not true (false or null) refuses with D4's foreground text | | |
| process chains | `IProcessTable` (below); a detection refuses with `MultiplexerRefusal` = `rule add attach-setting refuses to run inside a terminal multiplexer or an editor's terminal (tmux, screen, zellij, dtach, abduco, VS Code, JetBrains): another program can type there. Run it in a plain terminal. Nothing was read or written.`; anything unreadable with `ChainUnreadableRefusal` = `rule add attach-setting couldn't check the processes this terminal runs under. Nothing was read or written.` | | |

**sudo, as this brief relies on it** (GLM r1 I-1; checked against sudo 1.9.17p2's `sudo(8)`, `sudoers(5)` and `NEWS`
on Fedora 44, and GLM's reading of sudo main's `src/exec_pty.c` and `src/exec_monitor.c`):

- **`use_pty` is on by default from sudo 1.9.14** (`NEWS` for 1.9.14: "The use_pty sudoers option is now enabled by
  default"; `sudoers(5)`, `use_pty`). sudo then runs the command in a new pty: a second sudo process, the **monitor**,
  "creates a new terminal session with itself as the leader and the pty as its controlling terminal" (`sudo(8)`,
  "Process model") and relays the operator's terminal to it. So under default sudo, tswap's `/dev/tty` is **sudo's
  pty**: `InForeground()` and `SessionId()` are asked of it, and tswap's session leader is the monitor. The session chain
  (monitor → sudo → the operator's shell → … → 1) then overlaps the own chain; both reach the operator's shell, which is
  where `TERM_PROGRAM` and the multiplexer variables live (`env_reset` drops them from sudo's and tswap's environments).
- **sudo starts the command in the background of its pty** when sudo itself is in the background of the operator's
  terminal (`sudo … &`) or when its standard input or output is a pipe or a socket (`exec_pty.c`, as GLM read it): then
  `InForeground()` is false and the command refuses with D4's foreground text. Fail-closed whichever way sudo decides.
- **`sudo timeout 30 tswap …` is not refused under `use_pty`**: the monitor makes the command (`timeout`) a process-group
  leader and the pty's foreground group, so `timeout`'s `setpgid(0, 0)` (coreutils `src/timeout.c`, without
  `--foreground`) changes nothing and tswap, in that group, is in the foreground; the prompt appears and the operator
  answers. Under `Defaults !use_pty`, `timeout` without `--foreground` moves itself out of the operator's terminal's
  foreground group, and the command refuses.
- **Under `Defaults !use_pty`**, tswap's `/dev/tty` is the operator's terminal and its session leader the shell that
  terminal started; the session chain then covers a tswap whose own chain no longer passes through that shell (one
  re-parented to PID 1, say).
- **Credential caching** (the guarantee's condition 2): `timestamp_type` defaults to `tty` ("one time stamp record is
  used for each terminal", `sudoers(5)`, sudo 1.8.21 and later), so a pty an agent opens needs the password again,
  unless sudo is configured otherwise (`global`, `ppid`, `NOPASSWD`, `!authenticate`).

**The process chains, parser-first** (design step 1, last bullet). `IProcessTable.Read(int pid) → ProcessFacts?`
(`ProcessFacts(int Pid, int ParentPid, byte[] Comm, byte[] Environ)`, `ToString` printing the pid only), null when
anything can't be read. The real Linux table:

- opens `/proc/<pid>` with `O_RDONLY | O_DIRECTORY | O_CLOEXEC` and reads `stat`, `comm` and `environ` with `openat`
  relative to that descriptor, as `PeerIdentity` pins a peer (`PeerIdentity.cs:307`): once the directory is open, the
  inode holds the process's `struct pid`, so a process that has gone fails the reads (`ENOENT` at the `openat`, or
  `ESRCH` at the read, depending on when it went) instead of another process answering for it; any failure is null;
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
  are case-sensitive on Linux, compared ordinally;
- an entry whose name is `TERM_PROGRAM` and value `vscode`, or `TERMINAL_EMULATOR` and value `JetBrains-JediTerm`, the
  value compared ignoring ASCII case **(B3c: a tightening)**; every such entry is looked at, not only the first, so a
  second `TERM_PROGRAM` can't hide behind a first;
- a `comm` that starts, ignoring ASCII case, with `tmux`, `screen`, `zellij`, `dtach` or `abduco` (covers `SCREEN`).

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
  `ForegroundRefusal` = `rule add isn't in its terminal's foreground: run it directly from an interactive shell, not in
  the background (&), not in a pipeline, and not under a wrapper that starts its own process group (such as 'timeout'
  without '--foreground'); nothing was recorded.` (GLM r1 I-1: under default sudo a pipeline is the usual cause);
  `TakenOver` refuses with `the terminal was taken over during the read; nothing was recorded.`; a line holding
  `1b 5b 32 30 30 7e` or `1b 5b 32 30 31 7e` (`ESC[200~`, `ESC[201~`) or **any byte outside `20`-`7e`** refuses with
  `that answer was pasted or held control characters; type the value by hand. Nothing was recorded.` (every setting
  shape is printable ASCII, so the byte rule costs nothing and makes the marker rule a subset). Then the bytes are
  decoded as ASCII, normalised to NFC, and compared ordinally with the location's NFC value from D5; a difference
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
3. **Open:** `open(<file>, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC)` with `RealRulesFileSystem`'s
   per-architecture flags (`LinuxOpenFlags`, `:681-692`; an unknown architecture refuses, as there).
4. **The descriptor:** `statx(fd, "", AT_EMPTY_PATH (0x1000), same mask)` must give a regular file with the same
   device and inode as step 2, and `readlink("/proc/self/fd/<fd>")` must equal `<file>` byte for byte (a parent swapped
   for a link, or the file deleted and shown with ` (deleted)`, refuses). Refusal text as step 2's.
5. **Extract's admission** through `ExtractInputs.Collect` over the one path, with a pinned `IExtractFileFacts`
   (`PinnedFileFacts`, new) that answers from the descriptor: `LinkCount` its `stx_nlink`, `Owner` its `stx_uid`,
   `EffectiveUid` the **invoking** user's uid (`AttachRuleChecks.InvokingUid`; null refuses), `Mode`, `FileId` (dev, ino),
   `EntryType` regular, `IsLink` false, `RealPath` `<file>`, and `OpenRead` a read-only `MemoryStream` over one buffer read
   from the descriptor (at most `MaxFileBytes + 1` bytes). **A second `OpenRead` throws `InvalidOperationException`**: the
   file is read once. **For any path but `<file>`, every member answers as for a missing file (null), and `OpenRead`
   throws** (GLM r1 minor 4). Any not-read reason refuses: `<location>'s file isn't one extract reads (<reason text>);
   its entry would never act. Nothing was recorded.`, the reason text from `ReportTemplates.FileReason`.
6. **The scan:** `ExtractScan.Run` over that one path with the pinned facts, `Vault` an `ExtractVaultView` over the
   read-only view (no `AttachMacKey`), `RealRun` false, and `RepositoryWords` false (`ExtractRequest` gains `bool
   RepositoryWords { get; init; } = true`; false skips `DetectionRulesFile.LoadRepository`, `ExtractScan.cs:192-198`)
   **(B3c)**: this process is root, and the repository file is agent-writable and would be opened as root. Stated
   consequence: a location that is a K hit only through the repository's `key_words` can't get an entry
   (`not-a-setting-key`, the safe direction). The buffer is zeroed after the scan, and the result's `Planned`
   (`PlannedIndex`) is disposed in the same `finally` (GLM r1 minor 10).
7. **The location's item** (the same lookup as `Verdicts`): with the file's scalar at the key part, in order:
   - the scalar's line holds a valid tswap marker after it (YAML: `Exclusions.YamlMarker` on a comment of that line, as
     `Markers` finds one, `:293-301`): `<location> holds a tswap marker: an earlier run stored this value. Take it back
     first (see "Taking a stored value back").` (design text, the docs section's title);
   - no such scalar: `not-in-file`;
   - `not-a-setting-key`, `never-suggest`, `no-shape`: the verdict's own computation, without the target condition
     (`SettingShapes.LocationVerdict(item, …)`, the part of `Verdicts` before `no-target`, shared so the two can't drift);
   - `FieldRules.ValidateValue(value)` refusing: `field-value`.
   Each refuses with `<location> can't have an attach entry: <text>. Nothing was recorded.`, `<text>` the `NoteTexts`
   sentence for the reason (`not-in-file`: `there is no value at this location in the file`; `never-suggest`: `the value
   there may be a secret`; `field-value`: `the value there can't be held in a field`). The value itself is never shown.
8. **The targets for D4's record line** (GLM r1 minor 2): `Verdicts` visits only locations that have an entry, and this
   one may have none yet, so the targets come from `SettingShapes.AttachTargets(item, items, redaction, vault)` (B3b D2:
   the same function `Verdicts` uses, live filter and dedupe included), possibly none.

### D6. The write under the lock

`DetectionRulesFile.Change` (`:488-594`) is split into its lock-and-write core and the list edit:
`internal static string ChangeAttach(Func<IReadOnlyList<AttachEntry>, AttachChange> decide, Action<string> warn)`, where
the core does what `Change` does today (folder, lock, stale temporaries, the trusted read and validation, the write) and
`decide` gets the current entries **under the lock** and returns the new list and the stdout line, or a refusal, or "no
change" with its note. **The split is behaviour-preserving for `Change`**: it keeps its signature and its behaviour, and
its tests (`DetectionRulesFileTests`, `ExtractRuleCommandTests`) stay green unchanged.

- **add:** an entry with this location keeps its `id`; its new MAC (computed now, from D5's NFC value, never a re-read)
  equal to the stored one is "no change" (D4's note); otherwise its `value_mac` is replaced. No entry: an `id` is drawn
  (`AttachRuleChecks.RandomId`, a seam; default 8 bytes of `RandomNumberGenerator` as 16 lower-case hex) and drawn again
  while it equals an `id` in the file under the lock; the entry `{ id, location, value_mac }` is appended.
- **move:** the old location must still have an entry whose `id` and `value_mac` equal those read before the prompt, and
  the new location none, else `the rules changed while rule move ran; nothing was recorded. Run it again.`; only the
  entry's `location` is replaced.
- **`ChangeAttach` only** (new behaviour, not part of the split, GLM r1 minor 8): the text it is about to write must
  pass `Validate` before the rename; a failure is an internal error, nothing renamed. `Change` doesn't gain this check.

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
fails otherwise. Both changes belong to Task 4 (GLM r1 minor 7). `ExtractRuleCommandTests.Usage` needs the owner's
sanction (see "Existing tests"); without it, leave `RuleUsage`, `HelpUsage` and both pinned copies as they are and say so
in the commit.

### Task 1: `ITerminal.ReadAnswer`

Files: `TswapCli/ITerminal.cs`, `TswapCli/ControllingTerminal.cs`; tests `TswapTests/ControllingTerminalAnswerTests.cs`
(new, [Linux]: pty rows send SIGCONT to the test process as `ReadSecret_Resume_DiscardsWhatWasTypedBeforeTheStop` does,
`ControllingTerminalPtyTests.cs:91-108`), `TswapTests/FakeTerminal.cs` (a scripted `ReadAnswer`, `SessionId`,
`InForeground`).

Write the tests, run them and quote the failures, then write the code (D2). Each pty row opens its own `openpty` pair,
opens the slave side with `UnixTty.OpenPath(slavePath, calls, foreground)`, and reads what the code wrote from the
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
| `Exception_PasteOff` | a `calls` seam that throws `IOException` from the read | the exception propagates; the master shows the paste-off bytes after the paste-on bytes; settings restored |
| `SelfPipe_NonBlocking` | the pipe's write end after `ReadAnswer` made it (a seam returns its fds) | `fcntl(F_GETFL)` holds `O_NONBLOCK` |
| `MacOs_Throws` [macOS] | `ReadAnswer` on any `UnixTty` | `PlatformNotSupportedException`, nothing written |
| `ReadSecret_Unchanged` | every `ControllingTerminalPtyTests` row | green unchanged |

The SIGINT, SIGQUIT and SIGHUP handlers are pinned by a unit row over the handler list (each registered, each writes the
paste-off bytes through a recording writer), since those signals end the process. The end-to-end signal rows
(`Signal_PasteOff`, `StopThenCont`) are in Task 5, after the prompt exists.

Break-it-once: write `ResumedText` and resume in the SIGCONT handler → `TakenOver_Cont` fails (the read waits); drop the
`finally`'s paste-off → `EndOfInput` and `Exception_PasteOff` fail; write the prompt before paste-on → `Line` fails.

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
| `Chain_EachMarker` | own chain `[self → 900 → 1]`, one row each: `TMUX=` (empty), `TMUX` (no `=`), `STY=x`, `ZELLIJ=0`, `TERM_PROGRAM=vscode`, `TERM_PROGRAM=VSCode`, `TERMINAL_EMULATOR=JetBrains-JediTerm`, a second `TERM_PROGRAM=vscode` after `TERM_PROGRAM=x`, comm `tmux: server`, `SCREEN`, `zellij`, `dtach`, `abduco` | `MultiplexerRefusal` |
| `Chain_SessionOnly` | the marker only in the session chain, the own chain clean (the `!use_pty` case of a tswap re-parented away from the operator's shell: own chain `[self → 1]`, session leader `700 → 600 (TERM_PROGRAM=vscode) → 1`) | refused |
| `Chain_UsePty_Overlap` | the default-sudo shape: own chain `[self → 820 (monitor) → 810 (sudo) → 800 (shell, TMUX=x) → 1]`, session id 820 | refused once (the shell is in both chains) |
| `Chain_Clean` | `TERM_PROGRAM=gnome-terminal`, `TMUXX=1`, `XTMUX=1`, comm `bash` | passes |
| `Chain_Unreadable` | `Read` null for one ancestor; an ancestor whose `environ` has zero bytes; `SessionId()` null; the session leader's `Read` null (its `/proc` gone); `/proc/self/stat` pid differs from the process id; a loop of 257 | `ChainUnreadableRefusal` each |
| `Chain_NoValueKept` | a seam environment holding a stored value | not in any output; arrays zeroed after the check |
| `RealTable_OwnChild` [Linux] | the real table over a `sleep` child the test starts with `TMUX=t` in its environment | `Read(child)` finds the name; its parent is the test process |
| `RealTable_ZeroEnviron` [Linux] | a test-made `ProcessFacts` reader over a file of zero bytes standing for `environ` (a seam on the reader) | null |
| `DebugSwitch_ReleaseHasNone` | a source test over `TswapCli/*.cs` | every occurrence of `TSWAP_TEST_ATTACH_CHECKS`, `TSWAP_TEST_ATTACH_TERMINAL` and `TSWAP_TEST_RULES_PATH` lies between an `#if DEBUG` and its `#endif` |
| `TestMode_NoContextTerminal` | `CliHost` with `TSWAP_TEST_KEY` set, with and without `TSWAP_TEST_ATTACH_CHECKS=1` | `ctx.Terminal` null each (CliHost's rule unchanged) |

Break-it-once: compare `TERM_PROGRAM` only on the first entry → the second-entry row fails; skip the session chain →
`Chain_SessionOnly` fails; treat a zero-byte `environ` as empty → `Chain_Unreadable`'s zero-byte case fails.

### Task 3: the location read and the suggestion

Files: `TswapCli/AttachLocationRead.cs` (new), `TswapCore/Extract/SettingShapes.cs` (`LocationVerdict`),
`ExtractScan.cs` (`RepositoryWords`); tests `TswapTests/Extract/AttachLocationReadTests.cs` (new, [Linux]: real files
in a temp folder owned by the test user, the `InvokingUid` seam set to that user; no root needed).

Write the tests, run them and quote the failures, then write the code (D5).

| Test | Location | Expected |
|---|---|---|
| `Reads_Once` | a good file; a facts wrapper that counts `OpenRead` | one read; a second `OpenRead` throws |
| `PinnedFacts_OtherPath` | `PinnedFileFacts` asked about another path | null for every member; `OpenRead` throws |
| `Fifo_NoHang` | a FIFO at the path | refused before any open (the `open` seam never called), no hang |
| `Device_And_Socket` | `/dev/null#token_url@1`; a Unix socket the test binds in the temp folder | each refused with the regular-file text before any open (the `open` seam never called) |
| `Folder`, `Symlink`, `HardLinked`, `Oversized`, `OtherOwner` (`InvokingUid` seam = another uid) | | each refused with its text |
| `NotItsRealPath` | `<file>` through a folder link | refused (realpath) |
| `ParentSwapped` | an `open` seam that swaps a parent folder for a link between `statx` and `open` | refused by the descriptor's real path |
| `HelmTemplate`, `ConfigLike`, `ExcludedPath` | | refused, naming the reason |
| `Marker` | `token_url: ""  # tswap: x` | the marker text |
| `NotInFile`, `NotSettingKey`, `NoShape` | | each text |
| `NeverSuggest_Vault` | the value stored in the vault; one containing a stored value; one holding a stored value percent-encoded (B3b D2's decoded copies); an F hit (a planned value equal); a key holding a stored value | the never-suggest text each, before any prompt |
| `ValidateValue` | a shape-passing value `ValidateValue` refuses (a seam: no real shape can) | the field-value text |
| `RepositoryWordsIgnored` | a K hit only through `.tswap/detection.json` | `not-a-setting-key`; the repository file never opened (a facts seam records opens) |
| `Targets_NoEntryYet` | a good location with no entry, two targets of one secret beside it, and a marker naming an absent secret | `AttachTargets` gives the one secret (dedupe), not the absent marker |
| `PlannedDisposed` | a good location | the scan's `PlannedIndex` disposed after D5 (an internal accessor) |
| `NoValueInText` | every row | no value in any refusal |

Break-it-once: drop the descriptor `readlink` check → `ParentSwapped` fails; allow a second `OpenRead` → `Reads_Once`
fails; open before the type check → `Device_And_Socket` fails (the `open` seam called).

### Task 4: `rule add attach-setting`

Files: `TswapCli/Commands/ExtractAttachRule.cs` (new), `ExtractCommand.cs` (`Rule`, `RuleUsage`, `HelpUsage`,
`NotInThisVersion` removed), `TswapCore/Extract/DetectionRulesFile.cs` (`ChangeAttach`), `TswapCli/ExtractReportTemplates.cs`
(`ExceptionLines`, the two pinned usage copies); tests `TswapTests/Extract/AttachRuleAddTests.cs` (new; in process:
`FakeTerminal` through `AttachRuleChecks.Terminal` with scripted `ReadAnswer` outcomes, `RulesSeams` over
`FakeRulesFileSystem`, every D3 seam passing unless the row says, a `FleetMachine` vault).

Write the tests, run them and quote the failures, then write the code (D1, D4, D6, D8).

| Test | Setup | Expected |
|---|---|---|
| `Adds` | a good location, answer = the value | exit 0; the rules file holds `{ id, location, value_mac }` with B3b D1's MAC under the vault key, and **neither the value nor its unkeyed SHA-256 (hex or base64)** (MiMo r1 F3); stdout the added line; the terminal the record line naming the target's key path; the value nowhere on stdout or stderr |
| `Prompt_Exact` | | paste-on, then the five prompt lines, before the read; nothing about the value written before the answer |
| `Cancel` | `EndOfInput`; empty line | exit 1, cancel text, nothing written |
| `Pasted` | a line with `1b 5b 32 30 30 7e`; a line with `09`; with `7f` | the pasted text, nothing written |
| `Mismatch` | another value; a planted value (the file changed before the read, answer the expected one) | the mismatch text, no hint of either value, nothing written |
| `Nfc` | answer bytes are ASCII, file value ASCII | equal (NFC on both) |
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
| `RecordedNotShown` | stdout that throws on write, after a good answer | exit 3, `RecordedNotShown` on stderr, the entry in the rules file; never the internal-error text |
| `UserFolderUntouched` | run as the test user with the vault opened once before (as a user's vault has been) | **every file under the config folder and under the folder `CliEnvironment.YubiKeyLockPath` resolves to for the test's environment** (MiMo r1 F4) byte-identical, none new; a change is a stop and report (never a narrowed assertion) |
| `ThenRunAttaches` | `Adds`, then a real `extract` | attached (B3b Task 3's `Attaches`) |
| `ThenValueChanged` | `Adds`, then the file's value changed, then a real run | `value-changed`, stored, suggested |
| `ReKeyed` | `Adds`, then the run against another vault | `value-changed`; `rule add` again keeps the `id` and the run attaches |
| `TakeBack` | the design's scenario: a run stored the value as `S`; `rule add` refuses (marker); `get`, put back, `delete S`, `rule add`, run | attached; field label `extract:<id>` |
| `Usage` | `rule --help`, `extract --help` | D8's forms; `ExceptionLines`' pinned copies equal them (the drift test) |

Break-it-once: compare before NFC on one side only → `Nfc` with an NFD-shaped seam value fails; write before the
mismatch check → `Mismatch` fails (a file written); let the catch-all handle a post-write failure → `RecordedNotShown`
fails.

### Task 5: `rule move attach-setting`, the end-to-end rows

Files: `TswapCli/Commands/ExtractAttachRule.cs`; tests `TswapTests/Extract/AttachRuleMoveTests.cs` (new),
`TswapTests/EndToEndTests.cs` (the [Linux, end-to-end] rows below and their harness).

**The end-to-end harness** (GLM r1 Critical, controller ruling): the test opens a pty pair (`openpty`, as `EnrolOnPty`,
`:1291-1305`) and starts a **helper child**, `/usr/bin/setsid --ctty` (util-linux: `setsid()`, then `ioctl(0,
TIOCSCTTY, 1)` on its standard input), with standard input, output and error on the slave; it execs `bash` (`set -m`
where a row needs job control). That pty is then the controlling terminal of the helper's session, so the binary's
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
| `Foreground_Prompts` [Linux, end-to-end] | the same in the foreground, a good file; the test types the value after the prompt shows | exit 0, the record line on the master, the rules file at `TSWAP_TEST_RULES_PATH` holds the entry |
| `Signal_PasteOff` [Linux, end-to-end] | `Foreground_Prompts` up to the prompt, then SIGTERM to tswap | the master shows the paste-off bytes after the paste-on bytes; tswap ends by the signal; the rules file unchanged |
| `StopThenCont` [Linux, end-to-end] | at the prompt, type Ctrl+Z (`1a`), wait for bash's stopped line, type `fg\r` | the take-over text, exit 1, no `ResumedText`, the paste-off bytes after the resume, the rules file unchanged |

Break-it-once: drop the early foreground check and the read's before-check → `Background` fails (the prompt appears);
resume in the SIGCONT handler → `StopThenCont` fails.

### Task 6: docs (last)

Files: `docs/commands.md` (`rule add|move attach-setting` with every check and its remedy, what can't be detected, the
record line, the generated command block; `:1338`'s "not in this version" removed), `docs/security-model.md` (the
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
- the residuals: the design's "What it can't detect" list; the walk's step-to-step pid window (D3); the strings made
  from the typed answer; and that a real VT's `TIOCLINUX` paste needs `CAP_SYS_ADMIN` on the kernels this command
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

B4b merges before B3c in every plan; if it hasn't, these rows wait for it. With B4b merged, B3c adds:

1. **The marker check at `rule add`** (D5 step 7) also recognises a JSON marker at the location: the scalar's value
   matching `Exclusions.JsonMarker` with `json` among its words, as `Markers` does (`SettingShapes.cs:302-306`).
2. **Rows:** `RuleAdd_Json` (Task 4's `Adds` on a JSON file, incl. a key holding `.` written `auth\.token_url`) and
   `RuleAdd_JsonMarker`.

## Existing tests

**Needing the owner's sanction** (the controller is asking; the commit that makes each change names it as
"owner-sanctioned <date>"):

1. `ExtractRuleCommandTests.RuleAddAttachSetting_RefusesInThisVersion` (`:471-485`): deleted; Tasks 4 and 5 replace it.
2. `ExtractRuleCommandTests.Usage` (`:173-175`), the expected usage text of five refusal rows: gains D8's two forms.
   Without a sanction, D8's usage changes are dropped instead.

**Input only (controller ruling requested, as for B3a's `StderrTemplatesTests`):**

3. `ExtractRuleCommandTests.ExceptionRowList` (`:178-200`): rows `not-in-this-version-add` and `-move` (`:185-186`)
   removed (with `ExtractCommand.NotInThisVersion` and its `ExceptionLines` entry, `ExtractReportTemplates.cs:317`); one
   row per new refusal of D1-D7 added (the `extract rule move` sudo text, `IncompleteRefusal`, `NoInvokingUserRefusal`,
   `ForegroundRefusal`, `RecordedNotShown` among them). The drift test's assertion (every template produced, none
   extra, through `StderrTemplatesTests`) is unchanged.

Any other assertion that would change is a stop and report.

## File ownership

| File | B3c |
|---|---|
| `TswapCore/Extract/SettingShapes.cs` (`LocationVerdict`), `ExtractScan.cs` (`RepositoryWords`), `DetectionRulesFile.cs` (`ChangeAttach`) | edits |
| `TswapCli/ITerminal.cs`, `ControllingTerminal.cs` | D2 |
| `TswapCli/AttachRuleChecks.cs`, `AttachLocationRead.cs`, `Commands/ExtractAttachRule.cs` | new |
| `TswapCli/Commands/ExtractCommand.cs` (`Rule`, `RuleUsage`, `HelpUsage`), `ExtractReportTemplates.cs`, `CliHost.cs` (the Debug switch only) | edits |
| `docs/commands.md`, `docs/security-model.md`, `AGENTS.md` | Task 6 |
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

## Questions for the owner

1. **Sanction** for "Existing tests" items 1 and 2 (item 2 only if the usage should show the new forms; the controller
   is asking).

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
