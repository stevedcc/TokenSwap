# Brief B3d: the operator decides `rule add|move attach-setting`'s ptrace and terminal checks (#171)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.4 (GitHub milestone "0.4"). **Owner decision, 2026-12-09** (recorded on #171): B3c hard-codes two
environment checks, which the owner finds "too controlling to decide for users". B3d makes both operator-configurable
in the root-owned operator rules file (`/etc/tswap/detection-rules.json`), which `rule add|move attach-setting`
already reads as root through B3c's trusted read, so an agent can't change the policy:

1. **`kernel.yama.ptrace_scope`**, which B3c doesn't check at all: a new check, `off`, `warn` or `refuse`, default
   `warn`.
2. **B3c's programmable-terminal and multiplexer refusal list** (D3's chain check): still refused by default, but the
   refusal names the terminal and the exact entry that allows it; the operator can allow a listed terminal by name
   (a one-line warning on each run in it) and add markers of their own: an environment variable name, a
   `NAME=value` pair (owner, 2026-12-09), or a `comm` prefix.

**Base: `main` after PR #546 (B3c) merges.** B3d is implemented only then. B3c (`sudo tswap extract rule add|move attach-setting`) is frozen at 42be24c (read it with
`git show origin/brief/b3c:docs/briefs/b3c-attach-rule.md`; cited below as "B3c :<line>") and is being built on
`brief/b3c`, now PR #546. Merge `origin/main`, which then holds B3c, into `brief/b3d` first. This brief is written
against B3c's **frozen brief** (its names, seams, refusal texts and chain-check design) and, where it says "as built",
against PR #546 at 94535a7 (`git show origin/brief/b3c:<path>`, checked 2026-12-09; cited as "`<file>:<line>` at
94535a7"). Other code citations are at `origin/main` 9e0a5c1 (checked 2026-12-09) and **are expected to have moved** in
files B3c changes (`ExtractCommand.cs`,
`ExtractReportTemplates.cs`, `DetectionRulesFile.cs`, `ExtractRuleCommandTests.cs`): re-cite them against the merged
code and say so in the task's commit message; that is not a stop. **The interfaces this brief consumes** (listed under
"What B3d consumes") are checked against B3c as merged: **any difference in an interface is a stop and report**, never
an adaptation.

**Which source wins.** The owner's 2026-12-09 decision wins over the design where they differ, for the terminal
markers only: the design says "No file removes a built-in rule (as in T68b)"
(`docs/design/2026-12-171-bootstrap-design.md:1380`), and an `attach_allow_terminals` entry lifts a built-in terminal
marker. Every other built-in rule (key words, prefixes, exclusions) is still never removed by any file.

Read first, in this order:

- AGENTS.md and CLAUDE.md;
- B3c's brief, all of it, and in particular "The guarantee, exactly" (B3c :90-123), D1.1 (B3c :179-191), D3 (B3c
  :321-504: the seams `:323-343`, the Debug switch `:345-363`, the check table `:365-373`, the chain detection
  `:415-490`), D6 (B3c :610-633), D7 (B3c :635-643), Task 2's table (B3c :703-730), the `ExceptionRowList` rows (B3c
  :780-790), Task 6's ptrace bullet (B3c :896-900) and owner question 1 (B3c :1024-1027);
- the design's "Rule files" (`docs/design/2026-12-171-bootstrap-design.md:1288-1395`);
- the code, as merged: `TswapCore/Extract/DetectionRulesFile.cs` (`Lists` `:128`, `Validate` `:357-452`, `EntryRule`
  `:456-462`, `Change` `:488-594`), `TswapCore/Extract/DetectionRulesJson.cs` (all), `TswapCli/AttachRuleChecks.cs`
  (B3c), `TswapCli/Commands/ExtractAttachRule.cs` (B3c), `TswapCli/Commands/ExtractCommand.cs` (`Kinds` `:63-69`,
  `RuleUsage` `:719-721`, `Rule` `:723-777`, `List` `:780-830`, `WriteLists` `:832-845`),
  `TswapCli/ExtractReportTemplates.cs` (`QuotedKeys` `:280-281`, `BuildStderr` `:289-312`, `BuildExceptions`
  `:339-380`), `TswapCli/CliHost.cs` (B3c's Debug switch);
- the tests: `TswapTests/Extract/DetectionRulesFileTests.cs` (`RulesSeams` `:9-28`, `ValidationRows` `:42-76`,
  `RulesFile_AHostilePropertyName_IsNeverPrinted` `:335-354`), `ExtractRuleCommandTests.cs` (`Usage` `:173-175`,
  `ExceptionRowList` `:178-279`, `EachKind_AddedAndRemoved` `:320-341`, the `List_*` rows `:550-592`),
  `StderrTemplatesTests.cs` (`:34-200`), and B3c's `AttachRuleChecksTests.cs`, `AttachRuleAddTests.cs`,
  `AttachRuleMoveTests.cs`.

The standard rules hold:

- one commit per task, in the order given; **test first, every task**: write the task's tests, run them and quote the
  failures in your notes, then write the code. A test that pins behaviour that already holds passes as soon as it is
  written; its break-it-once mutation is then the evidence;
- a break-it-once check per key test: name in the commit message which line you changed and which test failed;
- `./runtests.sh --unit` after each task, the full `./runtests.sh` at the end;
- no hardware suites, `ykman`, `sudo`, real YubiKeys, FIDO2 keys, TPMs or Secure Enclaves, and never `~/.config/tswap`;
  test vaults only. **No test reads the real `/proc/sys/kernel/yama/ptrace_scope`** (the `PtraceScope` seam, D2), the
  real `/proc/sys/dev/tty/legacy_tiocsti`, another process's `/proc/<pid>` except processes the test started, or the
  real `/etc/tswap` (`DetectionRulesFile.Location`, through `RulesSeams`); every terminal a test uses is one it made
  (B3c's rules, B3c :55-60, hold unchanged);
- tests use a fixed clock where a clock is involved and no sleeps;
- commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` and name their paths
  (`git commit -F msg -- <paths>`); no push, merge (beyond the merge of `origin/main` above) or rebase;
- stop and report when the brief can't be built as written;
- **no existing test's assertion changes** except those named in "Existing tests"; any other is a stop and report;
- no message, warning or test failure text holds a byte read from `/proc` (an `environ` value, a `comm`), a scanned
  file's value, the vault or a typed answer: the texts below name only list entries (built-in or the operator's, both
  validated printable ASCII) and the rules file's path;
- before each commit run `git diff --cached -U0 | grep -nP '[^\x00-\x7F]'` and justify every hit in the commit message
  (this brief's texts are ASCII only).

## What is wrong (evidence)

- **No ptrace check.** B3c names ptrace over the operator's session as condition-1 territory (B3c :105-109: with
  `kernel.yama.ptrace_scope` 0 a same-user agent can rewrite an ancestor's `environ` or force its `comm`, hiding the
  chain markers) and only recommends a higher setting in the docs (B3c :896-900); refusing at 0 was left as an owner
  question, default no (B3c :1024-1027). Nothing tells the operator at run time.
- **A fixed terminal list.** B3c's chain check refuses a fixed set of markers with one fixed text, `MultiplexerRefusal`
  (B3c :373, :434-479), that names thirteen programs but not the one it found, and offers no way past it but "Run it in
  a plain terminal". No operator can allow, say, kitty with remote control switched off, or add a terminal tswap
  doesn't list.
- **The rules file has no place for either.** `Validate` accepts exactly the five lists (`DetectionRulesFile.cs:128`,
  `:394-401`); any other top-level key is exit 1, `'<k>' isn't one of key_words, value_prefixes, exclude_keys,
  exclude_paths, attach_settings.` (`:401`). `rule add|remove` knows four kinds (`ExtractCommand.cs:63-69`) and
  `rule remove attach-setting` (`:742`).
- **The rules file is read after the chain check.** B3c D1.1 reads it at the end of step 1 (B3c :188-191); as built,
  `ExtractAttachRule.Run` calls `AttachRuleChecks.Check` (chains included) and only then `CurrentRules()`
  (`ExtractAttachRule.cs:61-63` at 94535a7), so a policy in the file couldn't steer the chain check.

## What B3d consumes (B3c as built)

Checked against the merged code before Task 1; a difference in any of these is a stop and report:

- `AttachRuleChecks` (`TswapCli/AttachRuleChecks.cs` at 94535a7): the seams `Scope()` (`:288-333`), `LegacyTiocsti`,
  `Processes` (`IProcessTable`, `ProcessFacts`), `Terminal`, `InvokingUid`, `Architecture` (`:246-258`);
  `Check(CommandContext ctx, string verb, IReadOnlyList<string> locations)` returning `Checked(ITerminal Terminal, uint
  InvokingUid)` in B3c D1.1's order (`:335-388`); `MultiplexerRefusal` and `ChainUnreadableRefusal` (`:228-232`); the
  walk `Chains`/`Walk` (`:400-438`: own chain from the parent, then the session chain; per process a zero-byte
  `environ` refuses as unreadable before the markers are looked at); the markers `MarkerNames`, `MarkerValues`,
  `MarkerComms` (`:441-467`) and `Marked` (`:475-501`: the `comm` prefixes first, then each `environ` entry in order;
  names as bytes, ordinal; the two values ignoring ASCII case; `comm` prefixes ignoring ASCII case).
- `DetectionRulesFile.ReadTrusted` (public), `Validate`, `Refusal`, `ContentChange` (`:85-88`), `ChangeAttach`
  (`:544-545`), `ChangeCore` (`:548-`; it validates the current file with the caller's `warn`, and builds the document
  at `:600-601`), and `Change`'s decide (`:509-536`), all in `TswapCore/Extract/DetectionRulesFile.cs` at 94535a7.
- `ExtractAttachRule.Run` (`TswapCli/Commands/ExtractAttachRule.cs:58-` at 94535a7), its `CurrentRules()` (`:166-186`,
  which validates with a no-op `warn`), the `rule move` entry checks on that content (`:64-71`), and `DecideAdd` /
  `DecideMove` (`:231-264`, which build the new content with `current with { AttachSettings = ... }`).
- The Debug switch in `CliHost` under `TSWAP_TEST_ATTACH_CHECKS=1` (`TswapCli/CliHost.cs:113-147` at 94535a7, setting
  `LegacyTiocsti` at `:139`) and `DebugSwitch_ReleaseHasNone`.
- The test helpers B3c adds: `AttachSeams` (every seam passing, `TswapTests/Extract/AttachRuleChecksTests.cs:64-106` at
  94535a7), `FakeProcessTable` (`:15-62`), `ExtractRuleCommandTests.Attach` (`:330-345`, the attach rows' set-up),
  `Held` as `IDisposable?`, `AddFixture` (`AttachRuleAddTests.cs:17-92`) and `AttachRuleMoveTests`' harness.

## Design decisions

Decisions this brief makes, beyond the owner's, are marked **(B3d)**.

### D1. The rules-file syntax

Four new top-level keys, **operator file only**, in this order after `attach_settings`:

| Key | JSON type | Values | Absent means |
|---|---|---|---|
| `attach_ptrace_check` | string | exactly `off`, `warn` or `refuse` (ordinal, lower-case) | `warn` |
| `attach_allow_terminals` | list of strings | each one of D3's thirteen names: `tmux`, `screen`, `zellij`, `dtach`, `abduco`, `vscode`, `jetbrains`, `kitty`, `wezterm`, `konsole`, `neovim`, `vim`, `emacs` | none allowed |
| `attach_terminal_variables` | list of strings | each a name, `\A[A-Za-z_][A-Za-z0-9_]{0,127}\z`, or a value marker, the name then `=` then a value of 1 to 128 characters from `!`-`~` (`21`-`7e`) without `'` (`27`) | none added |
| `attach_terminal_programs` | list of strings | each 1 to 15 characters from `A-Z a-z 0-9`, space, `.`, `_`, `+`, `-`, `:`, not starting or ending with a space | none added |

Example:

```json
{
  "key_words": [], "value_prefixes": [], "exclude_keys": [], "exclude_paths": [], "attach_settings": [],
  "attach_ptrace_check": "refuse",
  "attach_allow_terminals": ["kitty"],
  "attach_terminal_variables": ["ALACRITTY_SOCKET", "TERM_PROGRAM=WarpTerminal"],
  "attach_terminal_programs": ["foot"]
}
```

**Parser-first: what the values are matched against** (so the validation follows what they will be compared with):

- **An environment variable name** is compared with the names in `/proc/<pid>/environ`, which B3c reads as NUL-separated
  byte strings whose name is the bytes before the first `=` (or the whole entry when it has none), compared as bytes,
  case-sensitive (B3c :428-432, :436-437). The regex above is the POSIX portable shape (XBD 8.1: letters, digits and
  underscore, not starting with a digit; lower case accepted, as applications may use it). So an entry can't hold `=`
  in the name, NUL, a non-ASCII byte or white space; anything else is refused, not trimmed. The 128 limit is **(B3d)**:
  no real marker is near it.
- **A value marker** (owner, 2026-12-09) is the entry split at its **first** `=`: the part before is a name by the rule
  above, the part after is the value. In `environ` an entry's value is every byte after its first `=` up to the NUL
  (B3c :431-432), so it may itself hold `=`, and the marker's value may too (`X=a=b` is name `X`, value `a=b`). The value
  is 1 to 128 characters, each `21`-`7e`: no space, no control byte, no non-ASCII byte, no `'` (so the refusal can quote
  the entry for a shell, D4). An empty value (`NAME=`) is refused: a name-only entry already matches any value, the
  empty one included. **Matching is exact, never a prefix** **(B3d)**: the whole value, compared ignoring ASCII case
  (as B3c compares its own `TERM_PROGRAM=vscode`, B3c :444-446), so `TERM_PROGRAM=WarpTerminal` matches
  `warpterminal` but not `WarpTerminal2` or `Warp`. A prefix would match more (the fail-closed direction), but a value
  like `TERM_PROGRAM=W` would then refuse every terminal whose name starts with W, and nothing a terminal sets needs it;
  an operator who wants several values adds each. Leading or trailing white space in the environment's value is
  never stripped: such a value doesn't equal the marker (a marker can't hold white space).
- **A program prefix** is compared with a process's `comm`: at most 15 bytes (the base name of the executed file, B3c
  :450-452, `fs/exec.c` `begin_new_exec`; or what `prctl(PR_SET_NAME)` set, as tmux's `tmux: server`), compared as a
  prefix ignoring ASCII case, as B3c compares its own (B3c :447-449). A longer prefix could never match, so 15 is the
  limit. The character set is **(B3d)**, a fail-closed subset of what a `comm` can hold (any byte but NUL): it covers
  every executable name and tmux's `:`/space form, and leaves out `'`, so the refusal can quote it for a shell (D4).
  Case: kept as written; matched ignoring ASCII case.
- **A terminal name** is one of the closed set of D3; nothing else is accepted (an unknown name, a different case or a
  trailing space is malformed, not ignored).
- **`attach_ptrace_check`** must be a JSON string equal to one of the three words; `null`, a number, a list, an object,
  `"Warn"` or `"warn "` are malformed.
- **The JSON itself** goes through `Validate`'s existing parse (`DetectionRulesFile.cs:357-391`): strict UTF-8, no
  comments, no trailing commas, a top-level object, each key at most once (a second `attach_ptrace_check` is
  `'attach_ptrace_check' appears twice.`, the existing text). A JSON escape (`"\u0041"`) is decoded before the rule
  above applies, as every existing list's strings are.

**Validation, fail closed, exit 1** (`Validate`, operator file; each message has the existing `<path>: ` prefix and
list-and-index form, `DetectionRulesFile.cs:401-419`):

| Input | Message after `<path>: ` |
|---|---|
| any of the four keys in a repository file | the existing `'<key>' isn't allowed here; value prefixes and exclusions go in tswap's own rules (sudo tswap extract rule add ...).` (`:398-399`, where the code's ellipsis is U+2026; unchanged: the repository file still holds `key_words` only) |
| an unknown key | `'<k>' isn't one of key_words, value_prefixes, exclude_keys, exclude_paths, attach_settings, attach_ptrace_check, attach_allow_terminals, attach_terminal_variables, attach_terminal_programs.` (the existing text, `:401`, with the four keys added: "Existing tests" item 1) |
| `attach_ptrace_check` not one of the three strings | `'attach_ptrace_check' must be off, warn or refuse.` (new constant `DetectionRulesFile.PtraceCheckRule` = `must be off, warn or refuse.`) |
| one of the three lists not a list | the existing `'<k>' must be a list.` |
| an entry not a string, or empty | the existing `'<k>'[<n>] isn't a string.` / `'<k>'[<n>] is empty.` |
| an `attach_allow_terminals` entry not a name | `'attach_allow_terminals'[<n>] ` + `TerminalNameRule` = `must be one of tmux, screen, zellij, dtach, abduco, vscode, jetbrains, kitty, wezterm, konsole, neovim, vim, emacs.` |
| an `attach_terminal_variables` entry | `'attach_terminal_variables'[<n>] ` + `VariableRule` = `must be an environment variable name (a letter or underscore, then letters, digits or underscores, at most 128 characters), alone or followed by = and a value of 1 to 128 printable ASCII characters without spaces or apostrophes.` |
| an `attach_terminal_programs` entry | `'attach_terminal_programs'[<n>] ` + `ProgramRule` = `must be 1 to 15 characters of letters, digits, spaces and . _ + - :, not starting or ending with a space.` |

**Warnings, loading anyway** (the existing duplicate rule, `:440-448`, extended to the three lists):

- a repeated entry: `Warning: <path>: '<k>'[<n>] repeats '<k>'[<n>]; it counts once.` (the existing text). For
  `attach_terminal_programs`, and for the value part of a value marker, "repeated" means equal ignoring ASCII case (the
  way they match); names and terminal names compare ordinally. A name-only entry and a value marker with the same name
  may both be listed; neither warns;
- **(B3d)** an operator entry equal to a built-in marker: a variable name equal to a built-in name-only marker
  (`TMUX`), a value marker equal to a built-in value marker, its value ignoring ASCII case (`TERM_PROGRAM=VSCode`), or a
  program prefix equal, ignoring ASCII case, to a built-in prefix (`Tmux`): `Warning: <path>: '<k>'[<n>] is built in
  already.` (the existing `key_words` text, `:447`). No pinned template changes for it: `TemplateForm` (in
  `TswapTests/Extract/ExtractInvariantTests.cs:14-44`) turns every `QuotedKeys` name into `'<k>'` on both the pinned
  and the produced side, so the pinned `'key_words'[<n>] is built in already.` (`ExtractReportTemplates.cs:299`)
  matches once `QuotedKeys` holds the new keys.

**An entry equal to a built-in is kept** (**B3d**, controller ruling 2026-12-09 on GLM r1 I-1, fail-closed): it stays
in `Variables`/`Programs` and in the file, with the warning only, so `rule remove` finds it, `rule list` shows it and
the next write keeps it. It is an **operator marker** like any other: an `attach_allow_terminals` entry never lifts it
(D4). An operator who added `TMUX` and also allows `tmux` is refused by their own `TMUX` entry.

**Where it applies.** `Validate` runs for every load of the operator file: the scan (`LoadOperator`), `rule list`, every
`rule` change and `rule add|move attach-setting`. So a malformed policy makes every `extract` run exit 1, as any other
malformed entry does today; that is the existing fail-closed rule, unchanged.

**The content.** `RulesContent` (`DetectionRulesFile.cs:82-90`) gains an init-only property, so its constructor
signature is unchanged; `Validate`'s call (`:451`) **gains an object initialiser**, `{ Terminals = new(...) }`, built
from the four parsed keys (MiMo r2 F2: left without it, `Terminals` would stay the default and `Policy_Parsed` fails):

```csharp
public enum PtraceCheck { Off, Warn, Refuse }

/// <summary>Brief B3d (#171): the operator's policy for rule add|move attach-setting's environment checks.</summary>
public sealed record TerminalPolicy(PtraceCheck Ptrace, bool PtraceSet, IReadOnlyList<string> AllowedTerminals,
    IReadOnlyList<string> Variables, IReadOnlyList<string> Programs)
{
    public static TerminalPolicy Default { get; } = new(PtraceCheck.Warn, false, [], [], []);
}

// in RulesContent:
public TerminalPolicy Terminals { get; init; } = TerminalPolicy.Default;
```

`PtraceSet` records whether the key was present, so a write puts back exactly what was there. The lists hold each
entry once (as `Get`, `:450`, does for the others; for the case-insensitive comparisons above, the first spelling is
kept); entries equal to a built-in marker are kept (above). `TerminalPolicy` and `PtraceCheck` live in a new
`TswapCore/Extract/TerminalPolicy.cs`; both are public (TswapCli reads them; B3c's rule, B3c :134-136, no
`InternalsVisibleTo` for TswapCli).

**The write.** `DetectionRulesDocument` (`DetectionRulesJson.cs:6-8`) gains four trailing members, each
`[property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]` and null when the key is absent:
`string? AttachPtraceCheck`, `List<string>? AttachAllowTerminals`, `List<string>? AttachTerminalVariables`,
`List<string>? AttachTerminalPrograms` (snake_case through the existing context). A list is written when non-empty, the
ptrace key when `PtraceSet`. **Every write path carries them**, so `rule add key-word` or `rule add|move
attach-setting` never drops the policy. Two changes to B3c's code are **required** for that (GLM r1 I-3):

- **`Change`'s decide** builds the new content positionally, `new RulesContent(lists[KeyWordsList], ...,
  attach)` (`DetectionRulesFile.cs:531-532` at 94535a7), which would reset `Terminals` to the default on every
  `rule add|remove` of any kind. It becomes `current with { KeyWords = ..., ValuePrefixes = ..., ExcludeKeys = ...,
  ExcludePaths = ..., AttachSettings = ..., Terminals = <current.Terminals, edited for the three new kinds> }`;
- **`ChangeCore`'s document** (`:600-601` at 94535a7) is built with the four new members from `updated.Terminals`.

B3c's `DecideAdd` and `DecideMove` already use `current with { AttachSettings = ... }` (`ExtractAttachRule.cs:249`,
`:261` at 94535a7) and so carry `Terminals` unchanged; `Write_KeepsPolicy` pins all of these. **An empty list is not
written** (MiMo r1 F3): a hand-edited `"attach_allow_terminals": []` reads as absent and disappears at the next write;
the meaning is the same (none), the docs say so, and `Write_EmptyListDropped` pins it. **(B3d)** A file that uses none of the keys is written byte for byte as
before, so `EachKind_AddedAndRemoved`'s check that the written keys equal `DetectionRulesFile.Lists`
(`ExtractRuleCommandTests.cs:333`) holds unchanged: `Lists` stays the five, and the four new names go in a new
`public static readonly IReadOnlyList<string> PolicyKeys` (`attach_ptrace_check`, `attach_allow_terminals`,
`attach_terminal_variables`, `attach_terminal_programs`), which `Validate`'s `known` (`:394`) also accepts.

**A stated consequence, accepted** (controller ruling, 2026-12-09): a tswap built before B3d refuses a rules file that
holds any of the four keys (`isn't one of ...`, exit 1, on every `extract` run and every `rule` command). That is
accepted: legacy support is low priority, and the failure is loud and fail-closed (the old version applies nothing
rather than part of the file). A file without the keys is unchanged, so a downgrade is safe until the operator sets
one. The docs say so (Task 5).

### D2. The ptrace check

**Where:** `AttachRuleChecks`, a new step-1 check of `rule add|move attach-setting` (D6 gives the order), Linux only
(macOS and Windows refuse earlier, B3c :365-367).

**The seam:** `AttachRuleChecks.PtraceScope` (`internal static Func<byte[]?>`), saved and put back by `Scope()` like
B3c's seams. Its default reads `/proc/sys/kernel/yama/ptrace_scope` whole, at most 16 bytes (more is null), null on any
failure (missing, unreadable). **No test can read the real file** (**B3d**, GLM r1 M-9), by two guards:

- **`Scope()` sets it to a reader that throws** `InvalidOperationException("the real Yama file in a test")`, so a test
  that reaches the check inside a scope without setting it fails loudly;
- **outside any scope, in a Debug build**, the default reader throws the same exception when
  `AttachRuleChecks.RealYamaReadForbidden` (`internal static bool`, declared only under `#if DEBUG`) is true; a
  `[ModuleInitializer]` in a new `TswapTests/TestAssemblyGuards.cs` sets it to true when the test assembly loads, so
  every in-process test is covered, scope or not. A Release build has neither the field nor the check
  (`DebugSwitch_ReleaseHasNone` gains `RealYamaReadForbidden`). The end-to-end binary is a separate process without
  the module initializer; it never reaches the default reader, because B3c's Debug switch (`CliHost.cs:139` at
  94535a7) sets `PtraceScope` to `() => [0x31, 0x0a]` (`"1\n"`) beside `LegacyTiocsti`.

**Parser-first: the file's real format.** The file is Yama's sysctl (`security/yama/yama_lsm.c` at v6.17, `:450-460`):
`.procname = "ptrace_scope"`, `.data = &ptrace_scope` (an `int`), `.proc_handler = yama_dointvec_minmax`, `.extra1 =
SYSCTL_ZERO`, `.extra2 = &max_scope` with `max_scope = YAMA_SCOPE_NO_ATTACH` (3). The values are `YAMA_SCOPE_DISABLED`
0, `YAMA_SCOPE_RELATIONAL` 1, `YAMA_SCOPE_CAPABILITY` 2 and `YAMA_SCOPE_NO_ATTACH` 3 (`:23-26`); the handler is
`proc_dointvec_minmax`, whose read prints the integer with `proc_put_long`'s `sprintf(p, "%s%lu", neg ? "-" : "", val)`
and then one line feed (`kernel/sysctl.c` at v6.17, `:335`, `:463`). The minmax bounds keep the value in 0-3, so a read
gives exactly one of `30 0a`, `31 0a`, `32 0a`, `33 0a`. The file exists only when Yama is built in and enabled; without
it, ptrace is governed by the ordinary same-user rule, which is what 0 means.

`AttachRuleChecks.PtraceScopeValue(byte[]? bytes) -> int?` (internal static) returns 1, 2 or 3 when the bytes are
exactly `31 0a`, `32 0a` or `33 0a`; **null** when `bytes` is null (the file missing or unreadable); and **0 for
anything else**: `30 0a`, empty, no line feed, CR LF, a second line, white space, a sign, a leading zero
(`30 31 0a`), a NUL, 4 or more. For the decision, null counts as 0 (the owner's rule: a missing or unreadable file is 0
for this policy); the two are told apart only so the text gives the right remedy (GLM r1 M-6): `sysctl -w` can't set
a file that doesn't exist.

**What 1 and up mean** (why they pass): at 1 Yama lets a process attach (`PTRACE_MODE_ATTACH`, which also covers
`/proc/<pid>/mem` writes and `process_vm_writev`) only to its own descendants, a process that named it with
`PR_SET_PTRACER`, or with `CAP_SYS_PTRACE` (`yama_lsm.c:356-379`); an agent is not an ancestor of the operator's
terminal emulator or shell, so it can't attach to them. 2 needs the capability; 3 forbids attaching.

**The decision**, with `p` = the policy's `Ptrace` and `s` = `PtraceScopeValue(PtraceScope())`:

| `p` | `s` | Outcome |
|---|---|---|
| `off` | (not read: the seam is never asked) | pass, nothing printed |
| `warn` or `refuse` | 1, 2 or 3 | pass, nothing printed |
| `warn` | 0 | pass, `PtraceWarning` added to step 1's warnings (D6) |
| `warn` | null | pass, `YamaAbsentWarning` added to step 1's warnings |
| `refuse` | 0 | `TswapException(PtraceRefusal)`, exit 1 |
| `refuse` | null | `TswapException(YamaAbsentRefusal)`, exit 1 |

`PtraceWarning` (one stderr line; B3d):

`Warning: kernel.yama.ptrace_scope is 0, so any program running as you can attach to your terminal emulator or shell and type into it, and the terminal checks prove nothing. Fix: sudo sysctl -w kernel.yama.ptrace_scope=1, and keep it in a file under /etc/sysctl.d/ (for example kernel.yama.ptrace_scope = 1 in /etc/sysctl.d/90-ptrace.conf). The operator sets this check with sudo tswap extract rule set ptrace-check off|warn|refuse.`

`PtraceRefusal`:

`rule add|move attach-setting refuses while kernel.yama.ptrace_scope is 0: any program running as you can attach to your terminal emulator or shell and type into it, so the terminal checks would prove nothing. Fix: sudo sysctl -w kernel.yama.ptrace_scope=1, and keep it in a file under /etc/sysctl.d/ (for example kernel.yama.ptrace_scope = 1 in /etc/sysctl.d/90-ptrace.conf). The operator's rules set attach_ptrace_check to refuse; sudo tswap extract rule set ptrace-check warn makes this a warning. Nothing was recorded.`

`YamaAbsentWarning` (one stderr line; B3d):

`Warning: /proc/sys/kernel/yama/ptrace_scope can't be read, so Yama is probably off in this kernel: any program running as you can attach to your terminal emulator or shell and type into it, and the terminal checks prove nothing. Fix: run a kernel with the Yama security module enabled (yama listed in /sys/kernel/security/lsm), then set kernel.yama.ptrace_scope to 1; or, if you accept this, keep the warning or turn it off with sudo tswap extract rule set ptrace-check off.`

`YamaAbsentRefusal`:

`rule add|move attach-setting refuses: /proc/sys/kernel/yama/ptrace_scope can't be read, so Yama is probably off in this kernel and any program running as you can attach to your terminal emulator or shell and type into it. Fix: run a kernel with the Yama security module enabled (yama listed in /sys/kernel/security/lsm), then set kernel.yama.ptrace_scope to 1; or, if you accept this, sudo tswap extract rule set ptrace-check warn makes this a warning. Nothing was recorded.`

**"Nothing was recorded."** (MiMo r1 F4): B3d's new refusals come after step 10's read of the rules file, so they
don't say "Nothing was read or written" as B3c's earlier ones do; the same holds for D4's texts.

Why `90-`: `sysctl.d(5)` applies files in name order across `/etc`, `/run` and `/usr/lib`, later settings winning, and
Fedora's `elfutils-default-yama-scope` installs `/usr/lib/sysctl.d/10-default-yama-scope.conf` setting 0 (checked on
Fedora 44); a name sorting after `10-` overrides it.

**Not seen, stated (Task 5):** tswap reads Yama only. Other restrictions (SELinux's `deny_ptrace` boolean, a seccomp
or LSM policy) aren't seen, so an operator who relies on one sets `off`. A scope raised to 1 doesn't stop a process the
operator's own shell started (a descendant) from attaching to its own children. **Yama decides at attach time** (GLM
r2 M12): a tracer already attached while the scope was 0 stays attached after it is raised, and the file then reads 1;
after raising it, restart the terminal and shell (or log in again) before relying on it.

### D3. The built-in terminal list, named

B3c's markers move, unchanged, into `TswapCore/Extract/TerminalMarkers.cs` (new, `public static class TerminalMarkers`;
TswapCore because `Validate` checks `attach_allow_terminals` against the names), grouped under thirteen names. B3c's
chain check reads them from there. **The set of markers must equal B3c's as merged** (B3c :434-479): one missing,
added or changed is a stop and report.

| Name | Shown as | Name-only variables (any value, or no `=`) | Variable = value (value ignoring ASCII case) | `comm` prefixes (ignoring ASCII case) |
|---|---|---|---|---|
| `tmux` | `tmux` | `TMUX` | | `tmux` |
| `screen` | `GNU Screen` | `STY` | | `screen` |
| `zellij` | `Zellij` | `ZELLIJ`, `ZELLIJ_SESSION_NAME`, `ZELLIJ_SESSION_ID`, `ZELLIJ_SOCKET_DIR` | | `zellij` |
| `dtach` | `dtach` | | | `dtach` |
| `abduco` | `abduco` | `ABDUCO_SESSION`, `ABDUCO_SOCKET` | | `abduco` |
| `vscode` | `VS Code's terminal` | | `TERM_PROGRAM=vscode` | |
| `jetbrains` | `a JetBrains IDE's terminal` | | `TERMINAL_EMULATOR=JetBrains-JediTerm` | |
| `kitty` | `kitty` | `KITTY_WINDOW_ID`, `KITTY_PID`, `KITTY_LISTEN_ON`, `KITTY_PUBLIC_KEY` | | `kitty` |
| `wezterm` | `WezTerm` | `WEZTERM_PANE`, `WEZTERM_UNIX_SOCKET` | | `wezterm` |
| `konsole` | `Konsole` | `KONSOLE_DBUS_SERVICE`, `KONSOLE_DBUS_SESSION`, `KONSOLE_DBUS_WINDOW`, `KONSOLE_VERSION` | | `konsole` |
| `neovim` | `Neovim's terminal` | `NVIM`, `NVIM_LISTEN_ADDRESS` | | `nvim` |
| `vim` | `Vim's terminal` | `VIM_TERMINAL` | | `vim`, `gvim` |
| `emacs` | `an Emacs terminal or shell` | `INSIDE_EMACS` | | `emacs` |

**As built** (B3c's facts corrected in its implementation, `AttachRuleChecks.cs:458-463` at 94535a7; the rule is
unchanged): tmux runs as `tmux: server` or `tmux: client` (`prctl(PR_SET_NAME)`); screen's `comm` stays `screen`
(`SCREEN` is only its rewritten `argv[0]`); Emacs runs as `emacs-<version>`, or on Fedora and Debian as
`emacs-<variant>` (`emacs-pgtk`, `emacs-gtk`, `emacs-nox`, `emacs-lucid`) or `emacs-<version>-<variant>`; Debian's Vim
as `vim.basic` or `vim.gtk3`. `ZELLIJ_SOCKET_DIR` is read by zellij, not set (B3c :439-441; `zellij-utils/src/envs.rs`,
`get_socket_dir`): a user sets it, so an operator who exports it everywhere runs `rule add` without it (GLM r2 M10).
Each falls under its row above by prefix. `nvim`
doesn't start with `vim`, so the two groups don't overlap; `vimdiff` and `vim.basic` are the `vim` group. The
grouping is a partition of B3c's `MarkerNames`, `MarkerValues` and `MarkerComms` (`:441-467` at 94535a7): every marker
in exactly one group (`Markers_EqualB3c`). **Alacritty stays unlisted** (owner): it sets `ALACRITTY_SOCKET` (`alacritty/src/ipc.rs` at v0.15.1, `:19`,
`:36`), and `alacritty msg` can change its live configuration, key bindings included, but sends no input (B3c
:497-501). The docs state it as a known limit (Task 5) and recommend `ipc_socket = false` under `[general]` in
`alacritty.toml` (`extra/man/alacritty.5.scd` at v0.15.1, `:62-66`: "Offer IPC using alacritty msg", default true), or
foot or xterm; an operator may also add `ALACRITTY_SOCKET` as a variable of their own.

### D4. The chain check with the policy

B3c's walk is unchanged (which processes, in which order, what is unreadable, what refuses with
`ChainUnreadableRefusal`: `Chains` and `Walk`, `AttachRuleChecks.cs:400-438` at 94535a7). What changes is what a
process's markers lead to. **`Marked(ProcessFacts) -> bool` stays as it is** (`:475-501`: true when any built-in
marker matches; controller ruling on GLM r2 I1, so B3c's `RealTable_OwnChild`, `AttachRuleChecksTests.cs:410`, is
unchanged). It may read its markers from `TerminalMarkers`, with the same result. A new function, **`internal static
IReadOnlyList<TerminalMatch> Matches(ProcessFacts facts, TerminalPolicy policy)`** (`TerminalMatch(MatchKind Kind,
string Text)`, `MatchKind` `Builtin`, `Variable`, `Program`; `Text` is the D3 name or the operator's entry), gives the
matches, and `Walk` calls it instead of `Marked` (`:433` at 753cf49, B3c's only caller in `TswapCli`; the other is the
test above). Checked against PR #546 at 753cf49: no other code calls `Marked`. For each process the walk reads, every
**match** is found in `Marked`'s order: the `comm` first, then each `environ` entry in order; within the `comm`, and
within one entry, the built-in markers before the operator's (GLM r2 M6):

- a built-in marker (D3) gives the match `(builtin, <name>)`;
- an `environ` entry gives `(variable, <entry>)` for each of the policy's `Variables` it matches: a name-only marker
  when the entry's name (its bytes before the first `=`, or the whole entry without one) equals the marker's ASCII
  bytes ordinally; a value marker when, in addition, the entry has an `=` and the bytes after its first `=` have the
  marker value's length and equal it byte for byte after ASCII case folding (`41`-`5a` to `61`-`7a` on both sides;
  any byte `80` or above, or a control byte, never equals a marker byte, since a marker holds `21`-`7e` only). An entry
  without `=` never matches a value marker. Every entry is looked at, not only the first of a name (as B3c, B3c
  :445-446), so `TERM_PROGRAM=x` before `TERM_PROGRAM=WarpTerminal` doesn't hide the second;
- a `comm` that starts, ignoring ASCII case, with one of the policy's `Programs` gives `(program, <entry>)`.

A match **refuses** when it is a variable or program match, or a built-in match whose name isn't in
`AllowedTerminals`. It is **allowed** otherwise. **An allow entry never lifts an operator entry, including one equal to
a built-in marker** (controller ruling on GLM r1 I-1): an operator who added `TMUX` and also allows `tmux` is refused,
with `VariableRefusal('TMUX')`, by their own entry; the built-in `TMUX` match on the same entry is allowed, but the
operator's match on it refuses. The walk:

- stops at the first refusing match, in the order above, and throws its text (below). Where this sentence and B3c's
  code differ on precedence (an unreadable process, the zero-byte `environ`, the self entry), **B3c's code as merged
  wins**: B3d changes only what a match leads to;
- doesn't stop for an allowed match: it records the name (each name once, in first-seen order);
- when the whole walk passes, adds one `AllowedWarning(name)` per recorded name to step 1's warnings (D6).

So an allowed kitty in a chain that also holds `TMUX` refuses with tmux's text and prints no kitty warning.

**The texts** (every hole is either a fixed name from D3, written out, or an operator entry or the rules path printed
through `OutputRedaction.Path(...).Text`, so the template drift tests see a marked hole `<x>`):

`TerminalRefusal(name)`, one per D3 name, `<shown>` from D3's table (**B3d**: replaces B3c's single
`MultiplexerRefusal`, which is removed):

`rule add|move attach-setting refuses to run inside <shown>: other programs can type into it. Run it in a plain terminal, or, if you accept that, allow it in the operator's rules: sudo tswap extract rule add allow-terminal <name> (the entry '<name>' in attach_allow_terminals in <rules path>). Nothing was recorded.`

`VariableRefusal(entry)`:

`rule add|move attach-setting refuses to run here: a process this terminal runs under matches '<entry>', which the operator's rules list in attach_terminal_variables in <rules path>. If this terminal is safe, remove it: sudo tswap extract rule remove terminal-variable '<entry>'. Nothing was recorded.`

(`<entry>` is the operator's entry as listed, `NAME` or `NAME=value`, never the process's value.)

`ProgramRefusal(entry)`:

`rule add|move attach-setting refuses to run here: a process this terminal runs under is named with '<entry>', which the operator's rules list in attach_terminal_programs in <rules path>. If this terminal is safe, remove it: sudo tswap extract rule remove terminal-program '<entry>'. Nothing was recorded.`

(D1 keeps `'` out of every variable and program entry, so the quoting holds.)

`AllowedWarning(name)`, one line:

`Warning: this runs inside <shown>, which the operator's rules allow (attach_allow_terminals); other programs can type into it, so the checks can't show that the value was typed by you.`

`<rules path>` is `DetectionRulesFile.Current.Path`. None of these texts holds a byte read from `/proc`: the name or entry
printed is the list's, never the process's `comm` or the entry's value.

### D5. Commands: `rule add|remove` kinds and `rule set ptrace-check`

**Recommended: commands, plus hand-editing under the same validation** (**B3d**). The design says the operator file is
"written only by `sudo tswap extract rule add|remove|move`" (design `:1295`); commands keep that, take the lock, check
and validate the current file and write atomically (`DetectionRulesFile.cs:488-594`, B3c D6), and every hand edit is
still validated on every load (D1). Commands cost little: three are new kinds on the existing `rule add|remove <kind>
<text>` path, and one is a small new verb.

- **Kinds** (`ExtractCommand.Kinds`, `:63-69`): `allow-terminal` -> `attach_allow_terminals`, `terminal-variable` ->
  `attach_terminal_variables`, `terminal-program` -> `attach_terminal_programs`. They go through the existing `Rule`
  path unchanged: Windows `WindowsRefusal`, R5, `RequireSudo("extract rule add" | "extract rule remove")`, the entry
  checked with `DetectionRulesFile.EntryRule(list, text)` (extended with D1's three rules) giving `A <kind> <rule>` as
  today (`:770-773`, e.g. `A allow-terminal must be one of tmux, ...`), then `Change` (its word-list edit extended to
  the three lists; output `Added '<text>' to <list> in <path>.` / `Removed ...` / the existing "already" and "isn't in"
  notes). A program entry, or a value marker whose value, that differs only in ASCII case from one present counts as
  present (the comparisons are ASCII case-insensitive there; a variable name is case-sensitive), for `add` and
  `remove` alike; `remove` then removes the entry as it is in the file. The "already", "Removed" and "isn't in" lines
  print the text **as typed** (the existing `'<text>'` hole), not the file's spelling (GLM r1 M-11).
  `sudo tswap extract rule add terminal-variable 'TERM_PROGRAM=WarpTerminal'` is the value form.
- **`sudo tswap extract rule set ptrace-check <off|warn|refuse>`**: `["set", "ptrace-check", var v]`; Windows
  `WindowsRefusal`; R5 as `rule add`; `RequireSudo("extract rule set")`; `v` not one of the three ->
  `A ptrace-check must be off, warn or refuse.`; then `DetectionRulesFile.SetPtraceCheck(PtraceCheck value,
  Action<string> warn)` (new, public), which calls B3c's `ChangeCore` with `validateOutput: true` and a `decide` that
  returns "no change" with the note `attach_ptrace_check is already <v>; nothing changed.` when the key is present with
  that value, else the content with `Ptrace = value, PtraceSet = true` and the line `Set attach_ptrace_check to <v> in
  <path>.` Setting `warn` when the key is absent writes it (explicit). Any other `set` form is the usage error.
- **Usage** (`RuleUsage`, `:719-721`): the kinds list gains `|allow-terminal|terminal-variable|terminal-program`, and
  `| sudo <prefix> extract rule set ptrace-check <off|warn|refuse>` follows the `<add|remove>` form. **`HelpUsage`**
  (`ExtractCommand.cs:17-18` at 94535a7, which B3c extended with `rule move`) **gains `| extract rule set ptrace-check
  <setting>`** (GLM r1 M-3, MiMo r1 F1: the kinds are covered by `<kind>`, the new verb is not), and the same commit
  regenerates `docs/commands.md`'s generated command block, as B3c's D8 did, so `CommandReferenceIsCurrent` stays
  green. Both pinned copies in `BuildExceptions` (the `ScanUsage` constant and the rule usage, `ExtractReportTemplates.cs`
  as B3c leaves them) change with them; `ExtractRuleCommandTests.Usage` changes ("Existing tests" item 3).
- **`rule list`** (`List`, `WriteLists`, `:780-845`; `WriteLists` becomes `internal` for `List_PolicyEntrySafe`, GLM r1
  M-10): after the `Built-in key exclusions` line, **on Linux only** (the rules location's platform; GLM r1 M-5:
  `rule add|move attach-setting` refuses at step 1 on macOS and Windows, so the list it refuses with means nothing
  there; `rule list` itself still runs on macOS and prints the four policy lines),
  `Built-in terminals rule add attach-setting refuses: tmux, screen, zellij, dtach, abduco, vscode, jetbrains, kitty, wezterm, konsole, neovim, vim, emacs`;
  in the operator block, after the attach entries, four lines: `  attach_ptrace_check: <v>` (with ` (the default)`
  appended when the key is absent), `  attach_allow_terminals: <list or (empty)>`, `  attach_terminal_variables: ...`,
  `  attach_terminal_programs: ...`, each through `Validation.TerminalSafeLine` as the other lists are. The repository
  block is unchanged.
- **JSON:** `rule` has no `--json` (`Rule` parses none, `:723-777`; `--json` is the scan's, `:17-18`), and B3d adds
  none. The scan's `--json` report is unchanged: the policy affects `rule add|move attach-setting` only.

### D6. The order of step 1 (B3c D1.1, changed)

As built, `AttachRuleChecks.Check` makes step 1's checks and `ExtractAttachRule.Run` then reads the rules file
(`CurrentRules()`, `ExtractAttachRule.cs:61-63`, `:166-186` at 94535a7). The policy must be known before the ptrace and
chain checks, so **the rules-file read moves into `Check`, and the ptrace check is added** (**B3d**):

1. platform; 2. the location's grammar; 3. both R5 proofs; 4. `RequireSudo`; 5. `SudoEscalated`; 6. `InvokingUid`;
7. `legacy_tiocsti`; 8. the controlling terminal; 9. the foreground (early); **10. the rules file** (`CurrentRules()`
moved into `AttachRuleChecks` unchanged: `ReadTrusted`, then `Validate` with a no-op `warn`, B3c's refusal texts; a
missing file is `RulesContent.Empty`, so the default policy); **11. ptrace** (D2); 12. the process chains, with the
policy (D4); 13. the open flags (`ArchitectureRefusal`).

`Checked` gains two members: `Checked(ITerminal Terminal, uint InvokingUid, RulesContent Rules, IReadOnlyList<string>
Warnings)`. `Run` uses `Rules` where it called `CurrentRules()` (the `rule move` entry checks, `:64-71`), so the file
is read once before the vault, as now.

**The warnings:** `Warnings` holds, in this order, the ptrace warning (if any) and the allowed terminals' (D4). `Run`
writes them to `ctx.Console.Error`, one line each, **after the `rule move` entry checks and immediately before the vault
opens** (GLM r1 M-2): a run refused in step 1 or by D7's entry checks prints only its refusal. Step 10's load warnings
(repeats, "built in already") are **not** printed here: `CurrentRules()` validates with a no-op `warn`, as B3c built it
(MiMo r1 F5); `rule list` and every `rule` change show them. Under default sudo, stderr is the operator's terminal
(sudo relays it), so the warnings show where the prompt will.

**A consequence of the move** (GLM r1 M-4): on an architecture with no known open flags, a **present** rules file now
refuses at step 10 with `ReadTrusted`'s own reason, `Can't change the rules: <path> can't be opened without following
a link: tswap doesn't know this platform's open flags. Nothing was written.`, before step 13's `ArchitectureRefusal`;
with the file missing, step 13 still gives `ArchitectureRefusal`. B3c's `attach-architecture` row writes no rules
file (`ExtractRuleCommandTests.Attach`, `:330-345` at 94535a7) and is unchanged; if it does as merged, that is a stop
and report.

### D7. What an agent can't change, and platforms

- **The policy comes only from the operator file through B3c's trusted read** (root-owned, every folder root's and not
  group- or world-writable, opened without following links, on Linux only in the proved namespaces; B3c step 3 and
  10). An untrusted, ignored or invalid file refuses (B3c's existing texts), never falls back to a default policy. A
  missing file gives the default policy (`warn`, nothing allowed, nothing added), which only root can bring about.
- **The repository file can't hold any of the four keys** (D1's first row), and `rule add|move attach-setting` never
  opens it (B3c D5.6).
- **No environment variable, argument or other file** sets any part of the policy. The only other writer of the seams is
  B3c's Debug switch, Debug builds only (`DebugSwitch_ReleaseHasNone`), which sets `PtraceScope` and never the policy.
- **Linux:** everything above.
- **macOS (feature):** `rule add|move attach-setting` refuses before step 10 (B3c :367), so the policy has no effect there. The
  four keys are still validated (the file is shared and read by every `extract` on macOS), `rule add|remove` of the
  three kinds and `rule set ptrace-check` work and write the file, and `rule list` shows them; the docs say the settings
  act on Linux only.
- **Windows (feature):** no operator rules file; `rule add|remove` of the new kinds and `rule set` refuse with
  `WindowsRefusal` as every rule change does (`ExtractCommand.cs:750-755`).

## Platforms (the tests)

As B3c (B3c :927-938): CI runs the unit suite on Linux, macOS and Windows; rows are marked **[Linux]** (`LinuxFact` /
`LinuxTheory`) or **[Unix]** (`UnixFact` / `UnixTheory`) as stated in the tables; **every unmarked row runs
everywhere** (GLM r1 I-4).

- **Unmarked rows call `AttachRuleChecks.Check` directly** under `AttachSeams` (every seam a fake, the platform seam
  Linux, a `FakeRulesFileSystem`), as B3c's `AttachRuleChecksTests` do, and inspect the exception or **the `Warnings`
  `Check` returns**, never stderr. `Ptrace_Table`, `Ptrace_Default`, the `Allowed_*` and `Added_*` rows and
  `AttachWarningTemplatesTests` are of this kind.
- **[Linux] rows run the whole command in process** (B3c's `AddFixture` or `AttachRuleMoveTests`' harness) and read a
  real location through D5 or reach the prompt; they inspect stderr. `Warnings_BeforeVault`,
  `Move_UsesStep1Read`, `Move_EntryRefusal_NoWarning` and the attach rows of `Write_KeepsPolicy` are of this kind.
- **[Unix] rows** write a real rules file through `RuleFixture` (the existing `EachKind_AddedAndRemoved` kind).



### Task 1: the rules-file syntax (TswapCore)

Files: `TswapCore/Extract/TerminalPolicy.cs` (new: `PtraceCheck`, `TerminalPolicy`), `TswapCore/Extract/TerminalMarkers.cs`
(new: D3's table as data, the names, the shown names; B3c's chain check is switched to read it in Task 4),
`DetectionRulesFile.cs` (`PolicyKeys`, `Validate`, `EntryRule`, the three rules and `PtraceCheckRule`, `RulesContent.Terminals`,
the write carrying the policy), `DetectionRulesJson.cs`, `TswapCli/ExtractReportTemplates.cs` (`QuotedKeys` gains the four
keys; the changed unknown-key template; the new validation templates); B3c's `Change` decide and `ChangeCore`'s
document (D1's required changes); tests `DetectionRulesFileTests.cs` (new `ValidationRows` rows and new tests),
`ExtractRuleCommandTests.cs` (new tests), `AttachRuleAddTests.cs` / `AttachRuleMoveTests.cs` (the attach rows of
`Write_KeepsPolicy`, new tests in B3c's files).

Write the tests, run them and quote the failures, then write the code (D1).

| Test | Input | Expected |
|---|---|---|
| new `ValidationRows` rows (input only) | `{"attach_ptrace_check": "Warn"}`, `"nope"`, `"warn "`, `null`, `1`, `[]`; `{"attach_allow_terminals": "kitty"}`; `["xterm"]`, `["Kitty"]`, `["kitty "]`; `{"attach_terminal_variables": ["1X"]}`, `["A B"]`, `["A-B"]`, a 129-character name; value markers `["A="]`, `["=b"]`, `["1A=b"]`, `["A=b c"]`, `["A=b'c"]`, `["A=b\tc"]` (the JSON escape), `["A=\u00e9"]` (the JSON escape, byte-exactly), a 129-character value; `{"attach_terminal_programs": ["a/b"]}`, `["a'b"]`, `[" foot"]`, `["foot "]`, a 16-character prefix, `["fo\u00f6t"]` (written as the JSON escape, byte-exactly); `[1]` and `[""]` in each list; each of the four keys in a repository file (`operatorFile` false) | the D1 message each (the repository rows: the existing "isn't allowed here" text) |
| `Policy_Parsed` | every key with good values, including a JSON escape `"\u0046OO"` in `attach_terminal_variables` | `content.Terminals` holds them (`FOO` decoded), `PtraceSet` true |
| `Policy_Absent` | `{}` and a file without the keys | `TerminalPolicy.Default`: `Warn`, `PtraceSet` false, empty lists |
| `Policy_Warnings` | one file: `["kitty", "kitty"]` in `attach_allow_terminals`; `["TMUX", "TERM_PROGRAM=VSCode", "W=Ab", "W=aB", "V", "V=x"]` in variables; `["Tmux", "foot", "FOOT"]` in programs | exactly these warnings, in order: `'attach_allow_terminals'[1] repeats '...'[0]`; `'attach_terminal_variables'[0]` and `[1]` built in already; `'attach_terminal_variables'[3] repeats [2]`; `'attach_terminal_programs'[0]` built in already; `'attach_terminal_programs'[2] repeats [1]` (six; none for `V` and `V=x`); `TMUX`, `TERM_PROGRAM=VSCode` and `Tmux` **kept** in `Variables`/`Programs`; the file loads |
| `Policy_GoodBoundaries` | a 128-character variable, `_`, `a`; `TERM_PROGRAM=WarpTerminal`, `X=a=b` (value `a=b`), `A=~`, a 128-character value; a 15-character program, `tmux: s`, `a.b+c-d:e` | each accepted |
| `Write_KeepsPolicy` [Unix] | a rules file with all four keys; then `rule add key-word zz`, `rule remove key-word zz` and `rule remove attach-setting` of an entry (in process, `RuleFixture`) | after each, the four keys and their values are unchanged in the written file (parsed and compared), in D1's order after `attach_settings` |
| `Write_KeepsPolicy_AttachAdd` [Linux] | B3c's `Adds` (through `AddFixture`) over a rules file with all four keys, the policy allowing the run (`ptrace-check off`, nothing in the chain) | the entry added; the four keys and values unchanged |
| `Write_KeepsPolicy_AttachMove` [Linux] | B3c's `Moves` (through `AttachRuleMoveTests`' harness) over the same file | the entry moved; the four keys and values unchanged |
| `Write_EmptyListDropped` [Unix] | a file with `"attach_allow_terminals": []` and the ptrace key; `rule add key-word zz` | `attach_allow_terminals` absent from the written file; the ptrace key kept |
| `EqualBuiltIn_RemoveAndList` [Unix] | `rule add terminal-variable TMUX`, `rule list`, `rule remove terminal-variable TMUX`, `rule list`; the same with `terminal-program Tmux` | added; the first list shows `TMUX` under `attach_terminal_variables` (and the "built in already" warning on stderr); removed (the `Removed` line); the second list shows `(empty)`; the file no longer holds it |
| `Write_NoPolicy_Unchanged` [Unix] | a file without the four keys; `rule add key-word zz` | the written keys equal `DetectionRulesFile.Lists` (no new key appears) |
| `Markers_EqualB3c` | `TerminalMarkers` against a literal copy of B3c's marker list, written out in the test | equal, as sets of (kind, text) |

Break-it-once: drop `attach_ptrace_check` from the document's members -> `Write_KeepsPolicy` fails; keep B3c's
positional `new RulesContent(...)` in `Change`'s decide -> `Write_KeepsPolicy` fails; write the empty lists ->
`Write_NoPolicy_Unchanged` and `Write_EmptyListDropped` fail; accept an empty value -> the `A=` row fails; drop the
built-in-equal entries from `Variables` -> `EqualBuiltIn_RemoveAndList` fails (the remove's "isn't in" note); remove
one marker from `TerminalMarkers` -> `Markers_EqualB3c` fails; give `TerminalPolicy.Default` `Refuse` ->
`Policy_Absent` fails. (The split at the first `=` is pinned in Task 4 by `Added_ValueWithEquals`: `Variables` holds
the raw entries, and nothing splits them before the match; GLM r1 M-7.)

### Task 2: the commands

Files: `TswapCli/Commands/ExtractCommand.cs` (`Kinds`, `RuleUsage`, `HelpUsage`, `Rule` for `set`, `List`,
`WriteLists` made internal), `docs/commands.md` (the generated command block only, regenerated),
`DetectionRulesFile.cs` (`Change`'s edit over the three lists, `SetPtraceCheck`), `ExtractReportTemplates.cs` (the
usage copy, the new `A <kind> ...` texts, `A ptrace-check must be off, warn or refuse.`, the `extract rule set` sudo
text); tests `ExtractRuleCommandTests.cs` (new rows in `ExceptionRowList`, new tests; `Usage` changed, "Existing
tests" item 3).

Write the tests, run them and quote the failures, then write the code (D5).

**`ExceptionRowList` rows added** (input only; each passes `Refusal_IsExact_AndChangesNothing` and
`StderrTemplatesTests.ExceptionLines_EachProduced_NoneExtra` unchanged): `invalid-allow-terminal` (`add allow-terminal
xterm`), `invalid-terminal-variable` (`add terminal-variable 1X`), `invalid-terminal-program` (`add terminal-program
a/b`), `invalid-ptrace-check` (`set ptrace-check WARN`), `usage-set` (`set nope x`, the usage text), `set-requires`
(`set ptrace-check refuse`, not sudo, `NeedsUnprivileged`: `The 'extract rule set' command requires sudo.\nRun: sudo
tswap extract rule set ...`), `set-windows` (`WindowsRefusal`), `set-current-invalid` (`rule set` over a file `[]`: the
existing `Refusal` text).

| Test | Input | Expected |
|---|---|---|
| `NewKinds_AddedAndRemoved` [Unix] | each of the three kinds with `kitty`, `ALACRITTY_SOCKET`, `foot` (as `EachKind_AddedAndRemoved`) | the added and removed lines; the file holds the list after add and not after remove (the key absent once empty); mode 0644 |
| `ValueMarker_AddedAndRemoved` [Unix] | `add terminal-variable 'TERM_PROGRAM=WarpTerminal'`, then `add terminal-variable TERM_PROGRAM=warpterminal`, then `remove terminal-variable TERM_PROGRAM=WARPTERMINAL`; and `add terminal-variable 'A=b c'` | added; the "already" note; removed; the last refused with `A terminal-variable ` + `VariableRule` |
| `Program_CaseInsensitivePresence` [Unix] | `add terminal-program foot`, then `add terminal-program FOOT`, then `remove terminal-program Foot` | second: the "already" note; third: removed |
| `Set_EachValue` [Unix] | `set ptrace-check off`, `warn`, `refuse` in turn | the set line each; the file holds that value |
| `Set_Same` [Unix] | `set ptrace-check refuse` twice | second: the "already" note, the file's bytes unchanged |
| `Set_KeepsLists` [Unix] | a file with an attach entry and every list; `set ptrace-check off` | every other key unchanged |
| `List_ShowsPolicy` | a file with all four keys; and one without; and the rules location's platform macOS | the built-in terminals line on Linux only; the four lines (`warn (the default)` when absent); the existing `List_*` rows green unchanged |
| `List_PolicyEntrySafe` | not reachable with valid entries: `WriteLists` (internal) called with a content built in the test whose `Variables` hold an entry with LF | one line |
| `Usage_HelpHasSet` | `extract --help` | `HelpUsage` with `extract rule set ptrace-check <setting>`; `CommandReferenceIsCurrent` green |

Break-it-once: drop `allow-terminal` from `Kinds` -> `NewKinds_AddedAndRemoved` fails (usage); make `SetPtraceCheck`
write when equal -> `Set_Same` fails; rebuild the content without the lists in `SetPtraceCheck`'s decide ->
`Set_KeepsLists` fails; print the policy lines only when non-empty -> `List_ShowsPolicy` fails; print the built-in
terminals line on every platform -> `List_ShowsPolicy`'s macOS row fails.

### Task 3: the ptrace check and the new order

Files: `TswapCli/AttachRuleChecks.cs` (`PtraceScope`, `PtraceScopeValue`, `RealYamaReadForbidden`, the check,
`Checked`'s new members, the moved `CurrentRules()`), `TswapCli/Commands/ExtractAttachRule.cs` (`Checked.Rules`; the
warnings written after the entry checks), `TswapCli/CliHost.cs` (the Debug switch sets `PtraceScope`),
`ExtractReportTemplates.cs` (`PtraceRefusal` and `YamaAbsentRefusal` in `ExceptionLines`; a new
`ReportTemplates.AttachWarningLines` holding, **in this task, only** `PtraceWarning` and `YamaAbsentWarning`, written
out); tests `TswapTests/TestAssemblyGuards.cs` (new, the module initializer, **all of it under `#if DEBUG`**),
`TswapTests/Extract/AttachPolicyTests.cs` (new), `TswapTests/Extract/AttachWarningTemplatesTests.cs` (new: in this task
it produces the two ptrace warnings and matches the two lines; Task 4 adds the loop and the thirteen), B3c's
`AttachSeams` and `ExtractRuleCommandTests.Attach` (set `PtraceScope`, input only), `DebugSwitch_ReleaseHasNone`
(gains `RealYamaReadForbidden` in its list of names: a new input, its assertion unchanged), and B3c's `Order`
("Existing tests" item 4: **in this task** its steps gain the rules file and ptrace and its index moves; its `chains`
step **still expects `MultiplexerRefusal`**, which exists until Task 4; GLM r2 M5).

**The default reader's seam** (GLM r2 M7): the default `PtraceScope` reader checks `RealYamaReadForbidden` **first**
and only then calls `AttachRuleChecks.YamaFileRead` (`internal static Func<string, byte[]?>`, default the whole-file
read of D2, reset by `Scope()`) with `/proc/sys/kernel/yama/ptrace_scope`. Every test line that names
`RealYamaReadForbidden` is under `#if DEBUG`, as the field is.

Write the tests, run them and quote the failures, then write the code (D2, D6).

| Test | Seams | Expected |
|---|---|---|
| `Yama_Parse` | `PtraceScopeValue` over `30 0a`, `31 0a`, `32 0a`, `33 0a`, null, empty, `31`, `31 0d 0a`, `31 0a 31 0a`, `20 31 0a`, `2b 31 0a`, `2d 31 0a`, `30 31 0a`, `31 00`, `34 0a`, `39 0a`, 17 bytes of `31` | 0, 1, 2, 3, null, then 0 for every other row |
| `Ptrace_Table` | each of `off`, `warn`, `refuse` x `PtraceScope` giving `30 0a`, `31 0a`, `32 0a`, `33 0a`, null; every other check passing; `Check` called directly | D2's table, on `Check`'s result: `off` never asks the seam (a counting seam) and `Warnings` is empty; `warn` at 0 gives `Warnings` = [`PtraceWarning`], at null [`YamaAbsentWarning`]; `refuse` at 0 throws `PtraceRefusal`, at null `YamaAbsentRefusal`; 1-3 give empty `Warnings` |
| `Ptrace_Default` | no `attach_ptrace_check` key; no rules file at all; `PtraceScope` `30 0a` | `Warnings` = [`PtraceWarning`] each (the default is `warn`) |
| `Warnings_OnlyWhenStep1Passes` | `warn` at 0, and a chain with `TMUX` | tmux's refusal; no warning returned |
| `Warnings_BeforeVault` [Linux] | `warn` at 0, a good location, `FakeTerminal` cancelling (`AddFixture`) | `PtraceWarning` on stderr exactly once, before anything the vault's unlock writes and before the prompt |
| `Move_EntryRefusal_NoWarning` [Linux] | `warn` at 0; `rule move` whose old location has no entry | `NoOldEntry`'s text; no warning on stderr |
| `LoadWarnings_NotPrinted` [Linux] | a rules file with `["kitty", "kitty"]` allowed; `rule add attach-setting` cancelling | no "repeats" line on stderr (step 10 validates with a no-op `warn`) |
| `Order` (B3c's, changed) | each check made to fail in turn | D6's order: the rules file at 10, ptrace at 11, before the chains and the open flags |
| `RulesFile_Untrusted_NoDefault` | a group-writable rules file holding `attach_ptrace_check: off` and allowing `tmux`; `PtraceScope` `30 0a`, chain `TMUX` | the rules file's refusal; the `PtraceScope` and `Processes` seams never asked |
| `Scope_ThrowsOnRealRead` | `Scope()` then `PtraceScope()` | `InvalidOperationException` |
| `Default_ThrowsInTests` (under `#if DEBUG`) | outside any `Scope()`, the default `PtraceScope` reader called directly (the module initializer has run), with `YamaFileRead` replaced by a counting function (put back in `finally`) | `InvalidOperationException`; the counter 0 |
| `Move_UsesStep1Read` [Linux] | `rule move` with a counting rules file system | the operator file read once before the vault (the write's own read under the lock aside) |
| `Architecture_PresentFile` | a present rules file and a file system without open flags (`Faulty`'s `UnknownFlags`) | `ReadTrusted`'s open-flags refusal at step 10 (D6's consequence) |
| `ExceptionRowList` rows `ptrace-refuse`, `yama-absent-refuse` (input only) | `refuse`, `PtraceScope` `30 0a`; and null | `PtraceRefusal`; `YamaAbsentRefusal` |

Break-it-once: treat null as 1 -> `Ptrace_Table`'s null rows fail; read the seam under `off` -> `Ptrace_Table` fails
(the counter); return warnings when a later check refuses -> `Warnings_OnlyWhenStep1Passes` fails; read the rules
file after the chains -> `Order` fails; let a group-writable file give the default policy ->
`RulesFile_Untrusted_NoDefault` fails; drop the throwing reader from `Scope()` -> `Scope_ThrowsOnRealRead` fails;
skip the `RealYamaReadForbidden` check, or check it after the read -> `Default_ThrowsInTests` fails (the counter); call `CurrentRules()` again in `Run` ->
`Move_UsesStep1Read` fails; write the warnings twice (in `Check` and `Run`) -> `Warnings_BeforeVault` fails; write
them before the entry checks -> `Move_EntryRefusal_NoWarning` fails.

### Task 4: the chain check with the policy

Files: `TswapCli/AttachRuleChecks.cs` (the match classes, the walk's refusal and allowed names; `MultiplexerRefusal`
removed; reads `TerminalMarkers`), `ExtractReportTemplates.cs` (`ExceptionLines`: B3c's `MultiplexerRefusal` replaced by
the thirteen `TerminalRefusal` texts, written out, and the `VariableRefusal`/`ProgramRefusal` templates with `<x>`
holes); tests `AttachPolicyTests.cs`, `AttachWarningTemplatesTests.cs`, B3c's `AttachRuleChecksTests` ("Existing
tests" item 5), `ExceptionRowList`.

**`AttachWarningTemplatesTests.EachProduced_NoneExtra`** (GLM r1 I-2), runs everywhere: produces the two ptrace
warnings through `Check` (`warn` at `30 0a` and at null), then **loops over `TerminalMarkers`' thirteen names**: for
each, `AttachSeams` with only that name allowed and one of its markers on one ancestor (the first of its name-only
variables and value markers, in D3's table order, as an `environ` entry; for a name with neither, `dtach`, its first
`comm` prefix as the `comm`; GLM r2 M8), `Check`, and asserts that name's `AllowedWarning` is in `Warnings` exactly
once. Task 4 adds the thirteen `AllowedWarning` lines to `AttachWarningLines`; the set produced must then equal it
(fifteen lines), none extra, none missing. Task 4 also changes `Order`'s `chains` step to expect tmux's
`TerminalRefusal` ("Existing tests" item 4).

**`ExceptionRowList` rows added** (input only): one per D3 name (`terminal-<name>`, the chain holding one of that
name's markers, nothing allowed), `operator-variable`, `operator-variable-value` (`TERM_PROGRAM=WarpTerminal`) and
`operator-program`; B3c's `MultiplexerRefusal` row becomes its
marker's `TerminalRefusal` ("Existing tests" item 6).

Write the tests, run them and quote the failures, then write the code (D4).

| Test | Policy, chain | Expected |
|---|---|---|
| `Builtin_EachMarker_Named` | nothing allowed; one row per B3c marker (every row of B3c's `Chain_EachMarker`, B3c :715) | that marker's group's `TerminalRefusal`, exact |
| `Allowed_Warns` | allow `kitty`; `KITTY_WINDOW_ID=1` on one ancestor and `comm kitty` on another | passes; `Warnings` = [`AllowedWarning("kitty")`] (GLM r2 M2: `Check` writes nothing) |
| `Warnings_Order` | `warn` at `30 0a`, allow `kitty`, `KITTY_PID=1` on one ancestor | `Warnings` = [`PtraceWarning`, `AllowedWarning("kitty")`] |
| `Marked_Unchanged` | every row of `Builtin_EachMarker_Named` and `Chain_Clean`'s inputs, through `Marked` | true exactly where `Matches(facts, TerminalPolicy.Default)` holds a `Builtin` match |
| `Allowed_TwoNames` | allow `tmux` and `kitty`; `TMUX` then `KITTY_PID` up the chain | passes; tmux's warning, then kitty's |
| `Allowed_OtherRefuses` | allow `kitty`; `KITTY_PID` low in the chain, `TMUX` above it | tmux's refusal; no warning |
| `Allowed_OnlyItsGroup` | allow `neovim`; `VIM_TERMINAL` | vim's refusal |
| `Allowed_SessionChain` | allow `wezterm`; the marker only in the session chain (B3c's `Chain_SessionOnly` shape) | passes with the warning |
| `Added_Variable` | variables `FOOTERM_SOCKET`; entries `FOOTERM_SOCKET=x`, `FOOTERM_SOCKET=`, `FOOTERM_SOCKET` (no `=`); and `footerm_socket=x`, `FOOTERM_SOCKETX=1`, `XFOOTERM_SOCKET=1` | the first three `VariableRefusal`; the last three pass (case-sensitive, exact name) |
| `Added_Program` | programs `foot`; `comm` `foot`, `FOOT`, `footclient`; and `xfoot`, `fo` | the first three `ProgramRefusal`; the last two pass |
| `Added_ValueMarker` | variables `TERM_PROGRAM=WarpTerminal`; one row each: `TERM_PROGRAM=WarpTerminal`, `TERM_PROGRAM=warpterminal`, `TERM_PROGRAM=x` then `TERM_PROGRAM=WarpTerminal` (two entries); and `TERM_PROGRAM=WarpTerminal2`, `TERM_PROGRAM=Warp`, `TERM_PROGRAM=WarpTerminal ` (trailing space), `TERM_PROGRAM` (no `=`), `term_program=WarpTerminal`, `TERM_PROGRAM=Warp` + `c3 a9` + `Terminal` (C# escapes) | the first three `VariableRefusal` for `'TERM_PROGRAM=WarpTerminal'`; the rest pass |
| `Added_ValueWithEquals` | variables `X=a=b`; `X=a=b`, `X=A=B`; and `X=a`, `X=a=b=c` | the first two refuse; the last two pass |
| `Added_ValueEqualBuiltIn` | allow `vscode`, variables `TERM_PROGRAM=VSCode` (kept, with the load warning); `TERM_PROGRAM=vscode` | `VariableRefusal('TERM_PROGRAM=VSCode')`: the operator's entry isn't lifted |
| `Added_NotLiftedByAllow` | allow `tmux`, programs `tm`; `comm tmux` | `ProgramRefusal` for `tm` |
| `Added_EqualBuiltIn` | allow `tmux`, variables `TMUX` (kept, with the load warning); `TMUX=1`; and programs `Tmux`, `comm tmux` | `VariableRefusal('TMUX')`; `ProgramRefusal('Tmux')`: the operator's entries aren't lifted |
| `Alacritty_Unlisted` | nothing set; `ALACRITTY_SOCKET=/run/a`, `comm alacritty` | passes, no warning |
| `NoProcessBytesInText` | a `comm` of `tmux` followed by `1b 5b 33 31 6d` (C# escapes) and a `TMUX` value holding a stored secret's text | tmux's refusal, exactly the template: no byte of either |
| `Unreadable_StillRefuses` | allow every name; one ancestor's `Read` null | `ChainUnreadableRefusal` (B3c's) |

Break-it-once: let an allow entry lift operator markers -> `Added_NotLiftedByAllow` and `Added_EqualBuiltIn` fail;
stop the walk at the first allowed match -> `Allowed_OtherRefuses` fails (no refusal); match a value marker by prefix
-> `Added_ValueMarker`'s `WarpTerminal2` row fails; split a value marker at its last `=` -> `Added_ValueWithEquals`
fails; compare added variable names ignoring case -> `Added_Variable` fails; compare program prefixes with case ->
`Added_Program`'s `FOOT` row fails; print the process's `comm` instead of the list's name -> `NoProcessBytesInText`
fails; record an allowed name twice -> `Allowed_Warns` fails; skip one name in the drift loop's
`AttachWarningLines` -> `EachProduced_NoneExtra` fails (extra); map `KONSOLE_VERSION` to `kitty` in `TerminalMarkers`
-> `Builtin_EachMarker_Named` fails; record allowed names in a set without order -> `Allowed_TwoNames` fails when
the order flips; lift every built-in when any name is allowed -> `Allowed_OnlyItsGroup` fails; let an allow entry lift
a value marker equal to a built-in -> `Added_ValueEqualBuiltIn` fails; add `ALACRITTY_SOCKET` to the built-ins ->
`Alacritty_Unlisted` fails; skip an unreadable process when every name is allowed -> `Unreadable_StillRefuses` fails;
put the allowed warnings before the ptrace one -> `Warnings_Order` fails; have `Marked` consult operator entries ->
`Marked_Unchanged` fails.

### Task 5: docs (last)

Files: `docs/commands.md` (the "operator's rules" paragraph, `:1407-1415`, and B3c's `rule add|move attach-setting`
section: the four keys and the three kinds and `rule set`, with D1's rules; the refusal and how to unlock; the warning;
the platforms), `docs/security-model.md` (`:535-546`, and B3c's operator's-terminal section: the policy is root's and
read through the trusted read; what `warn` and `off` give up), `AGENTS.md` (`:127`, the sudo list: `extract rule
add|remove|set`), `docs/design/2026-12-171-bootstrap-design.md` (a note at the precedence bullet, `:1378-1381`: "No
file removes a built-in rule" holds for key words, prefixes and exclusions; for `rule add|move attach-setting`'s
terminal markers, the owner's 2026-12-09 decision lets an `attach_allow_terminals` entry lift one, see
`docs/briefs/b3d-attach-policy.md`; and the "Rule files" table row, `:1295`, gains the four keys and `rule set`),
`TswapTests/Docs/us-spellings-allowed.txt` if needed. They state:

- the four keys, their values, defaults and validation, with the example of D1, and that the commands are the
  supported way to change them (a hand edit is validated on every load; a bad one stops every `extract` with exit 1);
- **ptrace**: what 0 means (any program running as the user can attach to the terminal emulator or shell and type into
  it, so the chain and terminal checks prove nothing, B3c's condition 1), the fix (`sudo sysctl -w
  kernel.yama.ptrace_scope=1` and a `/etc/sysctl.d/` file sorting after Fedora's `10-default-yama-scope.conf`), the
  three settings and the default `warn`; that a missing Yama file counts as 0 and its text says to enable the Yama
  module (`/sys/kernel/security/lsm`); that SELinux's `deny_ptrace` and other
  restrictions aren't seen (set `off` if you rely on one); B3c's owner question 1 is now answered by the setting;
- **the terminal list**: the thirteen names and their markers (D3's table), that each refuses by default with the
  command that allows it, that an allowed terminal warns on each run, that operator variables (a name, or
  `NAME=value` matched exactly, the value ignoring ASCII case) and programs refuse and are never lifted by an allow
  entry, and that allowing a terminal means accepting that other programs can type into it
  (B3c's "The guarantee, exactly" then doesn't hold for runs in it);
- **value markers match one value only** (MiMo r1 F6): `TERM_PROGRAM=WarpTerminal` doesn't match a value with a
  version, pid or socket suffix; where the value varies, add the name alone (as for `ALACRITTY_SOCKET`);
- **operator markers inherit B3c's scrubbed-launcher residual** (GLM r1 M-14): a terminal started by a launcher or
  wrapper that removed its variables (`env -u`) shows none of them, whoever listed them;
- an entry equal to a built-in one is kept and is never lifted by an allow entry (D1, D4); an empty list in the file
  reads as absent and is dropped at the next write;
- **the entries are public** (GLM r2 note 13, MiMo r2 F3): like every rule, an allow, variable or program entry, and
  a `NAME=value` value above all, sits in argv, the shell history and the world-readable rules file; never use a
  secret's value as a marker (the help sentence, design `:1357-1358`, extended to the three kinds);
- **raising the scope** acts on new attaches only: a tracer attached at 0 stays attached (D2);
- **Alacritty**, a known limit: unlisted; `alacritty msg` can change its live configuration, key bindings included;
  recommend `ipc_socket = false` under `[general]` in `alacritty.toml`, or foot or xterm; an operator may add
  `ALACRITTY_SOCKET` with `sudo tswap extract rule add terminal-variable ALACRITTY_SOCKET`;
- the platforms (D7) and that a tswap built before this change refuses a rules file holding the new keys (exit 1 on
  every `extract`), accepted as a loud, fail-closed failure (D1).

B3c's docs text that says the list is fixed, that `rule add` doesn't refuse at `ptrace_scope` 0, or names
`MultiplexerRefusal`'s one text, is replaced, not kept beside. The test: the existing doc-link, command-reference and
spelling tests pass.

## Existing tests

**Owner-sanctioned 2026-12-09** (on #171): each of these changes because the owner's 2026-12-09 decision changes the
behaviour it pins; none is a loosening. The commit that makes each change names it as "owner-sanctioned 2026-12-09".

On `origin/main`:

1. `DetectionRulesFileTests.ValidationRows` row `unknown` (`:52`) and
   `RulesFile_AHostilePropertyName_IsNeverPrinted` (`:353`): the expected unknown-key text gains the four keys (D1).
   Task 1.
2. (None else on main: `EachKind_AddedAndRemoved` (`:333`) holds unchanged because `Lists` stays the five and absent
   keys aren't written; the `List_*` rows use `Assert.Contains` over blocks B3d only appends to; `StderrTemplatesTests`'
   assertions are unchanged, only the template data they compare with; `CommandReferenceIsCurrent` compares with the
   regenerated block, D5.)
3. `ExtractRuleCommandTests.Usage` (`:173-175`, as B3c leaves it): the rule usage gains the three kinds and `rule set`
   (D5). Task 2.

From B3c, after it merges (names from B3c's brief; their line numbers as merged):

4. `AttachRuleChecksTests.Order` (`AttachRuleChecksTests.cs:139-181` at 94535a7): its steps gain the rules file at
   10 and ptrace at 11 before `chains`, and its "process table not read before the chains" index (`i < 7`) moves with
   the inserted steps (D6): Task 3. Its `chains` step then expects tmux's `TerminalRefusal`: Task 4.
5. `AttachRuleChecksTests.Chain_EachMarker`, `Chain_SessionOnly` and `Chain_UsePty_Overlap` (`:326-351` at 94535a7): the
   expected `MultiplexerRefusal` becomes the matched name's `TerminalRefusal` (D4). Task 4. (`Builtin_EachMarker_Named`
   is the new, per-name form; B3c's rows may be rewritten to call it, keeping every input row.)
6. `ExtractRuleCommandTests.ExceptionRowList`'s B3c row `attach-multiplexer` (`:293-294` at 94535a7, `TMUX=x`): its
   template becomes tmux's `TerminalRefusal`. Task 4.

**Input only** (no assertion changes): B3c's two passing set-ups, `AttachSeams` (`AttachRuleChecksTests.cs:64-106` at
94535a7, used by `AttachRuleChecksTests`, `AddFixture` and the move harness) and `ExtractRuleCommandTests.Attach`
(`:330-345`), set `PtraceScope` to `31 0a` beside `LegacyTiocsti`, since `Scope()` and the module initializer now make
the real read throw (D2); `DebugSwitch_ReleaseHasNone`'s list of Debug-only names gains `RealYamaReadForbidden`; the
rows added to `ValidationRows`, `ExceptionRowList` and B3c's test files (new tests only). The new rows
`Added_EqualBuiltIn` and `Added_ValueEqualBuiltIn` expect a refusal (controller ruling on GLM r1 I-1); they are new,
not changed. Any other assertion that would change is a stop and report.

## File ownership

| File | B3d |
|---|---|
| `TswapCore/Extract/TerminalPolicy.cs`, `TerminalMarkers.cs` | new |
| `TswapCore/Extract/DetectionRulesFile.cs`, `DetectionRulesJson.cs` | edits (D1, D5) |
| `TswapCli/AttachRuleChecks.cs`, `Commands/ExtractAttachRule.cs`, `Commands/ExtractCommand.cs`, `ExtractReportTemplates.cs`, `CliHost.cs` (the Debug switch's `PtraceScope` only) | edits |
| `docs/commands.md`, `docs/security-model.md`, `AGENTS.md`, `docs/design/2026-12-171-bootstrap-design.md` (the note and the row only) | Task 5 |
| `TswapTests/...` | the new files above; the changes under "Existing tests" |

## Out of scope

- Making B3c's other checks configurable (`legacy_tiocsti`, the foreground, the paste and byte rules, R5, sudo): they
  stay fixed.
- Prefix or pattern matching of a value marker's value (D1: exact only).
- Detecting what B3c lists as undetectable (B3c Task 6), and listing Alacritty.
- macOS and Windows: no effect there (D7).

## Checks for the controller

Manual, after the build, on the spare test machine (Linux 6.17 or later, real sudo, never the owner's keys):

1. `sysctl kernel.yama.ptrace_scope=0`: `rule add attach-setting` warns and prompts; after `sudo tswap extract rule set
   ptrace-check refuse` it refuses with the fix; after `off` it prompts with no warning; at 1 none of the three prints
   anything.
2. Inside kitty: the kitty refusal, with the command; `sudo tswap extract rule add allow-terminal kitty`; then the
   warning and the prompt; inside tmux in kitty: tmux's refusal.
3. `sudo tswap extract rule add terminal-variable ALACRITTY_SOCKET`, then `rule add attach-setting` in Alacritty: the
   variable refusal. In WezTerm with `WEZTERM_PANE` scrubbed but `TERM_PROGRAM=WezTerm` set, after `sudo tswap extract
   rule add terminal-variable TERM_PROGRAM=WezTerm`: the variable refusal.
4. `rule list` shows the built-in terminals line and the four policy lines.
5. A hand edit with `"attach_ptrace_check": "Refuse"`: every `extract` run and `rule list` say the file isn't valid
   (exit 1 for the run).

## Questions for the owner

None open. Answered 2026-12-09 (owner and controller, on #171): the assertion changes are sanctioned ("Existing
tests"); operators can add `NAME=value` markers (D1, D4); an older tswap's exit 1 on the new keys is accepted (D1); the
design conflict is resolved by the owner's decision, for terminal markers only, and Task 5 notes it in the design.

## Amendment history

- 2026-12-09: first draft, from the owner's decision on #171.
- 2026-12-09, owner and controller answers (on #171). Applied: the "Existing tests" changes are owner-sanctioned
  2026-12-09; value markers `NAME=value` added (D1's syntax, validation and parser-first split at the first `=`, exact
  value match ignoring ASCII case, D4's byte comparison, D5's add and remove, rows in Tasks 1, 2 and 4, controller
  check 3); the older-tswap exit 1 stated as accepted (controller ruling, D1, Task 5); Task 5 adds a note to the
  design's "No file removes a built-in rule" and its rules-file row. A `\u0046OO` test escape the file tool had decoded
  was put back.
- 2026-12-09, round 1 (GLM `b3d-brief-r1-glm.md`, not ready, 4 Important and 14 Minor; MiMo `b3d-brief-r1-mimo.md`,
  ready, 6 Minor; controller rulings). Citations re-checked against B3c as built (PR #546 at 94535a7). Applied:
  - GLM I-1 (ruling, fail-closed): an operator entry equal to a built-in is kept, with the warning only, and is never
    lifted by an allow entry (D1, D4); `Added_EqualBuiltIn` and `Added_ValueEqualBuiltIn` expect the refusal; new rows
    `EqualBuiltIn_RemoveAndList`; `Policy_Warnings` corrected (also GLM M-1).
  - GLM I-2 (ruling): the warning drift test loops over `TerminalMarkers`, one allowed name at a time (Task 4).
  - GLM I-3 (ruling): B3c's `Change` decide (positional `new RulesContent`) and `ChangeCore`'s document named as
    required changes (D1); `Write_KeepsPolicy_AttachAdd` and `_AttachMove` through B3c's harnesses.
  - GLM I-4 (ruling): a "Platforms (the tests)" section; [Linux] marks on the command-level rows; `Ptrace_Table` and
    the policy rows inspect the `Warnings` `Check` returns, not stderr.
  - GLM M-6 (ruling): a missing Yama file gets its own texts (`YamaAbsentWarning`, `YamaAbsentRefusal`) with the right
    remedy; `PtraceScopeValue` returns null for it (D2).
  - GLM M-9 (ruling): besides `Scope()`, a Debug-only `RealYamaReadForbidden`, set by a test-assembly module
    initializer, makes the default reader throw in every in-process test (D2, `Default_ThrowsInTests`).
  - GLM minors: M-2 warnings written after the move entry checks, load warnings not printed (D6); M-3 `HelpUsage` gains
    `rule set` and the command block is regenerated (D5); M-4 the architecture consequence (D6); M-5 the built-in
    terminals line on Linux only; M-7 the split pinned by `Added_ValueWithEquals`; M-8 break-it-once added for the
    named tests; M-10 `WriteLists` internal; M-11 typed text in the lines; M-12 `'<name>'` quoting; M-13 `:447`; M-14
    the scrubbed-launcher residual in the docs.
  - MiMo: F1 as GLM M-3; F2 no pinned template change for "built in already" (`TemplateForm` normalises the key); F3
    empty lists dropped, stated and pinned (`Write_EmptyListDropped`); F4 B3d's refusals end "Nothing was recorded.";
    F5 as GLM M-2; F6 value markers match one value, in the docs; notes: a `"nope"` row, the platform line, B3c's code
    wins on walk precedence (D4).
  - D3 and D4 follow B3c as built: `Marked` looks at the `comm` before the `environ` entries; the as-built `comm` facts
    (tmux, screen, Emacs, Debian Vim, zellij) are recorded; the grouping is a partition of B3c's three marker arrays.
  - Two test escapes the file tool had decoded (`\u0041`, `\u0046`) were put back byte-exactly.
  - Rejected: none.
- 2026-12-09, round 2 (GLM `b3d-brief-r2-glm.md`, 1 Important and 12 Minor; MiMo `b3d-brief-r2-mimo.md`, ready,
  3 Minor; controller rulings). Applied:
  - GLM I1 (ruling, second option): `Marked(ProcessFacts) -> bool` stays unchanged over the built-ins; the new
    `Matches(ProcessFacts, TerminalPolicy)` gives the matches and `Walk` calls it; `RealTable_OwnChild` is unchanged
    and needs no sanction; checked at 753cf49 that `Walk` and that test are `Marked`'s only callers; row
    `Marked_Unchanged`.
  - GLM minors: M2 `Allowed_Warns` inspects `Warnings`; M3 and MiMo F1 the stray `Warnings_PrintedOnce` removed; M4 the
    split clause dropped from `Policy_GoodBoundaries`; M5 the Task 3 / Task 4 split stated (`Order`'s `chains` step and
    the thirteen warning lines move in Task 4); M6 built-in prefixes before the operator's within the `comm`; M7 the
    default reader checks the flag before `YamaFileRead`, a seam `Default_ThrowsInTests` counts, and the test code is
    under `#if DEBUG`; M8 the drift loop's marker choice; M9 the `rule list` sentence; M10 the `ZELLIJ_SOCKET_DIR` fact
    restored to B3c's; M11 break-it-once for the six rows and row `Warnings_Order`; M12 Yama decides at attach time;
    note 13 the entries are public (Task 5).
  - MiMo: F2 `Validate`'s call gains the initialiser; F3 as GLM note 13.
  - Header: the base is `main` after PR #546 merges.
  - Rejected: none.
  - **Frozen after this entry** (controller, 2026-12-09): anything left goes to code review.
- 2026-12-29, corrections after the code review of PR #550 (#551); the text above stays as it was frozen:
  - D1, "exit 1, on every `extract` run and every `rule` command": not `rule list`, which prints `(invalid: ...)` and
    exits 0.
  - `Set_KeepsLists` sets `refuse`, not the row's `off`: `PolicyFile.Json` already holds `off`, so setting it again takes
    the no-write path and proves nothing about the other keys.
  - D2, `PtraceScopeValue`: a file that holds none of Yama's four values (a longer one included) still counts as 0, but
    with its own texts (`YamaUnknownWarning`, `YamaUnknownRefusal`), not those for 0 or for a kernel without Yama.
