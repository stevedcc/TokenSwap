# Proposal: one policy for repeated flags and for flag values that start with `--`

A proposal, not a change: no code or test is touched here. It follows finding 20 of the refactoring survey of
December 2026 (flag parsing is written per command, and the commands disagree). Taken at `main` e3b454c, on Linux.
Every "today" cell comes from reading the parser; the cells marked *run* were also checked with a Debug build against
a throwaway vault, and the ones marked *test* are pinned by the named test.

## The rule

1. A flag given more than once is a usage error, unless the command's usage line marks it repeatable (`…`).
2. A flag that takes a value never takes a token starting with `--` as that value: that is a usage error too, as is a
   value flag with nothing after it.

**Wording and exit code.** What the stricter commands print today, unchanged: `UsageException` with the command's own
usage line, so stderr gets `❌ Error: Usage: <usage line>` after an empty line, stdout gets nothing and the exit code
is 1. It is raised while the arguments are read: before the sudo check, any prompt, any hardware call and any write
(`CliArgs.TakeFlag`, `SlotEnrol`'s `TakeOption` and `conflicts` already do exactly this). `broker` keeps its own two
lines, which it already prints with exit code 1: `<flag> given twice.` and `<flag> needs a value.`; `broker call`
keeps its `tswap broker call: …` line and exit code 125.

**What the rule leaves alone.**

- Repeatable flags, which stay repeatable and only get rule 2: `--field` (`add`, `create`, `ingest`, `rotate`),
  `--file` (`vault accept-rollback`), `--convert` (`extract`), `--env` (`run`; the same variable twice is already
  refused).
- A token starting with one `-`: still a value where it is one today (`-` for stdin in `slot approve` and
  `slot merge`, a secret named `-foo`). The commands that already refuse a single `-` (`field adopt --from`,
  `slot enrol --via` and `--remote-tswap`) keep doing so.
- Positional arguments, `--help`/`-h` (it wins wherever it is read today, repeated or not) and the pairs that exclude
  each other (`--password`/`--no-password`, `--with-touch`/`--no-touch`, the device flags): already usage errors.
- `--` as the end of options exists in `run` and `extract` only, and `--flag=value` in `run --env=NAME={{token}}`
  only. The rule adds neither anywhere else.

## What would change

49 rows: 9 under rule 1, 40 under rule 2 (17 that are accepted today, 23 that are already refused further on and
would only get a different message). They are 48 distinct command and flag pairs: `broker call --socket` is in both.

### Rule 1: a repeated flag

| Command | Flag | Kind | Today | Under the rule |
|---|---|---|---|---|
| (any) | `-v`, `--verbose` before the command | boolean | accepted any number of times, the two spellings mixed (*run*: `tswap -v -v --verbose names`, exit 0) | usage error, unless exempted: see [Exemptions and risks](#exemptions-and-risks) |
| `names` | `--json` | boolean | accepted (*run*, exit 0) | usage error |
| `burned` | `--json` | boolean | accepted (*run*, exit 0) | usage error |
| `check` | `--json` | boolean | accepted (*run*, exit 0) | usage error |
| `check` | `--plaintext` | boolean | accepted (*run*; *test* `CheckPlaintextCommandTests.TheFlag_MayComeAnywhere_AndRepeat`) | usage error |
| `tocomment` | `--dry-run` | boolean | accepted (*run*; *test* `ToCommentArgumentTests.DryRun_BeforeTheFileOrRepeated_RunsAsTodaysForm`) | usage error |
| `ingest` | `--rotate` | boolean | accepted (*run*: the secret was rotated, exit 0) | usage error |
| `import` | `--include-burned` | boolean | accepted (*run*: it went on to look for the file) | usage error |
| `broker call` | `--socket` | value | the second `--socket` is read as the template name, or as a `name=value` argument (*run*: `broker call t --socket /a --socket /b` ends `'--socket' is not name=value (or is given twice)`, exit 125; in the code `broker call --socket /a --socket` goes on to the call with a template named `--socket`, and the run did go on to connect) | `broker call`'s error line, exit 125, in every position |

### Rule 2, accepted today: the `--x` token becomes the value

| Command | Flag | Kind | Today | Under the rule |
|---|---|---|---|---|
| `add` | `--by` | value | stored as the label | usage error |
| `create` | `--by` | value | stored as the label (*run*: `create n2 --field url=… --by --fields`, exit 0) | usage error |
| `ingest` | `--by` | value | stored as the label | usage error |
| `rotate` | `--by` | value | stored as the label | usage error |
| `add` | `--field` | value, repeatable | `--a=b` sets a field named `--a`; a token without `=` is refused later | usage error |
| `create` | `--field` | value, repeatable | the same (*run*: `create n9 --field --a=b`, exit 0) | usage error |
| `ingest` | `--field` | value, repeatable | the same | usage error |
| `rotate` | `--field` | value, repeatable | the same | usage error |
| `field set` | `--by` | value | stored as the label (*run*: `field set db url=… --by --json` records "by --json") | usage error |
| `field unset` | `--by` | value | stored as the label (*run*, exit 0) | usage error |
| `broker forward` | `--socket` | value | used as the socket path (*run*: `--socket --listen` started forwarding to a socket named `--listen`) | `--socket needs a value.` |
| `broker call` | `--socket` | value | used as the socket path (code; the *run* `broker call --socket --x t` went on to connect instead of refusing) | `broker call`'s error line, exit 125 |
| `broker route add` | `--secret` | value | saved (*run*: `--secret --path --path /` wrote a route whose secret is `{{--path}}`) | `--secret needs a value.` |
| `broker route add` | `--user` | value | saved (*run*) | `--user needs a value.` |
| `broker route add` | `--header` | value | saved (*run*) | `--header needs a value.` |
| `broker route add` | `--path` | value | saved (*run*: path `--methods`) | `--path needs a value.` |
| `extract` | `--prefix` | value | used as the prefix (*run*: `extract --dry-run --prefix --json a.yaml` prints the text report and plans the name `json-password`) | usage error |

The four `add`, `create`, `ingest` and `rotate` rows of each flag are one parser (`ValueCommandFields.Take`), read
once and run for `create`.

### Rule 2, refused today by a later check: only the message changes

Exit code 1 before and after. Today's message is the later check's; under the rule it is the usage line (`broker`:
`<flag> needs a value.`).

| Command | Flag | Kind | Today (all *run*) | Under the rule |
|---|---|---|---|---|
| `add`, `create`, `ingest`, `rotate` (4 rows) | `--fields` | value | `--fields takes one JSON object or @FILE; …` | usage error |
| `agent start` | `--timeout` | value | `Usage: --timeout <seconds> or …` (the duration's own usage line) | the command's usage line |
| `agent serve` | `--timeout` | value | the same | the command's usage line |
| `broker unlock` | `--timeout` | value | the same | `broker`'s usage text |
| `broker forward` | `--listen` | value | `--listen must be 127.0.0.1:<port> or [::1]:<port> (got '--socket').` | `--listen needs a value.` |
| `broker route add` | `--upstream` | value | `upstream '--auth' is not an absolute URL.` | `--upstream needs a value.` |
| `broker route add` | `--auth` | value | `auth type must be bearer, basic or header (got '--secret').` | `--auth needs a value.` |
| `broker route add` | `--methods` | value | `method '--idle-timeout' is not allowed …` | `--methods needs a value.` |
| `broker route add` | `--idle-timeout` | value | `--idle-timeout must be a whole number of seconds.` | `--idle-timeout needs a value.` |
| `broker socket add` | `--uids` | value | `uid entry '--routes' must be a uid or a range 'N-M'.` | `--uids needs a value.` |
| `broker socket add` | `--routes` | value | `allows route '--templates', which is not defined.` | `--routes needs a value.` |
| `broker socket add` | `--templates` | value | `allows template '--routes', which is not defined.` | `--templates needs a value.` |
| `broker socket add` | `--socket-dir` | value | `socket_dir must be an absolute path.` | `--socket-dir needs a value.` |
| `broker socket add` | `--pid` | value | `--pid must be a process id (got '--with-label').` | `--pid needs a value.` |
| `broker socket add` | `--cgroup` | value | `… is not a valid cgroup path (it doesn't start with /)` | `--cgroup needs a value.` |
| `broker socket bind` | `--pid` | value | as `socket add` | `--pid needs a value.` |
| `broker socket bind` | `--cgroup` | value | as `socket add` | `--cgroup needs a value.` |
| `vault accept-rollback` | `--file` | value, repeatable | `--file takes a record's file name: 64 lower-case hex digits, …` | usage error |
| `extract` | `--convert` | value, repeatable | `--convert's value at position 1 isn't a suggestion ID …` | usage error |
| `run` | `--env` | value, repeatable | `'--env' needs NAME={{name}} after it: …` | unchanged text would do: it already says what is missing |

Leaving this third table alone is a fair reading of the rule (nothing here is accepted today). The cost is that the
shared helper then can't be used for these flags.

## Already complies

Read in the code; *run* or *test* where marked. "Both" means: repeated is a usage error, and a `--x` token is not
taken as the value.

- `conflicts`: `--json`, `--ack`, `--clear`, `--stamp`, `--by`: both (*run*; *test*
  `ConflictsCommandTests.Usage_Errors_ExitOne_TheUsageLine_NothingOpened_AlsoWithoutSudo`).
- `restore`: `--discarded`, `--stamp`: both (*run*; *test*
  `DiscardedScenarioTests.RestoreDiscarded_UsageErrors_GiveTheUsageLineAsItWas_NothingWritten`).
- `field show`: `--history`, `--json`: repeated is a usage error (*run*). `field adopt`: `--from` is positional in
  each group, and its value may not start with `-`.
- `add`, `create`, `ingest`, `rotate`: `--fields` and `--by` repeated (*run*; *test*
  `ValueCommandFieldsTests.Flag_TwiceOrWithoutArgument_Usage`). `field set`, `field unset`: `--by` repeated (*run*).
- `init`: `--yubikey`, `--fido2`, `--tpm`, `--secure-enclave`, `--with-touch`, `--no-touch`, `--password`,
  `--no-password`, `--no-recovery`, `--folder`, `--recovery-key-out`, `--serial`, `--vault-dir`: both (*run* for
  `--tpm`, `--folder`, `--recovery-key-out`; *test*
  `TpmInitCliTests.Init_HardwareFlagWithDuplicateOrUnknownArgument_IsAUsageError`). `--serial` takes digits only.
- `slot request`: `--tpm`, `--secure-enclave`, the touch and password flags, `--vault-dir`: both (*run*; *test*
  `SlotRequestHardwareTests.BadFlags_AreAUsageError_AndWriteNothing`). `slot accept`: `--receipt`, `--vault-dir`:
  both (*run*). `slot add`: the device, touch and password flags, `--serial`, `--recovery-key-stdin`: both.
  `slot approve`: `--staged`, `--expect`, `--recovery-key-stdin`: both. `slot merge`: the same and `--yes`: both
  (*run* for `--staged`). `slot enrol`: `--via`, `--vault-dir`, `--remote-tswap`, `--no-remote-sudo`, `--fresh`,
  `--batch`, `--tpm`, `--secure-enclave`, the touch and password flags: both (*run* for `--via`).
- `recover`: the device, touch and password flags, `--recovery-key-stdin`: repeated is a usage error (*run*).
- `migrate`: `--to-records`, `--vault-dir`: both, by exact forms (*run*; *test* `CommandArgumentErrorTests`, the
  `migrate` rows).
- `vault merge`: `--yes`, `--recovery-key-stdin`; `vault move`: `--yes` (*run*; *test* `VaultMoveTests.Move_Usage`);
  `vault restore-slots`: `--yes` (*test* `KeyringRollbackTests.RestoreSlots_UsageErrors_BeforeSudo`);
  `vault accept-rollback`: `--all` (*run*; *test* `AcceptRollbackTests.UsageErrors_TheUsageLine`).
- `slots`: `--ack` (*run*). `yubikey setup`: `--touch`, `--no-touch`, `--replace`, `--serial`: both (*run*).
  `agent start`, `agent serve`: `--timeout` repeated, and `agent serve`'s `--foreground` (*run*). `version`:
  `--version` repeated (*run*).
- `extract`: `--dry-run`, `--json`, `--prefix` repeated (*run*; *test* `ExtractCommandTests.UsageErrors`).
- `broker forward`, `route add`, `socket add`, `socket bind`: every flag repeated gives `<flag> given twice.`, exit
  code 1 (*run* for `--listen`, `--uids`, `--uid-only`); `broker unlock`: `--timeout`, by exact form.
- `run`: `--env` with nothing after it, and the same variable twice, are refused with their own lines (*run*).
- No flags at all: `get`, `list`, `delete`, `burn`, `totp`, `apply`, `redact`, `export`, `completion`,
  `installscript`, `prompt`, `prompt-hash`, `slot stage`, `vault reindex`, `extract rule …`, `broker serve`, `lock`,
  `status`, `check`, `route remove`, `socket remove`, `template add`, `template remove`, and plain `migrate`.

## Exemptions and risks

**Values that may begin with `--`.** No secret value, command line or number is at risk: a secret value never comes
as an argument (`add` prompts, `ingest` reads stdin), `run`'s command starts after its options, a burn reason is
positional, and no numeric flag accepts a negative number. What the rule does shut out:

- A field named `--a` through `--field --a=b` (field names may start with `-`). It can still be set with
  `--fields '{"--a":"b"}'` and with `field set NAME --a=b`. No exemption proposed.
- A `--by` label starting with `--`. `conflicts --ack … --by` already refuses one. No exemption proposed.
- A secret named `--x` as `broker route add --secret --x`. Such a name can exist (*run*: `create --x` makes it and
  `get --x` prints it), but `ingest`, `rotate`, `field`, `conflicts` and `restore` already refuse it as a name. No
  exemption proposed; whether names may start with `-` at all is a separate question.
- `broker route add --path`, which is a regular expression: one starting with `--` has to be written `(?:--x)`.
  `--user` and `--header` values starting with `--` could no longer be given; neither is plausible.
- Paths (`--socket`, `--socket-dir`, and those that already comply): write `./--x`.
- `extract --prefix`: a prefix starting with `--` is of no use. `extract --convert` with a location: whether any
  accepted location can start with `--` is **unconfirmed** (only `--json` was tried, and refused).

**The global `-v`/`--verbose`.** It has no usage line of its own, repeating it is harmless, and `SplitGlobalFlags`
also runs before start-up (`CommandRegistry.PrintsSecretValues`). Either exempt it, as `--help` is, or pick the
wording for it: that is the one decision this proposal leaves open. Exempting it brings the count to 48 rows (47 pairs).

**Scripts that repeat a flag.** They start to fail with exit code 1 instead of running: most likely a wrapper that
adds `--json` or `--dry-run` to a call that already has it. No command line in this repository's tracked files
(the tests aside) repeats one; scripts outside it can't be searched. It needs a line in the release notes. An agent
gets the usage line back, which names the form to use.

**Earlier rulings it reverses.** Brief T75 (#496) made `tocomment`'s `--dry-run` repeatable "as `--rotate`", and brief
B6 (D10) copied that for `check --plaintext`; the code comments in `ToCommentCommand`, `CheckCommand` and
`CliArgs.Consume` say so.

**Tests that pin today's lenient behaviour** and would have to change:

- `ToCommentArgumentTests.DryRun_BeforeTheFileOrRepeated_RunsAsTodaysForm`: its two repeated rows.
- `CheckPlaintextCommandTests.TheFlag_MayComeAnywhere_AndRepeat`: its repeated row.
- `SecretValueOutputTests.PrintsSecretValues_GetOrApply_IsTrue`: the row `--verbose -v apply f`, only if the global
  flag is not exempted.

No test was found that pins a `--x` token taken as a value (searched `TswapTests` for a value flag followed by a `--`
literal: only the `migrate` rows, which already expect the usage line). That is a search, not a proof.

**Out-of-bounds files.** `extract`'s `--prefix` and `--convert` are parsed in `TswapCli/Commands/ExtractCommand.cs`,
which another brief owns: those two rows are for its owner, and nothing under `TswapTests/Extract/` changes here.

## Suggested order of work

Each step changes behaviour, so each is a `Fix:` with its failing test first.

1. `CliArgs`: one value helper beside `TakeFlag`. `SlotEnrol.TakeOption` and `InitCommand.SplitValue` are already
   the same code and already follow both rules: move one there, delete the other. No behaviour changes.
2. The booleans: `names`, `burned`, `check`, `tocomment`, `ingest` and `import` use `TakeFlag`; `CliArgs.Consume`
   and `JsonFlag.Consume` then have no callers and go. The two tests above change.
3. `ValueCommandFields.Take` and `FieldCommand.SplitBy`: `--by`, `--field`, `--fields`.
4. `agent` (`ParseOptions`) and `vault accept-rollback`.
5. `broker`: its `ParseOptions`, then `call` and `unlock`.
6. The global flag, if it is not exempted.
7. `extract`, by its owner.
8. One paragraph in `docs/commands.md` stating the rule, and the release note.

## Seen during the sweep, not part of this rule

- `names`, `burned` and `list` ignore options they don't know (*run*: `names --bogus` and `burned --bogus`, exit 0);
  `get`, `add`, `delete`, `apply`, `redact`, `export` and plain `migrate` ignore extra arguments.
- `create --x` makes a secret named `--x` (above).
