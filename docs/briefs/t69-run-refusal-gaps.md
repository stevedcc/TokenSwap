# Brief T69: two gaps in `tswap run`'s refusals (ssh after `--`, valued wrapper options)

This body is authoritative; the amendment history at the end is a record only.

**Confidential until advisory GHSA-3qjj-r586-r785 is published.** Local branch `fix/t69` only, never pushed. Keep the
details in this file and in the code. Leave them out of any public file, commit message, issue, PR or release note
until the owner publishes the advisory (see Docs).

Found by brief T68a's implementer (its "Proposed issue"). Owner-approved as a private security fix, 2026-12-02.

**Base and order.** Branch `fix/t69` starts at `main` 4d5e7a0; every `Validation.cs` citation is at 4d5e7a0. Brief
T68a (PR #478, unmerged) edits the same file and reads `WrapperValued`. If T68a has merged when you start, merge
`origin/main` into `fix/t69` (a merge, never a rebase; stop and report on a conflict), find each place by its member
name, and apply "Interaction with T68a" below. Otherwise build on 4d5e7a0 and leave that section to whichever of the
two merges second.

Read AGENTS.md and CLAUDE.md first, then `TswapCore/Validation.cs`:
- `ProgramPositions` `:271-297`, `WrappedCommand` `:307-329`;
- `Wrappers` `:545-556`, `SshValued` `:563`;
- `BashLauncherWalk` `:997-1054`, `TasksetOptionsUnclean` `:1072-1077`, `WrapperValued` `:1081-1103`,
  `WrapperLeadingPositional` `:1107-1111`, `CheckWrapper` `:1128-1220`;
- `ShellWhenNoCommand` `:1434-1435`, `TrustedWrappers` `:1437-1441`, `FlockRunsShell` `:1445-1464`, `ShortCluster`
  `:1468-1481`, `OwnOptions` `:1484-1497`, `CheckSsh` `:1706-1732`.

Then `TswapCli/Commands/RunCommand.cs:85-97` and `:265-286`, where `run` checks before and after substitution.
Tests: `TswapTests/InlineCodeBlockTests.cs` (`InlineCodeOrBlockedProgram_IsRefused` `:210-213`, the allowed theory
`:300-307`), `TasksetWalkTests.cs`, `BashLauncherRefusalTests.cs`, `WslgWalkTests.cs`.

**How to work.**
- One commit per task, test first, with a break-it-once check per key test. Until publication a commit message names
  only the task number, the member changed (`CheckSsh`, `WrapperValued`, …) and the row IDs (`S1`, `W13`), as in "run:
  refuse two argument shapes (T69 task N; CheckSsh; S1, S2)": never a test name, an argument shape or a line number.
  Put the break-it-once evidence (which line you changed, which test failed) in the report instead.
- Run `./runtests.sh --unit` after each task, and the full `./runtests.sh` at the end.
- No hardware suites, `ykman`, `sudo`, real YubiKeys or `~/.config/tswap`. Commits end with
  `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Use explicit-path commits. No push, no rebase.
- **No existing test's assertion or input changes.** Every row of `InlineCodeBlockTests`, `TasksetWalkTests`,
  `BashLauncherRefusalTests` and `WslgWalkTests` keeps its outcome. If one doesn't, stop and list it.
- No message contains a secret value.
- Stop and report when the brief can't be built as written.

## Scope

Two classes in `run`'s check (`Validation.GetBlockedInvocation`), designed from each program's own parser and failing
closed:
1. `ssh`'s destination and remote command when the options end with `--` (Task 1).
2. The options of `run`'s trusted wrappers (`TrustedWrappers`: `sudo`, `doas`, `timeout`, `nice`, `nohup`, `setsid`,
   `time`, `stdbuf`, `ionice`, `flock`, `chroot`, `taskset`, `chrt`) (Task 2). After this brief, every option word a
   trusted wrapper's own parser accepts before its command is modelled with its real arity, and any other option word
   is refused. Then `run`'s walk lands on the command the wrapper really runs. `taskset` is already closed this way
   (T64 C-F1, `TasksetOptionsUnclean`) and is unchanged.

A hole inside these two classes is a defect of this brief. The untrusted wrappers in `WrapperValued` (`strace`,
`ltrace`, `nsenter`, `runuser`, `npx`, `systemd-run`) and `wsl`/`wslg` are out of scope; see Out of scope. `env` isn't
a wrapper in `run`: it is in `BlockedCommands` (`:79`), so `run` refuses it outright.

## File ownership

| File | What this brief changes |
|---|---|
| `TswapCore/Validation.cs` | `CheckSsh`; `WrapperValued` (new entries, one removed); a new private `WrapperFlags`; a new private helper `TakesNextWord`; `WrappedCommand`, `CheckWrapper`, `OwnOptions` and `FlockRunsShell` read it; chrt's and flock's leading-positional rules; a new refusal in `CheckWrapper` |
| `TswapTests/RunWrapperOptionsTests.cs` (new) | Task 2's rows |
| `TswapTests/InlineCodeBlockTests.cs` | Task 1's rows, added to the existing theories (no existing row changes) |
| `docs/release-notes/` | nothing: T69 commits no release-note text. The line is given in the report and added in the release PR (Docs) |

## Task 1: ssh after `--`

**What is wrong.** `CheckSsh` (`:1706-1732`) skips `--` while it looks for the destination, then reads options again.
OpenSSH reads it differently (openssh-portable 7eb0ba1cbe23, `ssh.c`):
- `getopt` stops at `--` (`:742-743`), and ssh records it: `if (optind > 1 && strcmp(av[optind - 1], "--") == 0)
  opt_terminated = 1;` (`:1115-1116`).
- The next word is the destination, whatever it looks like (`:1121-1155`).
- Only when the options weren't terminated does ssh parse options again after the destination (`:1156-1159`, `if (ac
  > 1 && !opt_terminated) … goto again`). After `--`, every word after the destination is the remote command.

So `tswap run ssh -- -p {{x}} host` runs the remote command `{{x}} host` on a destination named `-p`. `run` reads `-p`
as an option, `{{x}}` as its value and `host` as the destination, and lets it through. Whether ssh then accepts `-p` as
a host (its `ssh_valid_hostname`, `:1173`, is in `misc.c`) or a `Host` alias in ssh_config matches it is not something
the check may rely on.

**Design.** In `CheckSsh`, while no destination has been found, a word that is exactly `--` ends the options: the word
after it is the destination, whatever it starts with, and any word after the destination is refused with today's
remote-command reason (`:1732`). Before `--` nothing changes: clusters and valued letters are read as today. Because
`CheckSsh` refuses every word after the destination, it is already stricter than ssh's second option pass; that stays.
A `--` after the destination is already refused as a word after it.

Rows (`InlineCodeBlockTests`; refused rows join `InlineCodeOrBlockedProgram_IsRefused`, loading rows the allowed theory):

| Row | argv | Expected |
|---|---|---|
| S1 | `["ssh", "--", "-p", "{{x}}", "host"]` | refused (destination `-p`, remote command `{{x}} host`) |
| S2 | `["ssh", "-i", "key", "--", "-oProxyCommand=x", "echo {{x}}"]` | refused |
| S3 | `["ssh", "--", "host", "echo {{x}}"]` | refused (already, kept as a pin) |
| S4 | `["ssh", "--", "deploy@host"]` | allowed |
| S5 | `["ssh", "-p", "2222", "--", "host"]` | allowed |
| S6 | `["ssh", "-i", "{{x}}", "--", "host"]` | allowed (the existing `:244` shape with `--`) |

Break it once: skip `--` again (today's code). S1 and S2 must fail.

## Task 2: the options of `run`'s trusted wrappers

**What is wrong.** `WrappedCommand` (`:307-329`) and `CheckWrapper`'s loop (`:1189-1217`) skip every word starting
with `-`. They skip the next word only when the option is exactly in `WrapperValued`. For a trusted wrapper they then
take the first positional, after `WrapperLeadingPositional`'s operand, as the command, and check nothing after it
(`:1212-1213`). So a valued option `run` doesn't know shifts the walk by one word:
- `tswap run flock --start 0 /run/lock/x bash -c 'echo {{x}}'`: `run` takes `0` as the lock file and `/run/lock/x` as
  the command; flock runs `bash -c`.
- An abbreviated long option does the same, which GNU `getopt_long` accepts: `timeout --sig KILL 5 bash -c …`.
- So does a short cluster ending in a valued letter: `timeout -fk 5 10 bash -c …`, `sudo -nu root bash -c …`.
- chrt and flock also have operand rules that `WrapperLeadingPositional` misreads (below).

The owner's preference, adopted here: rather than only list the missing options, close the class as T68a's rule T
does for the broker. A trusted wrapper's option word that this check can't explain is refused.

### The parsers (each table checked against the source cited; record it in a comment above the entry)

| Wrapper | Source | Takes the next word (short; long) | No value (short; long) | Missing from `WrapperValued` today |
|---|---|---|---|---|
| `sudo` | sudo-project/sudo 62dc2ea160e9, `src/parse_args.c:110` (`"+Aa:BbC:c:D:Eeg:Hh::iKklNnPp:R:r:SsT:t:U:u:Vv"`), long options `:113-146`; `-h` is `h::`, and sudo itself takes the word after a bare `-h` as the host when it doesn't start with `-` and isn't `VAR=value` (`:268-277`, `:370-383`), else `-h` is help and nothing runs, so listing `-h` as value-taking only over-reads where sudo runs nothing; its `WrapperValued` comment cites these lines so no later change "fixes" it to attached-only | `a C c D g h p R r T t U u`; `--auth-type --close-from --login-class --chdir --group --host --prompt --chroot --role --command-timeout --type --user --other-user` | `A B b E e H i K k l N n P S s V v`; `--background --preserve-env --edit --set-home --login --remove-timestamp --list --preserve-groups --shell --validate --askpass --bell --help --reset-timestamp --no-update --non-interactive --stdin --version` | `-c`, `--login-class` |
| `doas` | openbsd/src 03d53ff4bb1b, `usr.bin/doas/doas.c:338` (`getopt(argc, argv, "a:C:Lnsu:")`, no long options) | `a C u` | `L n s` | none |
| `timeout` | coreutils 4a2b8aa5d3e3, `src/timeout.c:102-107`, `:599` (`"+fk:pqs:v"`) | `k s`; `--kill-after --signal` | `f p q v`; `--foreground --preserve-status --quiet --verbose --help --version` | none |
| `nice` | coreutils 4a2b8aa5d3e3, `src/nice.c:57-63` (long options), `:140` (`"+n:"`); a word `-N`, `--N` or `-+N` whose next character after the sign is a digit is the legacy adjustment, `:121`) | `n`; `--adjustment` | `--help --version` | none |
| `nohup` | coreutils 4a2b8aa5d3e3, `src/nohup.c:100` (`parse_gnu_standard_options_only`) | none | `--help --version` | none |
| `setsid` | util-linux 902c296f8095, `sys-utils/setsid.c:60-64`, `:73` (`"+Vhcfw"`) | none | `c f w V h`; `--ctty --fork --wait --version --help` | none |
| `time` | GNU time 1.9 (Fedora `time-1.9-28`, the binary's option string `+af:o:pqvV` and its `--help`) | `f o`; `--format --output-file` | `a p q v V`; `--append --portability --quiet --verbose --help --version` | `--output-file` (`--output`, already listed, is getopt_long's abbreviation of it; keep it) |
| `stdbuf` | coreutils 4a2b8aa5d3e3, `src/stdbuf.c:50-52`, `:323` (`"+i:o:e:"`) | `i o e`; `--input --output --error` | `--help --version` | none |
| `ionice` | util-linux 902c296f8095, `schedutils/ionice.c:141-148`, `:157` (`"+n:c:p:P:u:tVh"`) | `n c p P u`; `--classdata --class --pid --pgid --uid` | `t V h`; `--ignore --help --version` | `-P`, `-u`, `--pgid`, `--uid` |
| `flock` | util-linux 902c296f8095, `sys-utils/flock.c:237-253`, `:274` (`"+:sexnoFuw:E:hV?"`); v2.41 `:212-225`, `:245` has neither `--start`, `--length` nor `--fd` | `w E`; `--timeout --wait --conflict-exit-code --start --length --fd` | `s e x n o F u h V`; `--shared --exclusive --unlock --nonblocking --nb --close --no-fork --verbose --fcntl --help --version` (`-c`/`--command` stay `FlockRunsShell`'s) | `--start`, `--length`, `--fd` |
| `chroot` | coreutils 4a2b8aa5d3e3, `src/chroot.c:56-58`, `:246` (`"+"`, long only) | `--groups --userspec` | `--skip-chdir --help --version` | none |
| `chrt` | util-linux 902c296f8095, `schedutils/chrt.c:451-472`, `:480` (`"+abdD:efiphmoOP:T:rRU:X:GvV"`); v2.41 `:397-413`, `:421` | `D P T U X`; `--sched-deadline --sched-period --sched-runtime --clamp-min --clamp-max` | `a b d e f i p h m o O r R G v V`; `--all-tasks --batch --deadline --deadline-overrun --ext --fifo --idle --pid --help --max --other --rr --reset-on-fork --reclaim-grub --verbose --version` | `-P`, `-U`, `-X`, `--clamp-min`, `--clamp-max`; and `-s`, listed today, is not a chrt option in either version: remove it |
| `taskset` | unchanged (`TasksetOptionsUnclean`, T64) | | | |

### Design

1. **`WrapperValued`.** Add the entries in the last column. Remove chrt's `-s`: the existing refused row with chrt
   (`InlineCodeBlockTests.cs:155`) is still refused, now by step 5 as well as by its `python -c`.
2. **`WrapperFlags`** (new, private): the no-value column per wrapper, exactly as listed, one dictionary like
   `WrapperValued`. A comment above each entry cites its source.
3. **`TakesNextWord(program, word)`** (new, private): true when `word` is exactly in `WrapperValued[program]`, or is a
   short cluster (one `-`, then two or more letters) whose letters before the last are all no-value letters of
   `program` (in `WrapperFlags` as `-x`) and whose last letter is a value-taking short letter (`-nu`, `-fk`, `-Eu`).
   `WrappedCommand`, `CheckWrapper`'s loop, `OwnOptions` and `FlockRunsShell` call it wherever they now test
   `valued.Contains(arg)`. `FlockRunsShell`'s own copy of flock's valued options (`:1447`) is deleted.
4. **Operands.**
   - **chrt.** The priority is skipped only when it is all ASCII digits and another word follows. Otherwise there is
     no priority and that word is the command. That is util-linux master's rule (`chrt.c:611-621`): with `--other`,
     `--batch`, `--idle` or `--deadline` the priority may be left out, so `chrt -o bash -c …` runs `bash`. v2.41
     (`:497`) always reads a priority and fails on a non-number, so the rule only over-refuses there.
   - **flock.** When its options hold `--fd` (separate or `--fd=N`), flock has no lock-file operand
     (`flock.c:358-381`: `use_fd` makes `argv[optind]` the command). The first positional is then the command.
   - Both rules apply in `WrappedCommand`, in `CheckWrapper`'s loop and in `FlockRunsShell`.
5. **The closing rule** (in `CheckWrapper`, for a `TrustedWrappers` program other than taskset, after the shell-option
   refusal at `:1144-1150` so that its messages stay, before the loop). Scan the wrapper's option words as the loop
   scans them: every word starting with `-` before the command, with values skipped through `TakesNextWord` and
   sudo's `VAR=value` operands passed over. The first option word that none of the following explains is refused:
   - exactly `--`;
   - `TakesNextWord`;
   - exactly a `WrapperFlags` entry;
   - `--name=value` where `--name` is a value-taking long option of the wrapper, or sudo's `--preserve-env=…` (which
     the parser declares `optional_argument`);
   - a short cluster whose letters are all no-value letters, or no-value letters followed by one value-taking letter
     with its value attached after it (`-s9`, `-sKILL`, `-n5`, `-hhost`, `-oL`, and ionice's `-c2n0`, where `c` takes
     the value `2n0`, so the rest is not read as letters);
   - for nice, a legacy adjustment (`-10`, `--5`, `-+5`): a word matching `^-[-+]?[0-9]`, which is the source's test
     at `nice.c:123`, `s[0] == '-' && c_isdigit (s[1 + (s[1] == '-' || s[1] == '+')])`. It doesn't match `+5` or `5`.

   Anything else is unexplained: an abbreviated long option (getopt_long would accept `--sig`; this check doesn't
   resolve prefixes, fail closed), an option the parser doesn't have, or doas with any `--x` word. Reason:
   `'<wrapper>' has an option tswap doesn't know ('<word>'): it may take the next word as its value, so where its
   command starts can't be told. Spell the option as '<wrapper> --help' lists it, not abbreviated, or put the command
   in a script.` Here `<word>` is the word as typed, before substitution. After substitution `run` prints its generic
   message, which doesn't repeat the word (`RunCommand.cs:274-286`).
   A secret value that lands in a trusted wrapper's option region (`timeout {{x}} …` with a value starting with `-`)
   is then refused after substitution: an accepted over-refusal.

**Why refuse, not only list.** A list fixes today's options; the next util-linux option would open the same hole. The
closing rule is the broker's rule T applied to `run`. It doesn't break a documented use: no doc runs a trusted wrapper
with an option (`grep -rn "tswap run (sudo|doas|timeout|…) -" docs` finds none). Every existing test row's options are
modelled by the tables above: `sudo -E`, `-v`, `-l`, `-a`, `-s`, `-si`, `-Es`; `nice -n`; `stdbuf -o`; `time -f`;
`ionice -t`; `chrt -f`, and `-d -s …` (that row is refused; once `-s` is removed in step 1, the closing rule refuses
it, so don't add `-s` back to chrt's flags); `flock -c`, `-xc`; `doas -a`, `-s`; `chroot --userspec`; `taskset`. The taskset path
stays as it is (unclean options make every later word a program position), because `TasksetWalkTests` pins it.

### Rows (`RunWrapperOptionsTests`; `GetBlockedInvocation` not null for refused, null for allowed; refused rows also assert the `Program` in their column: the innermost refusing program, as `CheckWrapper`'s `Wrapped` keeps it)

Refused (each was allowed before this brief, traced; W13 to W15 pin the closing rule):

| Row | argv | `Program` | Why |
|---|---|---|---|
| W1 | `["flock", "--start", "0", "/run/lock/x", "bash", "-c", "echo {{x}}"]` | `bash` | `--start` takes `0`; bash is the command |
| W2 | `["flock", "--length", "10", "/run/lock/x", "bash", "-c", "echo {{x}}"]` | `bash` | as W1 |
| W3 | `["flock", "--fd=3", "sh", "-ec", "echo {{x}}"]` | `sh` | with `--fd` there is no lock file; sh is the command (`-ec`, not `-c`, so `FlockRunsShell` doesn't catch it today) |
| W4 | `["chrt", "-d", "-P", "1000000", "0", "bash", "-c", "echo {{x}}"]` | `bash` | `-P` takes a value |
| W5 | `["chrt", "-r", "-X", "512", "10", "bash", "-c", "echo {{x}}"]` | `bash` | `-X` takes a value |
| W6 | `["chrt", "-o", "bash", "-c", "echo {{x}}"]` | `bash` | no priority: bash is the command |
| W7 | `["sudo", "-c", "staff", "bash", "-c", "echo {{x}}"]` | `bash` | `-c` (BSD login class) takes a value |
| W8 | `["sudo", "-c", "staff", "-s", "echo {{x}}"]` | `sudo` | the shell option after a valued `-c` (`OwnOptions` now sees `-s`) |
| W9 | `["sudo", "--login-class", "staff", "bash", "-c", "echo {{x}}"]` | `bash` | as W7 |
| W10 | `["time", "--output-file", "/tmp/t", "bash", "-c", "echo {{x}}"]` | `bash` | `--output-file` takes a value |
| W11 | `["timeout", "-fk", "5", "10", "bash", "-c", "echo {{x}}"]` | `bash` | a cluster ending in a valued letter |
| W12 | `["sudo", "-nu", "root", "bash", "-c", "echo {{x}}"]` | `bash` | as W11 |
| W13 | `["timeout", "--sig", "KILL", "5", "./tool", "{{x}}"]` | `timeout` | an abbreviation: the closing rule |
| W14 | `["nice", "--niceness", "5", "./tool", "{{x}}"]` | `nice` | an option nice doesn't have: the closing rule |
| W15 | `["sudo", "nice", "--sig", "./tool", "{{x}}"]` | `nice` | the closing rule behind another wrapper (`Program` is `nice`; the reason starts `'sudo' runs 'nice'`) |
| W16 | `["sudo", "-nc", "staff", "-s", "echo {{x}}"]` | `sudo` | a cluster ending in valued `c`: `OwnOptions` must skip `staff` to see `-s` |

Allowed:

| Row | argv |
|---|---|
| WL1 | `["flock", "-n", "/run/lock/x", "./tool", "{{x}}"]` |
| WL2 | `["flock", "--start", "0", "/run/lock/x", "./tool", "{{x}}"]` |
| WL3 | `["flock", "--fd", "3", "./tool", "{{x}}"]` |
| WL4 | `["chrt", "-o", "./tool", "{{x}}"]` and `["chrt", "-f", "10", "./tool", "{{x}}"]` |
| WL5 | `["sudo", "-c", "staff", "./tool", "{{x}}"]`, `["sudo", "-nu", "deploy", "./tool", "{{x}}"]`, `["sudo", "--preserve-env=PATH", "./tool", "{{x}}"]` |
| WL6 | `["timeout", "-s", "KILL", "5", "./tool", "{{x}}"]`, `["timeout", "-sKILL", "5", "./tool", "{{x}}"]`, `["timeout", "--signal=KILL", "5", "./tool", "{{x}}"]`, `["timeout", "--preserve-status", "5", "./tool", "{{x}}"]` |
| WL7 | `["nice", "-n", "5", "./tool", "{{x}}"]`, `["nice", "-10", "./tool", "{{x}}"]`, `["nice", "--5", "./tool", "{{x}}"]` |
| WL8 | `["time", "-v", "./tool", "{{x}}"]`, `["time", "--output-file", "/tmp/t", "./tool", "{{x}}"]` |
| WL9 | `["setsid", "-w", "./tool", "{{x}}"]`, `["stdbuf", "-oL", "./tool", "{{x}}"]`, `["ionice", "-c2", "-n0", "./tool", "{{x}}"]`, `["doas", "-n", "./tool", "{{x}}"]`, `["chroot", "--skip-chdir", "/", "./tool", "{{x}}"]`, `["nohup", "./tool", "{{x}}"]` |

And every existing row of `InlineCodeBlockTests`, `TasksetWalkTests`, `BashLauncherRefusalTests` and `WslgWalkTests`
keeps its outcome (rule 5).

Break it once:
- Drop the new `WrapperValued` entries. The W rows stay refused (the closing rule then refuses the unknown options),
  so the evidence is the allowed rows: WL2, WL5's `-c` row and WL8's `--output-file` row must fail.
- `TakesNextWord` back to an exact match only, everywhere. WL5's `-nu` row must fail (the closing rule no longer
  explains `-nu`), and W11 and W12 stay refused.
- Drop chrt's digits-only priority rule: W6 must fail.
- Drop flock's `--fd` operand rule: W3 must fail.
- `OwnOptions` without `TakesNextWord` (the rest unchanged): W16 must fail.
- Drop the closing rule: W13, W14 and W15 must fail.
- The closing rule explaining any `--` word, prefixes included: W13 must fail.
- Drop nice's legacy form from the closing rule: WL7's `-10` and `--5` must then be refused (the allowed theory
  fails).

## Interaction with T68a (PR #478)

The broker's check runs `GetBlockedInvocation` first (`BrokerTemplatePolicy.cs:265`), so templates gain both refusals
at load. T68a's own members read `WrapperValued` directly or through `WrapperTakesValue` (`WrappedCommand`,
`WrapperOptionsExplained`, rule F's chroot clause), so the broker also gains the new valued entries. That is the
intended direction. T68a keeps its own, narrower `WrapperZeroArgFlags`, which leaves sudo's `-e -i -s -l -v` out on
purpose. This brief's list is named `WrapperFlags` so the two don't collide: don't merge them. T68a's rows, traced
against this brief's changes:
- R117 (`flock --start 0 /run/lock/deploy {cmd}`) and R118 (`chrt -f -P 100 99 {cmd}`) are still refused, now by
  T68a's rule A as well, since the walk lands on `{cmd}`. Same message, no change.
- R125, R126, R146 and R147 are still refused by T68a's rule T (its own flag list). No change.
- **R119** (`sudo -c default ./deploy.sh {a}`) changes: `-c` is now in `WrapperValued`, so T68a's
  `WrapperOptionsExplained` explains it, the command is `./deploy.sh`, and the template **loads**. That is correct
  behaviour, but it changes an existing assertion.
- **R70** (`sudo --chro {d} ./deploy.sh`) is now refused first by this brief's closing rule (an abbreviation), with
  its message instead of T68a's. An assertion change.

Whichever of T68a and T69 merges second turns R119 into a loading row and expects this brief's message for R70. That
needs the owner's sanction (question 1). If T68a's tests are on `main` when you build, add those two changes in this
brief's Task 2 commit, citing the sanction, and add broker-side rows: W1's and W7's shapes as templates
(`["/usr/bin/flock", "--start", "0", "/run/lock/x", "/bin/bash", "-c", "{code}"]` refused;
`["/usr/bin/sudo", "-c", "staff", "./deploy.sh", "{a}"]` loads).

## Docs

- **In the fix commits:** no doc text that describes either shape, and no release-note text.
- **Release order** (controller ruling, 2026-12-02):
  1. The fix PR is opened.
  2. CI runs.
  3. It merges, and the release is tagged the same day.
  4. The advisory is published right after the release exists, never before.
- **The release-note line** is added in the release PR, not by T69. Give it in the report: "run: two argument shapes
  that could run a command tswap didn't check are now refused (advisory GHSA-3qjj-r586-r785)."
- **After publication** (a follow-up commit the owner asks for; draft it in the report, don't commit it):
  - `docs/security-model.md`, the "Casual exfiltration via `run`" row: "A wrapper tswap trusts (`sudo`, `timeout`,
    `flock`, `chrt`, …) with an option tswap doesn't know, or spelt in a form it doesn't parse (an abbreviation), is
    refused, since where its command starts can't be told; after `ssh … --` the next word is the destination and
    anything after it a remote command."
  - `docs/commands.md`'s `run` section, beside its refusals: the same sentence. The release note in full, naming both
    shapes and the advisory.

## Out of scope

- The untrusted wrappers' valued lists (`strace`, `ltrace`, `nsenter`, `runuser`, `npx`, `systemd-run`).
  `CheckWrapper` (`:1214-1216`) and `BashLauncherWalk`'s rule 2 (`:1047-1049`) already check every later word after
  them. Only `ProgramPositions` (used by `GetFileTokenRefusal`) follows `WrappedCommand` for them, so a missing valued
  option there can move a `{{@file}}` check off the command. Name it in a follow-up issue, filed after publication.
- `wsl`/`wslg` (their own walks, T51 and T65).
- `taskset` (closed by T64; unchanged).
- Resolving getopt_long abbreviations to their option: refused instead (fail closed); a later brief may resolve unique
  prefixes against the tables above.

## Questions for the owner

1. Sanction the two T68a assertion changes (R119 becomes a loading row; R70 expects this brief's message), for
   whichever of T68a and T69 merges second.

## Report

Write it to `~/RiderProjects/tswap-wt/t69-report.md`, never into the repository. It contains:
- the commit shas;
- each test's first failure, quoted;
- each break-it-once mutation and the test that failed under it;
- the `./runtests.sh --unit` summary after each task, and the full `./runtests.sh` summary at the end;
- every existing row whose outcome changed (expected: none);
- the release-note line;
- the after-publication doc text;
- the follow-up issue text (untrusted wrappers in `ProgramPositions`).

## Amendment history

- **Round 1 (2026-12-02).** Written from T68a's proposed issue and the controller's brief. Every parser table was read
  from the cited source.

  Three more shapes in the same class came up while reading the sources:
  - chrt's optional priority (master `chrt.c:611`), W6;
  - flock's `--fd` has no lock-file operand, so `--fd=3` hides the command today, W3;
  - a short cluster ending in a value-taking letter (`sudo -nu`, `timeout -fk`), W11 and W12.

  Also found:
  - an unknown sudo `-c` hides a later `-s` from `OwnOptions`, W8;
  - chrt's `-s` entry is not a chrt option.
- **Round 2 (MiMo r1, 2026-12-02).** I-1: T69 commits no release-note text. The file-ownership row and the Docs
  section now agree. The release order is stated in Docs, and the release-note line is added in the release PR. M-1:
  nice's legacy test is spelt as the source's (`nice.c:123`), and the brief says which words it matches. M-2: chrt's
  `-d -s` row is refused by the closing rule, and `-s` is not to be added back. M-3: until publication, commit
  messages name only the task, the member and the row IDs, and the break-it-once evidence goes in the report.
- **Round 2 Minors (MiMo r1 M-4 to M-7, 2026-12-02).** Citations: the shell-option refusal `:1144-1150`, nice
  `:57-63` and `:140`, `CheckSsh`'s reason `:1732`. Each refused W row now names the `Program` it asserts. The
  `-c2n0` example is reworded. sudo's `-h` cites `parse_args.c:268-277` and `:370-383`.
