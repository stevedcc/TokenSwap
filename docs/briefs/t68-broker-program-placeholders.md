# Brief T68a: a broker template can't let a caller choose the program or the code that runs (split from T67)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.3.3. No issue: found while writing T67 (owner ruling 2026-12-01: fix it in 0.3.3, no separate issue). Split
out of brief T67 (its Task 7, through T67's review round 4) by controller ruling, 2026-12-01, so that this one task stops
reopening T67. Split again after review round 9 (controller ruling 2026-12-02): this file is **T68a**; the
subcommands of tools with subcommands beyond `run`'s own exec words are brief **T68b**
(`docs/briefs/t68b-broker-subcommand-allowlist.md`, a draft allow-list design, reviewed after T68a is implemented).

**Base and order.** Branch `brief/t68` starts at `origin/main` a4ddda0; every citation is at a4ddda0. **Build this brief
only after brief T67's implementation has merged into `origin/main`**: it needs T67's Task 3 (the broker's
`BashLauncherRefusal` check, which this brief's `Check` relies on) and shares files with T67's Tasks 2 and 3 (below).
Before starting: `git fetch origin && git merge origin/main` into `brief/t68` (a merge, AGENTS.md; stop and report on a
conflict), then find each place by the member named, since T67 moves lines in `Validation.cs` (one line at `:947`),
`BrokerTemplatePolicy.cs` (a check after `:265-266`), `BrokerTemplateConfigTests.cs`, `docs/BROKER.md` (`:723`) and
`docs/broker-threat-model.md` (`:529-531`). If T67 hasn't merged, stop and report.

Read AGENTS.md and CLAUDE.md first, then: `docs/briefs/t67-follow-ups.md` on `origin/main` after the merge above (it is not at a4ddda0; Task 3, the broker check
this builds on); `TswapCore/Validation.cs` (`ProgramPositions` `:269-297` and `WrappedCommand` `:304-329`, `CodeRunners`
`:531-532`, `FindExecOptions` `:537-538`, `Wrappers` `:542-553`, `SshValued` `:560`, `GetBlockedInvocation`'s `AwkNames` branch
`:729-775`, `BashLauncherRefusal` (`:840-841`, its summary from `:825`) to `BashLauncherWalk` `:1057`, `WrapperValued` to `ExecSubcommands` `:1078-1117`,
`CheckWrapper` `:1125-1218`, `WalkWsl` `:1321-1376`, `TrustedWrappers` `:1436-1438`, `IsInterpreter` `:1496-1499`,
`CheckSsh` `:1703-1732`, `CheckInterpreter` `:1735-1790`, `ProgramName` `:1829-1836`);
`TswapCore/Broker/Templates/BrokerTemplatePolicy.cs:220-310` (`Validate`, `parts` `:282-301`);
`TswapCore/Broker/Templates/BrokerTemplateCalls.cs:375-390` (`allow_leading_dash` per call, `:383`); the tests
`BrokerTemplateConfigTests` (`Refused` `:72-76`, `:242-268`, `WslArg`), `BrokerTemplateCallTests.cs:30-45`, `:417`,
`BrokerSandboxTests.cs:570`; `docs/BROKER.md:690-770`; `docs/broker-threat-model.md:520-532` (the file's end at a4ddda0).

One commit for this brief's task, test first, a break-it-once check per key test (name in the commit message which line
you changed and which test failed), `./runtests.sh --unit` after the task, the full `./runtests.sh` at the end. No
hardware suites, `ykman`, `sudo`, real YubiKeys or `~/.config/tswap`. Commits end with
`Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`, explicit-path commits, no push or rebase; the only merge is
the one above. Stop and report when the brief can't be built as written. **No existing test's assertion changes**, and
no existing test input either: every template in the repository's tests and docs must still load (the rows L7, L13, L14
name the shapes; if any other existing template is refused, stop and list it). No message and no custom test failure
text contains a secret value.

**Test first:** for each test below, write the test, run it and quote the failure, then write the code. A test that pins
behaviour that already holds (the L rows) passes as soon as it is written; its break-it-once mutation is then the
evidence.

## Scope (convergence rule, controller ruling 2026-12-01)

T68a claims precise coverage of these classes only: the wrappers `run` already models (its `Wrappers`,
`TrustedWrappers`, `SubcommandTools`, `find -exec`, `taskset`, `wsl`/`wslg` walks); the interpreter, launcher and
package-manager families listed below (every name matched by family, "Name families"); and the option rules for
`ssh`, `rsync`, `sudo`, `chroot`, `doas` and `find`. For a subcommand tool that isn't a package manager the claim is
rule E's clauses only: the two slots after the tool, `run`'s own `ExecSubcommands` words anywhere after it, and the
option-word clauses. Any other subcommand of those tools that runs, installs or launches code or configuration from a
caller-chosen value (`flatpak spawn`, `oc observe`, `kubectl apply`, `docker image push`, …) is **brief T68b's**, not a
residual of this brief and not a defect of it. A hole inside a claimed class is a defect of this brief. A newly
named program outside those classes is a documented residual (BROKER.md's "review your templates" sentence), handled by
a follow-up issue, not a defect here.

## File ownership

| File | Also edited by | What this brief changes |
|---|---|---|
| `TswapCore/Validation.cs` | T67 Task 2 (`:947`, one call) | fourteen new `internal` members after `ProgramPositions` (`:297`; `KnownProgramNames` initialised lazily, see Design) and one new private list, `WrapperZeroArgFlags` (read only by `WrapperOptionsExplained`); `WrapperValued` and every other existing set untouched |
| `TswapCore/Broker/Templates/BrokerTemplatePolicy.cs` | T67 Task 3 (a check after `:265-266`) | in `BrokerTemplateValidator` (`:174`): a new check in `Validate` (`:226`) after the unused-argument check (`:303-304`), a private method `ProgramPlaceholderRefusal`, the private name lists of "Name families" (`InterpreterNames`, `AllAfterInterpreters`, `PackageManagers`, `ProgramRunners`), the family matcher, three private regexes, built once (QEMU, the dynamic loader, musl's `libc`) and the private option lists of rule F's rsync/sudo/doas option spellings and rule H's seven allowed options (chroot's valued options are read through `Validation.WrapperTakesValue`, not copied) |
| `TswapTests/BrokerTemplateConfigTests.cs` | T67 Task 3 (new rows) | new theories |
| `docs/BROKER.md` | T67 Task 3 (a bullet after `:723`) | `:722` and new bullets after T67's |
| `docs/broker-threat-model.md` | T67 Task 3 (a sentence at `:529-531`) | a sentence after T67's |

## What is wrong

`BrokerTemplateValidator.Validate` (`BrokerTemplatePolicy.cs:226`) refuses a placeholder in argv[0] (`BrokerTemplatePolicy.cs:238-239`) and checks the rest
of argv with the placeholders left as literal text (`:265`, and after T67 Task 3 the bash-launcher check), so
`["/usr/bin/timeout", "5", "{prog}"]`, `["/usr/bin/sudo", "./bin/{tool}"]` or `["/usr/bin/find", ".", "-exec", "{prog}",
";"]` load, and the caller picks the program that runs. Other words do the same: a value with `allow_leading_dash`
(checked per call, `BrokerTemplateCalls.cs:383`) can be an option that moves where a wrapper's command starts; in `wsl`'s
option region a value with a space is split by wsl.exe and the rest taken as its command line (T65); in a subcommand
tool's slot (`npm {sub} {x}`) a value such as `exec` makes a later word a program; an interpreter's script, module or
code position (`["/bin/bash", "{script}"]`, `python3 -m {mod}`, `perl -M {mod} x.pl`) picks the code (controller ruling
2026-12-01); and an option that runs code (`ssh -oProxyCommand={x}`, `awk --file={x}`, `npx --package={pkg}`,
`kubectl --kubeconfig={cfg}`) does it through its value.

## The walk that decides (parser-first)

The check reuses `run`'s walks and sets (`Validation.cs`). It adds only these lists of its own, all in
`BrokerTemplateValidator`: the name lists of "Name families" (below), the option values of rule F, and the seven `ssh`
options whose separate values are allowed (rule H). Option names and letters are matched as each tool matches them,
case-sensitively; program names ignore case and match by family.

| Form | How `run`'s walk finds the command | A placeholder there |
|---|---|---|
| argv[0] | itself | refused already (`BrokerTemplatePolicy.cs:238`) |
| trusted wrappers (`TrustedWrappers` `:1436-1438`: sudo, doas, timeout, nice, nohup, setsid, time, stdbuf, ionice, flock, chroot, taskset, chrt) | `WrappedCommand` (`:304-327`): options skipped, the `WrapperValued` options' values skipped (`:1078-1103`), a leading positional for timeout, flock, chroot, taskset, chrt (`:1107-1108`), `sudo VAR=value` skipped (`:319-320`) | at the command, or in a word that would stand at the command if the caller filled it whole (sudo's `VAR=value`): refused (rule A); a word whose option name the caller picks: refused (rule C); `sudo -D/--chdir/-R/--chroot`, `chroot`'s folder, `doas -C`: refused (rule F); a literal option `run`'s table for that wrapper doesn't know (a valued option `WrapperValued` lacks would move the command one word later: `flock --start 0 /run/lock/x {cmd}`, `chrt -f -P 100 99 {cmd}`): every placeholder after the wrapper refused (rule T); other option values (`sudo -u {user}`, `timeout -s {sig}`, `nice -n {n}`, `timeout {secs}`): allowed |
| other wrappers in `Wrappers` (`:542-553`), except the trusted ones, the subcommand tools and `wsl`/`wslg`: npx, pnpx, bunx, uvx, strace, ltrace, valgrind, xvfb-run, dbus-run-session, systemd-run, firejail, bwrap, unshare, nsenter, caffeinate, unbuffer, exec, runuser (`command` has its own row below) | options not known completely: `BashLauncherWalk` rule 2 checks every later word for a bash name (`:1043-1046`) | **every** placeholder word after it: refused (rule A: replaced whole by `bash.exe`, every such word is found by that scan, embedded or not: `npx --package={pkg} tool`, `systemd-run --property={p} ./x`) |
| subcommand tools (`SubcommandTools` `:1111-1114`) | an option before the subcommand: every later word (rule 3, `:1031-1033`); an `ExecSubcommands` word (`:1116-1117`: run, exec, x, dlx, shell, enter, debug, attach, start, create, compose) right after the tool: every word after it; another subcommand: no program; the walk reads only the word right after the tool (`:1031-1035`) | package managers (npm, pnpm, yarn, uv, poetry, pipenv, pdm, hatch, conda, pixi, bundle): every placeholder after the tool, refused (a package's install scripts are code). The others (docker, podman, nerdctl, kubectl, oc, lxc, incus, flatpak, snap, machinectl, toolbox, distrobox): refused in the first two words after the tool, in any word after a literal exec subcommand anywhere after the tool, in an option word (`--kubeconfig={cfg}`) and in the word after a literal option word (`-f {f}`, `--kubeconfig {cfg}`) (rule E); a dash-capable word after any of them (they are in `Wrappers`): rule C too |
| `find -exec`/`-execdir`/`-ok`/`-okdir` (`:537-538`) | the word after the option, up to `;` or `+` | refused (rule A); a dash-capable word anywhere in find's own expression, before, between or after `-exec` groups: refused (rule C, by the word's walk region, not the nearest program position); inside a group, a placeholder whose pattern can match `;` or `+` (it could end the group early and turn later literal words into find's expression): refused (rule C) |
| taskset with an option it wouldn't accept as written (`TasksetOptionsUnclean`) | every later word | refused (rule A) |
| `wsl` / `wslg` (`WalkWsl` `:1321-1376`) | after `-e`/`--exec`/`--` or `--shell-type none`; in shell mode the first bare word (a legacy `~` or GUID included) begins the command line, which `CheckWsl` refuses | at the command: refused (rule A); every placeholder in wsl's option region (an option's value, which wsl.exe splits at a space; a management operand, `--unregister {name}`, `--export {name} {file}`, `--terminate`, `--set-default`, `--set-version`, `--import`, `--mount`), and every placeholder after `wsl`/`wslg` when the walk finds no command (a management option ends it): refused (rule B) |
| `command` | `BashLauncherWalk` and `CheckWrapper` return null when `-v`/`-V` appears anywhere after it (`:1022-1024`, `:1133-1134`), before rule 2's scan | every placeholder after it is refused by rule G (`command` is in `ProgramRunners`); `command -v {name}`, which only looks a name up, is an accepted over-refusal |
| `ssh` (`CheckSsh` `:1703-1732`, `SshValued` `:560`) | option clusters until a valued letter (value attached or next); the first other word is the destination; any word after it is a remote command, refused already by `CheckSsh` | **every** placeholder word after `ssh`, except the destination (if no value of it can start with `-`) and a separate value word right after a literal `-l`, `-p`, `-i`, `-L`, `-R`, `-D` or `-W`: refused (rule H). So `-oProxyCommand={x}`, `-o ProxyCommand={x}`, `-o {opt}`, `-o{opt}`, `-F {cfg}`, `-J {jump}`, `-I {lib}`, `-p{port}` (attached) are all refused |
| `rsync` (in no `run` set; options parsed by popt: a short option's value is the rest of its cluster or, when the cluster ends with it, the next word, `-ae {x}`; long options matched exactly by popt (rsync's bundled `popt/popt.c`, `longOptionStrcmp`: equal length, then `strncmp`), so abbreviations are refused only as an accepted over-refusal) | not followed (a plain program to `run`) | the value of every `RsyncRefusedLong` option (a command, a configuration, a file or folder rsync reads or writes) in every spelling, a word after any short cluster holding `e`, `M`, `T` or `f`, and a dash-capable word: refused (rule F) |
| an interpreter (`IsInterpreter` `:1496-1499`: `python*`/`pypy*`, the `Interpreters` table `:503-526`, awk names, pwsh, powershell, cmd, deno), and every family member of those names and of `r`, `irb`, `raku`, `groovy`, `coffee`, `ts-node`, `tsx`, `luajit` ("Name families"; `php8.2`, `ruby3.3`, `node22`: `run` doesn't know them, so their script can't be located) | its script by `run`'s inline-code walks (`CheckInterpreter` `:1735-1790`, and `GetBlockedInvocation`'s awk branch `:729-775`); `pwsh`, `powershell`, `deno` refuse an input path anywhere after them (`:808-811`, `:1671`) | at or before the script: refused (rule D); after it, the script's arguments, allowed unless dash-capable (rule C); where the script can't be located (`python -m`; pwsh, powershell, deno): every placeholder after it refused; **after awk, gawk, mawk, nawk, expect, jshell or bun (and their families): every placeholder refused** (awk and expect read options and more program files after the first one: gawk's `-f`/`--file`, `-e`/`--source`, `-i`/`--include`, `-E`, `-l`, expect's `-f`, `-c`; jshell runs every later word as another load file; bun's first word may be its own subcommand, `add`, `install`, `run`, `x`, `test`, choosing a package, a script or a system command); after `php` with a literal `-S`, every placeholder refused (`-S host:port {router}`: the router is a script) |
| a launcher `run` doesn't model (rule G's list) | not followed | every placeholder after it: refused (rule G) |
| any other program | none: its later words are its arguments | allowed, dash or not (declared residual, controller ruling 2026-12-01) |

## Design

Fourteen new `internal` members in `Validation.cs`, after `ProgramPositions` (`:297`), reading existing sets and walks, plus one new private list. `KnownProgramNames` is built on first use (`field ??=`), not by a static initialiser: C# runs static initialisers in textual order, and the sets it reads (`Wrappers` `:542`, `Interpreters` `:503`, `CodeRunners` `:531`, `AwkNames` `:534`, `ShellAsUser` `:556`, `SubcommandTools` `:1111`, `TrustedWrappers` `:1436`) are declared after `:297`, so an initialiser there would read them while still null (GLM r9 M-8):

```csharp
/// <summary>Brief T68: whether <paramref name="word"/>, at a program position, runs a later word or reads options that
/// decide where its command starts: <c>find</c>, or a <see cref="Wrappers"/> name.</summary>
internal static bool RunsALaterWord(string word) =>
    ProgramName(word) is var p && (p.Equals("find", StringComparison.OrdinalIgnoreCase) || Wrappers.Contains(p));

/// <summary>Brief T68: an interpreter <c>run</c> checks for inline code (<see cref="IsInterpreter"/>).</summary>
internal static bool IsInterpreterWord(string word) => IsInterpreter(ProgramName(word));

/// <summary>Brief T68: a tool with subcommands (<see cref="SubcommandTools"/>).</summary>
internal static bool IsSubcommandTool(string word) => SubcommandTools.Contains(ProgramName(word));

/// <summary>Brief T68: a command-running subcommand (<see cref="ExecSubcommands"/>), the word normalised as a
/// program name is (<c>run.</c> and <c>/x/run</c> are <c>run</c>).</summary>
internal static bool IsExecSubcommand(string word) => ExecSubcommands.Contains(ProgramName(word));

/// <summary>Brief T68: <see cref="ProgramName"/>, for the broker's own lists.</summary>
internal static string ProgramNameOf(string word) => ProgramName(word);

/// <summary>Brief T68: whether ssh's option letter <paramref name="letter"/> takes a value (<see cref="SshValued"/>).</summary>
internal static bool SshTakesValue(char letter) => SshValued.Contains(letter);

/// <summary>Brief T68 (round 14): a find option that starts a command group (<see cref="FindExecOptions"/>), so the
/// broker's <c>R(k)</c> and rule C read <c>run</c>'s list instead of a copy that could drift fail-open.</summary>
internal static bool IsFindExecOption(string word) => FindExecOptions.Contains(word);

/// <summary>Brief T68 (round 11): whether <paramref name="option"/> takes a separate value after the wrapper
/// <paramref name="wrapper"/> (<see cref="WrapperValued"/>; chroot's <c>--userspec</c>, <c>--groups</c>), so rule F
/// reads <c>run</c>'s list instead of a copy that could drift fail-open.</summary>
internal static bool WrapperTakesValue(string wrapper, string option) =>
    WrapperValued.TryGetValue(ProgramName(wrapper), out var values) && values.Contains(option);

/// <summary>Brief T68: every program name <c>run</c>'s walks know, for the broker's family match: <see cref="Wrappers"/>
/// (<see cref="SubcommandTools"/> is a subset, named again only for clarity), the <see cref="Interpreters"/> keys, <see cref="AwkNames"/>, <see cref="CodeRunners"/>,
/// <see cref="BlockedCommands"/>, <see cref="ShellAsUser"/>, <c>python</c>, <c>pypy</c>, <c>pwsh</c>, <c>powershell</c>,
/// <c>cmd</c>, <c>deno</c>, <c>find</c>, <c>ssh</c>, <c>rsync</c>.</summary>
internal static IReadOnlySet<string> KnownProgramNames =>
    field ??= new HashSet<string>([.. Wrappers, .. SubcommandTools, /* … */], StringComparer.OrdinalIgnoreCase);

/// <summary>Brief T68: whether every option word <c>run</c>'s walk passes over between the interpreter at
/// <paramref name="interpreterPos"/> and its script at <paramref name="scriptPos"/> is fully explained by that
/// interpreter's <c>InterpreterSyntax</c> (<see cref="PythonSyntax"/> for python and pypy): a short cluster's letters are
/// in <c>Inline</c>, <c>Valued</c>, <c>AttachedOnly</c>, <c>ScriptOption</c> or <c>EndsOptions</c> (read as
/// <see cref="CheckInterpreter"/> reads them, a valued letter taking the rest of the cluster or the next word, which is
/// then passed over), a long option (cut at <c>=</c>) is in <c>InlineLong</c> or <c>ValuedLong</c>, and a word that is
/// exactly <c>--</c> is explained; a <c>+</c> word of a <c>Plus</c> shell is read as a cluster, as
/// <see cref="CheckInterpreter"/> reads it, except that <c>Inline</c> letters count only in a word starting with
/// <c>-</c> (<c>:1762</c>). True when the region holds no word; false at the first word that isn't
/// explained. Rule D calls it only for an interpreter that isn't in the all-after list (pwsh, powershell, deno and cmd,
/// which have no table, are in that list, as is awk, which has no table either (<c>GetBlockedInvocation</c>'s own branch, <c>:729-775</c>);
/// expect, jshell and bun have tables but are in it too). For an interpreter with no table it returns false.</summary>
internal static bool OptionRegionExplained(IReadOnlyList<string> argv, int interpreterPos, int scriptPos);

/// <summary>Brief T68: for a trusted wrapper at <paramref name="wrapperPos"/>, walk its words exactly as
/// <see cref="WrappedCommand"/> does (passing over <c>--</c>, a <see cref="WrapperValued"/> option and its value, sudo's
/// <c>VAR=value</c> operands and the <see cref="WrapperLeadingPositional"/> word) up to its command, and require every
/// option word met (a word starting with <c>-</c>) to be exactly <c>--</c>, exactly a <see cref="WrapperValued"/> entry,
/// exactly a <see cref="WrapperZeroArgFlags"/> entry, or a short cluster every letter of which is one of
/// <see cref="WrapperZeroArgFlags"/>' letters for that wrapper (never a <see cref="WrapperValued"/> letter); for
/// taskset, the clean option words <see cref="TasksetOptionsUnclean"/> accepts (letters <c>apchV</c>, its five long
/// options) and its mask. A word starting with <c>-</c> is never a <c>VAR=value</c> operand, and a word holding a
/// placeholder is never an explained option word. False at the first option word that isn't explained, and false when
/// <see cref="WrappedCommand"/> finds no command (sudo with no command starts the target user's shell, reading the
/// caller's input: fail closed). True otherwise, and true for a position that isn't a trusted wrapper.</summary>
internal static bool WrapperOptionsExplained(IReadOnlyList<string> argv, int wrapperPos);

// Brief T68 (round 7): zero-argument flags per trusted wrapper, each verified in that tool's own option parser.
// Consulted only by WrapperOptionsExplained, after WrapperValued, never by WrappedCommand or CheckWrapper (a word
// listed in WrapperValued has its next word skipped as a value; a flag must not). sudo: src/parse_args.c,
// sudo_short_opts = "+Aa:BbC:c:D:Eeg:Hh::iKklNnPp:R:r:SsT:t:U:u:Vv", and the matching long options. -e, -i, -s, -l,
// -v are left out on purpose (they change what the command words mean, or run nothing). Only the bare spellings are
// zero-argument: -E and --preserve-env take a list when attached (--preserve-env=PATH, optional_argument), which is
// not listed and stays unknown; -h is h:: (attached, or the next word by parse_args.c's own special case), which is why
// it is in WrapperValued; glibc getopt_long accepts abbreviations, which are not listed and stay unknown.
private static readonly Dictionary<string, string[]> WrapperZeroArgFlags = new(StringComparer.OrdinalIgnoreCase)
{
    ["sudo"] = ["-n", "-E", "-H", "-k", "-K", "--non-interactive", "--preserve-env", "--set-home", "--reset-timestamp",
        "--remove-timestamp"],
};
```
The cluster letters for sudo are `n`, `E`, `H`, `k`, `K`: `-nE` is explained, `-nu` (with the valued `u`) is not. Long
options are matched by exact name only; an abbreviation (`--non-int`) and BSD sudo's `-c class` (R119) stay unknown.
Other wrappers get flags here only when they are verified the same way, against the tool's own parser, with the
source cited in the comment; this brief adds none for them (chrt's `-P`/`-U`/`-X` and flock's `--start`/`--length`
take values and stay unknown).
```csharp

/// <summary>Brief T68: the position where the <c>wsl</c>/<c>wslg</c> word at <paramref name="wslPos"/> starts its
/// command, as <see cref="WalkWsl"/> finds it (after <c>-e</c>/<c>--exec</c>/<c>--</c>/<c>--shell-type none</c>, or the
/// first bare word in shell mode; the word at <paramref name="wslPos"/> is wsl or wslg when
/// <c>NameBashWord(word, windows: false).Kind == BashWord.Wsl</c>, as <c>BashScan</c> does, so <c>wslg.</c> and
/// <c>wsl.exe:x</c> work, and <c>.Known</c> then carries which of the two; <c>Known</c> alone is not the test, since it
/// is set for every wrapper word), as an argv index (<c>wslPos + 1 + Command</c>); <c>argv.Count</c> when the walk
/// neither ends nor finds a command; null whenever the walk ends (<c>Ended</c>), whatever its verdict, and null for a
/// word whose kind isn't <c>BashWord.Wsl</c> (a family-only member such as <c>wsl2</c>, which rule B matches by family):
/// rule B then refuses every placeholder after it, fail closed, with no wsl grammar invented for it.</summary>
internal static int? WslCommandStart(IReadOnlyList<string> argv, int wslPos);

/// <summary>Brief T68: <paramref name="word"/> names one of <c>run</c>'s trusted wrappers
/// (<see cref="TrustedWrappers"/>). The broker keeps no copy of that list: a copy could drift fail-open.</summary>
internal static bool IsTrustedWrapper(string word) => TrustedWrappers.Contains(ProgramName(word));

/// <summary>Brief T68: <paramref name="word"/> names wsl or wslg, read as the bash-launcher walk reads a word.</summary>
internal static bool NamesWslOrWslg(string word) => NameBashWord(word, windows: false).Kind == BashWord.Wsl;
```
`KnownProgramNames` (the one list; the summary above names its parts) is `Wrappers`, `SubcommandTools`, the
`Interpreters` keys, `AwkNames`, `CodeRunners`, `BlockedCommands`, `ShellAsUser` (which holds `su`), `python`, `pypy`,
`pwsh`, `powershell`, `cmd`, `deno`, `find`, `ssh` and `rsync`.

In `BrokerTemplateValidator.Validate`, after the unused-argument check (`:303-304`), `if (ProgramPlaceholderRefusal(...) is
{ } why) throw Ex(why);`, with the new private
`ProgramPlaceholderRefusal(IReadOnlyList<string> argv, IReadOnlyList<IReadOnlyList<(string Text, bool IsArg)>> parts,
IReadOnlyDictionary<string, BrokerTemplateArg> args)` returning the refusal text or null (the `parts` built at
`:282-301`, so each word's segments are known). Every program-name comparison in the rules below ignores case
(`StringComparison.OrdinalIgnoreCase`, as `run`'s sets do). Definitions:
- `placeholderWords`: the indices `i >= 1` whose `parts[i]` holds an argument segment.
- `dashWords`, those of them whose **option name** a caller's value can choose, decided by this procedure over the
  word's segments, from its start:
  1. While the next segment is an argument segment: if its argument allows a leading dash, the word is a dash word
     (stop); otherwise, if its pattern matches `""` (`args[name].Pattern.IsMatch("")`; see "Probes"), skip it and
     go on; otherwise the word is not a dash word (stop).
  2. At the first literal segment: the word is a dash word when that literal text starts with `-` and holds no `=`
     before the next argument segment (or the word's end); otherwise it is not. A word that ends during step 1 is not
     a dash word.
  An empty-able placeholder next to an option letter thus counts as part of that option (`{a}e` with `a`
  dash-allowed and matching `""` can become the cluster `-e`; a lone `{a}` with such a pattern is a dash word too).
  So `-{flag}`, `--{name}`,
  `-v{x}`, `-o{opt}`, `{a}{b}` (`a` matching `""`, `b` dash-allowed) and `{a}-{b}` (`a` matching `""`: the caller
  empties `a` and the word becomes `-<b>`) are dash words. A word such as `--name={who}` is not: its option is the
  template's literal. That alone never makes such a word safe: rules A, E, F, H and the all-after clause of D refuse
  option values that run code or choose a program whatever their spelling.
- `Check(a) = Validation.GetBlockedInvocation(a) ?? Validation.BashLauncherRefusal(a, windows: false, probe: null)`
  (T67 Task 3 guarantees `Check(argv)` is null here).
- `W(k, w)`: argv with **word** `k` replaced whole by `w` and every other placeholder word replaced whole by `arg`.
- `positions`: `Validation.ProgramPositions(argv)`, materialised once (a list); `P(k)`: the greatest position in it strictly below `k`.
- `R(k)`, the program of the walk region word `k` is in: `P(k)`, except when some position `f < k` (the greatest such)
  names `find`
  (exactly, as `RunsALaterWord`'s `find` test reads it; a family member such as `find3.1` is not one, and rule V
  refuses every placeholder after it) and word `k` lies in `find`'s own expression, that is after `f` and outside every `-exec`,
  `-execdir`, `-ok` or `-okdir` group (`Validation.IsFindExecOption`; a group runs from the word after the literal option to the first literal `;` or
  `+` after it); then `R(k)` is `f`. Rules C and D read `R(k)`, so a word after a completed group is find's again
  (MiMo r3 I1).
- **Name families (controller ruling 2026-12-01: one pattern for every name list).** A word is in the family of a base
  name `b` when `ProgramNameOf(word)` matches `^` + `Regex.Escape(b)` + `([-_]?[0-9][0-9._]*[dmtu]?(-[a-z0-9._]+)?)?(\.exe)?$`
  with `RegexOptions.IgnoreCase | CultureInvariant`: the base name, then an optional version (an optional `-` or `_`, a
  digit, more digits, dots or underscores, an optional ABI letter `d`, `m`, `t` or `u` (`run`'s `PythonName`, `:528`,
  allows only `t`, so `python3.13d` is a family member `run` doesn't know and rule V refuses everything after it: fail
  closed), then an optional distribution suffix after a dash), then an optional `.exe` (`ProgramName` already
  normalises the name: it strips `.exe`, `.cmd`, `.bat`, `.com`, a stream suffix and trailing dots and spaces, so
  that part only documents the rule). `python3.12`, `python3.13t`, `python3.12-dbg`, `PHP8.2`, `pip3.11`, `node22`,
  `kubectl1.29`, `ruby3.1-dbg` and `tclsh8.6` are in the families of `python`, `php`, `pip`, `node`, `kubectl`, `ruby`
  and `tclsh`; `node-gyp`, `php-fpm` and `rm` are not (a version must start with a digit). Each list has one
  `static readonly Regex`, an alternation of its base names, declared after the list it is built from (static
  initialisers run in textual order). The broker's own lists below, and the program names rules F and H
  compare (`sudo`, `chroot`, `doas`, `rsync`, `ssh`), are matched this way; the `Validation` members that read `run`'s
  sets (`RunsALaterWord`, `IsInterpreterWord`, `IsSubcommandTool`, `IsExecSubcommand`) stay exact, and rule V refuses
  after a family member they don't know. The lists:
  - `InterpreterNames`: `sh`, `bash`, `zsh`, `dash`, `ksh`, `mksh`, `ash`, `tcsh`, `csh`, `fish`, `perl`, `ruby`, `node`,
    `nodejs`, `bun`, `php`, `lua`, `luajit`, `julia`, `rscript`, `r`, `irb`, `osascript`, `expect`, `tclsh`, `wish`,
    `jshell`, `python`, `pypy`, `awk`, `gawk`, `mawk`, `nawk`, `pwsh`, `powershell`, `deno`, `cmd`, `raku`, `groovy`,
    `coffee`, `ts-node`, `tsx`. `IsInterpreterLike(w)`: `Validation.IsInterpreterWord(w)`, or `w` is in one of these
    families (MiMo r3 I2).
  - `AllAfterInterpreters` (rule D's first clause): `awk`, `gawk`, `mawk`, `nawk`, `expect`, `jshell`, `bun`, and the
    interpreters `run` has no `InterpreterSyntax` table for, `pwsh`, `powershell`, `deno`, `cmd` (one rule for them: every
    placeholder after them is refused, as round 2 said for pwsh and deno). (`bunx`
    is an untrusted wrapper in `run`'s `Wrappers`: rule A already refuses every placeholder after it.)
  - `PackageManagers` (rule E): `npm`, `pnpm`, `yarn`, `uv`, `poetry`, `pipenv`, `pdm`, `hatch`, `conda`, `pixi`,
    `bundle`.
  - `ProgramRunners` (rule G), listed there.
  - find's group options (`-exec`, `-execdir`, `-ok`, `-okdir`, for `R(k)` and rule C's groups) are read through
    `Validation.IsFindExecOption` (`FindExecOptions`, `:537-538`), not copied (MiMo r13 minor 3). chroot's valued options (`--userspec`, `--groups`, for
    rule F's leading positional) come from `Validation.WrapperTakesValue("chroot", …)` (GLM r10 minor 5).
    For the subcommand tools that aren't package managers rule E knows only `run`'s `ExecSubcommands` (`run exec x
    dlx shell enter debug attach start create compose`), the two slots and the option clauses; their other subcommands
    are brief T68b's (Scope). The package managers (`npm`, `pnpm`, `yarn`, `uv`, `poetry`, `pipenv`, `pdm`, `hatch`,
    `conda`, `pixi`, `bundle`) need no list: every placeholder after them is refused.
  - **Rule V, a family match `run` doesn't follow:** some position `q < k` in `positions` has a name that is in the
    family of a `Validation.KnownProgramNames` name but is not exactly a name `run` knows (`ProgramNameOf(argv[q])` not
    in `KnownProgramNames`, a `HashSet<string>` with `StringComparer.OrdinalIgnoreCase` as `run`'s sets are, and
    `IsInterpreterWord` false): `run`'s walks don't follow it, so every
    placeholder after it is refused (`kubectl1.29 get pods {name}`, `ruby3.3 ./x.rb {a}`). `python3.12`, which `run`
    knows (`PythonName`, `:528`), is followed as usual.

The first `k` (ascending) for which any rule holds is refused:

- **A, a program position:** `Check(W(k, "bash.exe"))` is not null. (A word that stands at a program position, or
  would if the caller filled it whole, takes `bash.exe`, which `run`'s off-Windows rule refuses. Whole-word
  replacement also catches a placeholder embedded in a word, `sudo run-{tool} x`, and sudo's `VAR=value` operand,
  `sudo {v}={x} ./deploy.sh` and `sudo BRANCH={b} ./deploy.sh`, which `WrappedCommand` skips at `:319-320`: filled whole
  it is sudo's command. And every word after a wrapper whose options the walk doesn't follow, `npx --package={pkg}
  tool` and `systemd-run --property={p} ./x` included: `BashLauncherWalk` rule 2 scans each later word for a bash name,
  `:1043-1046`, and the whole word is now one.)
- **B, wsl's own options and operands:** some word `q < k` names `wsl` or `wslg` (`Validation.NamesWslOrWslg`, or the
  generic family matcher with the base names `wsl` and `wslg`, no list) and is either a position in `positions` or lies after any position `q' < q` whose word is an untrusted wrapper
  (`Validation.RunsALaterWord` true, `Validation.IsTrustedWrapper` false, `Validation.IsSubcommandTool` false), where `run`'s walk can't tell whether it is a
  program (GLM r6 I-1: `strace -b execve wsl -d {distro} -e ./x`, `xvfb-run -w 3 wsl --export {name} ./x.tar`; treating
  such a word as `wsl` is fail closed). Then, with `Validation.WslCommandStart(argv, q)`: it is null (whenever
  `WalkWsl` ends, `Ended`, whatever its verdict: a management option such as `--unregister`, `--export`, `--terminate`,
  `--set-default`, `--set-version`, `--import`, `--mount`, or an unknown option, a quoted value, `--debug-shell`,
  `--install`), or `k` lies before that command start (an option's value, which wsl.exe splits at a space, or any other operand). Every such placeholder
  is refused (controller ruling 2026-12-02: the walk claims wsl, so all of wsl's own options are in the class). This
  replaces round 5's `"x y"` sentinel, which it covers.
- **T, a trusted wrapper's option `run` doesn't model (general clause, controller ruling 2026-12-02; GLM r5 I-1):**
  some position `q < k` in `positions` names a trusted wrapper (`Validation.IsTrustedWrapper`; a family member such as `sudo2` is not one, and rule V
  already refuses every placeholder after it) and
  `Validation.WrapperOptionsExplained(argv, q)` is false: an option whose arity tswap doesn't know may take the next
  word and move the command one word later (`flock --start 0 /run/lock/x {cmd}` runs `{cmd}`, which `run`'s walk takes
  as an argument), so every placeholder after the wrapper is refused. The same clause as rule D's for interpreters,
  stated once for every trusted wrapper.
- **C, a caller-chosen option after a wrapper, `find` or an interpreter:** `k` is in `dashWords` and `argv[R(k)]` has
  `RunsALaterWord` or `IsInterpreterLike`; or word `k` lies inside a `find` `-exec`-type group and one of its argument
  segments has a pattern that matches `;` or `+` (it could end the group early); or `argv[R(k)]` is `find` (word `k`
  is in find's own expression, start paths included, outside every group) and one of its argument segments has a
  pattern that matches `!`, `(`, `)`, `,`, `;` or `+` (it could negate, group, list or end part of the expression
  the literal `-exec` runs under; controller ruling 2026-12-02, MiMo r12 I-1, MiMo r13 I-1). "Matches" is tested as
  for `;`/`+` above (`IsMatch` of that one-character string; see "Probes" below). This is the whole of GNU find's
  operator set as its man page lists it (find(1), GNU findutils 4.10, OPERATORS: `( expr )`, `! expr`, `-not expr`,
  `expr1 expr2`, `-a`/`-and`, `-o`/`-or`, `expr1 , expr2`): the bare-character operators are the six tested here, and
  `-not`, `-a`, `-and`, `-o`, `-or` begin with `-`, so a caller can only reach them through a dash word, which the
  first clause of this rule already refuses. In a start-path position (find takes leading words as paths up to the
  first word that begins with `-`, or is `(` or `!`, find(1) OPTIONS) a `,` is only a path, so refusing it there is
  an accepted over-refusal, like `;`/`+`. A start-path operand whose
  pattern matches none of them (`find /srv {root} -exec …`) is not refused: it widens the files searched and runs no
  caller code, and the docs warn about it.
- **D, an interpreter's script, module or code:** `argv[R(k)]` has `IsInterpreterLike` (below, `P` stands for
  `R(k)`), and: it is in an `AllAfterInterpreters` family (every placeholder after it); or the script index `s`
  (below) exists and
  `Validation.OptionRegionExplained(argv, P, s)` is false: some option before the script is one whose arity tswap
  doesn't know (a long option, or a letter, that `run`'s table for this interpreter doesn't list; `tclsh -encoding`,
  `fish -f`/`-d`/`-p`/`-C`, `wish -geometry`, `node --env-file` behind `--require ./m.js`), so it may take the next word
  and the real script may be later: every placeholder after the interpreter is refused (general clause, GLM r3 I5, GLM
  r4 I1, MiMo r4 I-2; fail closed). The region is every literal word `run`'s walk passes over between `P` and `s`,
  separate values of known valued options included, not only the words before the first non-option; `s` is computed
  once per interpreter position. Or, with `T(j)` = argv with every placeholder word as `arg` and word `j` as
  `/dev/stdin`: the script index `s` (the smallest `j` from `P + 1` to the end of argv, literal and placeholder
  words alike, whose literal text doesn't start with `-` or `+`, a placeholder word's literal text being its literal
  segments concatenated (a pure placeholder's is empty), and for which `Check(T(j))` is not null) doesn't exist,
  or `k <= s`. (Round 5's "reads past its script" probe is gone: only the table-less interpreters read past their
  script, and the all-after list now refuses everything after them.) An interpreter `run` doesn't know
  (a family member such as `ruby3.3`, or `r`, `irb`, `raku`) gives no `s`, so every placeholder after it is refused
  (rule V says the same for the versioned ones).
- **E, after a tool with subcommands:** `argv[P(k)]` has `IsSubcommandTool`, and: it is in a `PackageManagers`
  family; or `k` is `P(k) + 1` or `P(k) + 2`; or a literal word at any position after `P(k)`, before or after `k`, has
  `IsExecSubcommand`; or word
  `k`'s text starts with `-`; or word `k - 1` starts with `-` (a literal word, or one holding a placeholder: fail
  closed). (`IsExecSubcommand` normalises a
  path to its file name, so a word such as `./x`, `deploy/x` or `/opt/start` after the tool also counts as an exec
  word: fail closed; R94, R96, R134, R137, R138 and R141 are refused that way.)
- **F, an option value that picks a folder, a configuration or a command:** `argv[P(k)]` is `sudo` and word `k` is the
  value of `-D`, `--chdir`, `-R` or `--chroot` (the next word, or attached: `-D{d}`, `--chdir={d}`); or `argv[P(k)]` is
  `chroot` and `k` is its leading positional (its first word that isn't an option or an option's value; an unknown
  `--flag` is skipped, as `WrappedCommand` skips it; the valued options are asked of
  `Validation.WrapperTakesValue("chroot", option)` (`WrapperValued["chroot"]`, `Validation.cs:1093`), never copied); or `argv[P(k)]` is `doas` and word `k` is the value of `-C` (a configuration
  file; doas then only checks the file and exits, so this refuses a template that runs nothing: fail closed; next word
  or attached); or `argv[P(k)]` is `rsync` and: word `k - 1` is a literal short cluster (`^-[^-]`) holding `e`, `M`, `T` or `f`
  (`-e`, `-ae`, `-avze`, `-aT`, `-f`: in popt a valued letter takes the rest of its cluster, or the next word when it
  ends the cluster; the rule refuses the word after any cluster holding one of them, which over-refuses `-eM {x}`); or
  word `k - 1` is a literal long option that is one of `RsyncRefusedLong` or a prefix of one of them at least four
  characters long counting the `--` (`--rs`, `--rsy`, `--conf`, `--dp`, `--re`, `--co`, `--pass`: popt matches long
  options exactly, `longOptionStrcmp` in rsync's bundled `popt/popt.c`, and rsync rejects these, so this is an
  accepted over-refusal kept for older or patched popt), except a word whose option name (before any `=`) is one of
  exactly these four spellings, `--exclude`, `--include`, `--partial`, `--backup` (real options that are prefixes of
  refused ones, which popt takes as themselves; the complete set, and no other word is excepted; L29); or word `k`'s literal text starts with
  such a long option and `=` (`--rsh={x}`, `--rsy={x}`, `--config={x}`, `--password-file={f}`), with the same
  exceptions (`--exclude={pat}` loads); or word `k`'s literal text starts with a short cluster holding `e`, `M`, `T` or
  `f` (`-e={x}`, `-M--rsh={x}`, `-T/tmp/{d}`); or word `k` is in `dashWords` (`-e{x}`, `-ae{x}`). `RsyncRefusedLong`,
  checked against rsync 3.5.2 (`rsync --help`: every option taking `FILE`, `DIR` or a command) and rsync's
  `options.c` long-option table on the `master` branch as of 2026-12-02 (`:789`, `:790`, `:823` for the three options
  newer than 3.5.2). An rsync option added later is unknown and is a residual: recheck the list when upgrading. The
  constant's comment carries the same sentence. The list:
  - a command or a configuration that names one: `--rsh` (`-e`), `--rsync-path`, `--remote-option` (`-M`), `--config`
    (an rsyncd.conf whose `pre-xfer exec`/`post-xfer exec` run commands), `--dparam` (the daemon's parameter
    override, the daemon-side sibling of `--config`);
  - a file rsync reads (controller ruling 2026-12-02, MiMo r12 I-2): `--password-file` (sent as the daemon
    credential), `--files-from`, `--exclude-from`, `--include-from`, `--filter` (`-f`; its `merge`/`dir-merge` rules
    read a named file), `--early-input` (a file sent to the daemon's early exec), `--read-batch`;
  - a folder rsync reads from or writes to, or a file it writes (fail closed): `--compare-dest`, `--copy-dest`,
    `--link-dest`, `--backup-dir`, `--temp-dir` (`-T`), `--partial-dir`, `--log-file`, `--write-batch`,
    `--only-write-batch`, `--confine-root`, and from rsync's `master` (MiMo r14 I-1; harmless over-refusals on
    3.5.2, which rejects them): `--compare-dest-per-dir`, `--copy-dest-per-dir` (per-folder forms of `--compare-dest`
    and `--copy-dest`, a folder rsync reads and copies from), `--placement-log` (a file it writes). Sudo and doas clusters
  (`sudo -nD {d}`) need no parser here: the walk doesn't know the cluster holds a value, so the word lands on the
  command and rule A refuses it.
- **G, a launcher `run` doesn't model (known-launcher list, matched by family; controller rulings 2026-12-01):** some
  position `q < k` in `positions` is in the family of a `ProgramRunners` name: `prlimit`, `setpriv`,
  `capsh`, `setarch`, `arch`, `linux32`, `linux64`, `chpst`, `envdir`, `envuidgid`, `softlimit`, `setuidgid`, `setlock`,
  `fakeroot`, `fakechroot`, `eatmydata`, `faketime`, `nocache`, `tsocks`, `torsocks`, `proxychains`, `proxychains4`,
  `gdb`, `lldb`, `apptainer`, `command`, `gem`, `composer`, `mamba`, `micromamba`, `docker-compose`, `podman-compose`,
  `ansible-playbook`, `nix-build`, `raku`, `groovy`, `coffee`, `ts-node`, `tsx`, `luajit`, `singularity`, `systemd-nspawn`, `cgexec`, `numactl`, `runcon`, `sg`, `newgrp`, `pkexec`,
  `pip`, `pip3`, `run0`, `please`, `run-parts`, `catchsegv`, `toybox`, `tmux`, `screen`, `at`, `batch`, `wine`, `proot`,
  `box64`, `box86`, `flatpak-spawn`, `nix`, `nix-shell`, `guix`, `pipx`, `rye`, `nu`, `scp`, `sftp`, `sshpass`,
  `rlwrap`, `chronic`, `entr`, `watchexec`, `mpiexec`, `mpirun`, `ccache`, `java`, `dotnet`, `mono`, `go`, `cargo`; a
  QEMU program (`^qemu-[a-z0-9_-]+$`: the user-mode emulators `qemu-x86_64`, `qemu-aarch64-static` and the system
  emulators `qemu-system-x86_64`, whose `-hda`, `-kernel`, `-initrd` choose code; MiMo r4 I-3); and the dynamic loader (`^ld(64|[-.][a-z0-9_]+)*\.so(\.[0-9]+)*$`, no `-` inside the class so the alternatives can't overlap,
  which takes `ld-linux-x86-64.so.2`, `ld-musl-x86_64.so.1`, `ld.so`, `ld-2.31.so` and `ld64.so.2`, or
  `^libc(\.musl-[a-z0-9_]+)?\.so(\.[0-9]+)*$`, musl's `libc.so` and Alpine's `libc.musl-x86_64.so.1`, its loader). Every
  pattern here and every family matcher uses `RegexOptions.IgnoreCase | CultureInvariant` and the broker's match timeout
  (`ArgMatchTimeout`, `BrokerTemplatePolicy.cs:192`, 100 ms, the one `CompileArgPattern` uses at `:540-541`); a timeout is
  a refusal (fail closed). **Probes:** every one-string probe of an argument pattern (`IsMatch("")` for `dashWords`,
  and `IsMatch` of `;`, `+`, `!`, `(`, `)` and `,` for rule C) is wrapped, and a `RegexMatchTimeoutException` counts
  as a match; none of them is left unguarded. (`positions` holds such a word because `ProgramPositions` yields every
  program it reaches before stopping at a non-wrapper.) The other launchers the controller named are covered by
  `run`'s sets: `xargs`, `parallel` refused outright (`CodeRunners`, through `GetBlockedInvocation` at `:265`);
  `flock`, `nohup`, `setsid` trusted wrappers (A, C); `systemd-run`, `unshare`, `nsenter`, `firejail`, `bwrap` rule A;
  `docker`/`podman`/`kubectl exec` rule E; `ssh` rule H; `rsync -e` rule F; `env`, `printenv` and the other
  `BlockedCommands` (`:75-76`), `su`/`runuser` (`ShellAsUser`) and `watch`, `busybox`, `script` (`CodeRunners`) are
  refused or walked by the existing check at `:265`.
- **H, after ssh:** `argv[P(k)]` is in the `ssh` family. Walk ssh's words as OpenSSH's `getopt`
  does: an option word is a cluster of letters until one with `SshTakesValue`, whose value is the rest of the word or
  the next word; **`--` ends the options** (unlike `CheckSsh`, which skips `--` at `:1711` and keeps reading options;
  this walk doesn't inherit that); the first other word is the destination, and every word after it is the remote
  command line (deliberately stricter than ssh, which parses options again after the destination unless `--` was seen,
  OpenSSH V_9_9_P1 `ssh.c:1145-1148`, with `--` tracked at `:1106-1107`, `opt_terminated`). Word `k` is allowed only when it is the destination and not in `dashWords`, or, before any `--`, when
  it is a separate value word (the placeholder alone, or with literal text around it, `-i /keys/id_{n}`, which ssh
  takes whole; L30) right after a literal word that is exactly `-l`, `-p`, `-i`, `-L`, `-R`, `-D` or
  `-W`. After `--`, only the destination may hold a placeholder (`ssh -- -p {port} host`: `-p` is the destination and
  `{port}` remote shell code, refused). Every other placeholder word after `ssh` is refused:
  an option word holding a placeholder (attached values, `-oProxyCommand={x}`, `-o{x}`, `-p{port}`), the value of `-o`
  in every spelling (`-o ProxyCommand={x}`, `-o "Key Value"`; ssh_config(5) keys are case-insensitive and include
  `ProxyCommand`, `LocalCommand`, `PermitLocalCommand`, `KnownHostsCommand`, `Match exec`, `RemoteCommand`,
  `ProxyJump`, `PKCS11Provider`, `SecurityKeyProvider`, `Include`), and the values of `-F`, `-J`, `-I`, `-S`, `-E`,
  `-B`, `-b`, `-c`, `-e`, `-m`, `-O`, `-P`, `-Q`, `-w`.

Refusal (the text `ProgramPlaceholderRefusal` returns; `Validate` throws it through `Ex`): `$"argv[{k}] ('{BrokerPolicy.Printable(argv[k])}') holds a placeholder where a caller's value could
choose the program or the code that runs (a program position, an interpreter's script, a word that decides where a
command starts or what it loads, or a word after a program the check can't follow). Write it as a literal, or call a
script of your own that takes the value."`. The
sentinels never reach a message.

**Accepted over-refusals (fail closed):** a sentinel or a positional rule can refuse a word that no value of its pattern
could misuse: `npx tool {a}`, `docker run img deploy {a}`, `docker run --rm -e K={v} img`, `docker cp app:/out/{f} /x`, `docker pull {image}`, `kubectl set image deploy/x app={tag}`, `flatpak update {app}`, `snap refresh {snap}`, `npm install {pkg}`, `npm view {pkg}`, `kubectl get {res}`,
`kubectl get pods -n {ns}`, `docker tag {a} {b}`, `docker compose up {svc}`, `docker start {c}`, `kubectl create
secret generic {name}`, `awk -f prog.awk {file}`, `pwsh -File ./x.ps1 {a}`, `python3 -m tool {a}`, `deno run x.ts {a}`,
`sudo BRANCH={b} ./deploy.sh` (pass it through the template's `env`), `ssh -p{port} host` (write `-p {port}`), an
interpreter with an option `run`'s table doesn't list before its script (`node --no-warnings ./x.js {a}`, `bash
--norc ./x.sh {a}`, `python3 --isolated ./x.py {a}`, and plain flags the tables leave out: `python3 -u ./x.py {a}`,
`bash -e ./x.sh {a}`, `perl -w x.pl {a}`; adding them to `run`'s tables later would narrow this), a trusted wrapper's
flag not in `WrapperZeroArgFlags` (`flock -n /run/lock/x ./x {a}`, `time -v ./x {a}`, `setsid -w ./x {a}`, `doas -n ./x {a}`, `sudo -B
./x {a}`; `sudo -n`, `-E`, `-H`, `-k`, `-K` are listed and load), a trusted wrapper with no command (`sudo -u {user}`:
sudo would start that user's shell), an option's value before a script (`bash -o {opt} ./x.sh`, `python3
-W {w} ./x.py`), `toolbox create {d}`,
attached option values of a trusted wrapper (`sudo -u{user}`, `sudo --user={user}`, `timeout -s{sig}`, `nice -n{n}`:
write them as separate words), a dash-capable argument of a script when the interpreter is the template's program
(`["/bin/bash", "./x.sh", "{opt}"]` with `allow_leading_dash`, while `sudo ./x.sh {opt}` loads), launcher and
package-manager run forms (`java -jar app.jar {arg}`, `dotnet run -- {arg}`, `go run . {arg}`, `cargo run -- {arg}`,
`uv run ./deploy.py {a}`, `poetry run …`, `bundle exec rake … {a}`, `npm test -- {a}`), a versioned interpreter's
script arguments (`ruby3.1 ./x.rb {a}`), `command -v {name}`, `doas -C {conf}`, everything after `bun`
(`bun ./x.ts {a}`), `ssh -vl {user} host` (a cluster; write `-l {user}` as its own word), `runuser -u {user} cmd`, `wsl
--cd {dir}` (refused by rule B although wsl reads `--cd`'s value whole), an interpreter option its table leaves out
before the script (`php -f x.php {a}`), and a trusted wrapper's attached option (`stdbuf -oL ./x {a}`). After a tool
with subcommands only the two slots, `run`'s `ExecSubcommands` words (and words whose file name is one, such as
`deploy/x`) and the option clauses refuse; other subcommands (`docker plugin install {name}`, `kubectl apply -n prod
{file}`, `docker build --file Dockerfile {ctx}`, `oc rsh pod {cmd}`) load under this brief and are brief T68b's. The
operator writes the word as a literal or calls a script of their own that takes the value. Not over-refusals but real protections,
refused by the same rules: `perl -I {dir} x.pl` and `node -r {mod} x.js` (a chosen include folder or preload module
supplies code) and `wsl -u {user}` (it picks the account the command runs as). **Unknown programs stay
allowed** (controller ruling 2026-12-01): a program in none of `run`'s sets and not in `ProgramRunners` is a plain
program, its later words its arguments; refusing after every unmodelled program would refuse nearly every real template
(`curl`, `psql`), and templates are the operator's own. The residual is documented (below).

## Tests (`BrokerTemplateConfigTests`, `[LinuxTheory("templates are Linux only (bwrap)")]`; every argument `pattern` `[a-z0-9./ -]+`, `allow_leading_dash` false unless the row says so)

Refused (the message contains `argv[k] ('<the word>') holds a placeholder`):

| # | argv | k | Rule that decides |
|---|---|---|---|
| R1 | `["/usr/bin/timeout", "5", "{prog}", "./x"]` | 2 | A |
| R2 | `["/usr/bin/sudo", "-u", "deploy", "{prog}"]` | 3 | A |
| R3 | `["/usr/bin/sudo", "./bin/{tool}", "x"]` | 1 | A |
| R4 | `["/usr/bin/nice", "-n", "5", "/usr/bin/timeout", "5", "{prog}"]` | 5 | A |
| R5 | `["/usr/bin/find", ".", "-name", "x", "-exec", "{prog}", ";"]` | 5 | A |
| R6 | `["/usr/bin/npx", "tool", "{a}"]` | 2 | A |
| R7 | `["/usr/bin/docker", "run", "img", "deploy", "{a}"]` | 4 | A or E |
| R8 | `["/usr/bin/uv", "--directory", "/x", "run", "{a}"]` | 4 | A or E |
| R9 | `["/usr/bin/npm", "{sub}", "{a}"]` | 1 | E |
| R10 | `["/usr/bin/taskset", "-c0-3", "./x", "{a}"]` | 3 | A |
| R11 | `["/usr/bin/wsl", "-d", "{distro}", "-e", "./deploy.sh"]` | 2 | B (option region) |
| R12 | `["/usr/bin/wsl", "-e", "{prog}"]` | 2 | A |
| R13 | `["/usr/bin/timeout", "{opt}", "5", "./deploy.sh"]`, `opt` dash-allowed | 1 | C |
| R14 | `["/usr/bin/find", ".", "-name", "{pat}"]`, `pat` dash-allowed | 3 | C |
| R15 | `["/usr/bin/sudo", "-{flag}", "./deploy.sh", "{a}"]` | 1 | A (whole word at sudo's command) |
| R16 | `["/usr/bin/uv", "tool", "run", "{x}"]` | 3 | E |
| R17 | `["/usr/bin/docker", "container", "run", "img", "{cmd}"]` | 4 | E (exec word) |
| R18 | `["/usr/bin/npm", "install", "{pkg}"]` | 2 | E (package manager, and the two-slot clause) |
| R19 | `["/usr/bin/sudo", "--chdir", "{d}", "./deploy.sh"]` | 2 | F |
| R20 | `["/usr/bin/sudo", "-D{d}", "./deploy.sh"]` | 1 | A, F |
| R21 | `["/usr/sbin/chroot", "{d}", "./deploy.sh"]` | 1 | F |
| R22 | `["/usr/bin/prlimit", "--nproc=10", "{prog}"]` | 2 | G |
| R23 | `["/usr/bin/setpriv", "--reuid=1000", "./deploy.sh", "{a}"]` | 3 | G |
| R24 | `["/lib64/ld-linux-x86-64.so.2", "{prog}"]` | 1 | G |
| R25 | `["/usr/bin/java", "-jar", "{j}"]` | 2 | G |
| R26 | `["/usr/bin/ssh", "-o", "{opt}", "host"]` | 2 | H |
| R27 | `["/usr/bin/ssh", "-o{opt}", "host"]` | 1 | A, H |
| R28 | `["/usr/bin/ssh", "-F", "{cfg}", "host"]` | 2 | H |
| R29 | `["/usr/bin/ssh", "-J", "{jump}", "host"]` | 2 | H |
| R30 | `["/usr/bin/ssh", "-vI", "{lib}", "host"]` | 2 | H |
| R31 | `["/usr/bin/ssh", "{x}"]`, `x` dash-allowed | 1 | H |
| R32 | `["/usr/bin/rsync", "-e", "{rsh}", "./src/", "host:/dst/"]` | 2 | F |
| R33 | `["/usr/bin/rsync", "-a", "./src/", "{x}"]`, `x` dash-allowed | 3 | F |
| R34 | `["/usr/bin/qemu-x86_64", "{prog}"]` | 1 | G |
| R35 | `["/lib/i386-linux-gnu/ld-2.31.so", "{prog}"]` | 1 | G |
| R36 | `["/usr/bin/tmux", "new-session", "{cmd}"]` | 2 | G |
| R37 | `["/usr/bin/sudo", "{v}={x}", "./deploy.sh"]` | 1 | A |
| R38 | `["/usr/bin/sudo", "BRANCH={b}", "./deploy.sh"]` | 1 | A |
| R39 | `["/bin/bash", "./x.sh", "{a}{b}"]`, `a` pattern `x*`, `b` dash-allowed | 2 | C |
| R40 | `["/usr/bin/pip", "install", "{pkg}"]` | 2 | G |
| R41 | `["/usr/bin/awk", "-f", "prog.awk", "--file={x}", "data.txt"]` | 3 | D (awk) |
| R42 | `["/usr/bin/awk", "-f", "prog.awk", "-i", "{x}"]` | 4 | D (awk) |
| R43 | `["/usr/bin/expect", "-f", "s.exp", "-f", "{x}"]` | 4 | D (expect) |
| R44 | `["/usr/bin/ssh", "-oProxyCommand={x}", "host"]` | 1 | A, H |
| R45 | `["/usr/bin/ssh", "-o", "ProxyCommand={x}", "host"]` | 2 | H |
| R46 | `["/usr/bin/awk", "-f", "prog.awk", "{file}"]` | 3 | D (awk; accepted over-refusal) |
| R47 | `["/usr/bin/npx", "--package={pkg}", "tool"]` | 1 | A (whole word, rule 2's scan) |
| R48 | `["/usr/bin/systemd-run", "--property={p}", "./deploy.sh"]` | 1 | A (whole word, rule 2's scan) |
| R49 | `["/usr/bin/sudo", "run-{tool}", "x"]` | 1 | A (whole word) |
| R50 | `["/usr/bin/npm", "install", "--save-dev", "{pkg}"]` | 3 | E (package manager, and the option-word clause) |
| R51 | `["/usr/bin/npm", "view", "left-pad", "{pkg}"]` | 3 | E (package manager) |
| R52 | `["/usr/bin/uv", "tool", "list", "{x}"]` | 3 | E (package manager) |
| R53 | `["/usr/bin/poetry", "add", "requests", "{dep}"]` | 3 | E (package manager) |
| R54 | `["/usr/bin/kubectl", "get", "pods", "--kubeconfig={cfg}"]` | 3 | E (option word) |
| R55 | `["/usr/bin/kubectl", "get", "pods", "--kubeconfig", "{cfg}"]` | 4 | E (after an option word) |
| R56 | `["/usr/bin/kubectl", "scale", "--replicas", "{n}", "deploy/web"]` | 3 | E (after an option word; traced: no slot, no word names an exec word, word `k - 1` is `--replicas`) |
| R57 | `["/usr/bin/doas", "-C", "{conf}", "./deploy.sh"]` | 2 | F |
| R58 | `["/usr/bin/sshpass", "-e", "{prog}"]` | 2 | G |
| R59 | `["/usr/bin/docker", "{sub}", "img"]` | 1 | E (slot) |
| R60 | `["/usr/bin/docker", "container", "/x/run", "img", "{cmd}"]` | 4 | E (exec word, normalised) |
| R61 | `["/usr/bin/rsync", "-ae", "{rsh}", "./src/", "host:/dst/"]` | 2 | F (cluster ending in `e`) |
| R62 | `["/usr/bin/rsync", "./src/", "host:/dst/", "-avze", "{rsh}"]` | 4 | F (cluster, after the paths) |
| R63 | `["/usr/bin/rsync", "--rsy", "{x}", "./src/", "host:/dst/"]` | 2 | F (abbreviated long option; accepted over-refusal) |
| R64 | `["/usr/bin/rsync", "-avze{x}", "./src/", "host:/dst/"]` | 1 | F (a dash word) |
| R65 | `["/usr/bin/ssh", "--", "-p", "{port}", "host"]` | 3 | H (after `--`: remote command) |
| R66 | `["/usr/bin/php8.2", "{script}"]` | 1 | V, D (a family member `run` doesn't know) |
| R67 | `["/usr/bin/ruby3.1", "./x.rb", "{a}"]` | 2 | V, D (accepted over-refusal) |
| R68 | `["/usr/bin/NODE22", "{f}"]` | 1 | V, D (case ignored) |
| R69 | `["/usr/bin/command", "{a}", "-v"]` | 1 | G |
| R70 | `["/usr/bin/sudo", "--chro", "{d}", "./deploy.sh"]` | 2 | A (sudo accepts the abbreviation; the walk doesn't know it, so the value lands on the command) |
| R71 | `["/usr/lib64/ld64.so.2", "{prog}"]` | 1 | G |
| R72 | `["/usr/bin/bun", "add", "{pkg}"]` | 2 | D (all after `bun`) |
| R73 | `["/usr/bin/bun", "run", "{x}"]` | 2 | D (all after `bun`) |
| R74 | `["/usr/bin/bun", "x", "{pkg}"]` | 2 | D (all after `bun`) |
| R75 | `["/usr/bin/jshell", "./x.jsh", "{f}"]` | 2 | D (all after `jshell`) |
| R76 | `["/usr/bin/pip3.11", "install", "{pkg}"]` | 2 | G (family of `pip`) |
| R77 | `["/usr/bin/rsync", "--config", "{cfg}", "--daemon"]` | 2 | F |
| R78 | `["/usr/bin/rsync", "--rsh={x}", "./src/", "host:/dst/"]` | 1 | F (attached long option alone: not a dash word) |
| R79 | `["/usr/bin/rsync", "--remote-option={x}", "./src/", "host:/dst/"]` | 1 | F (attached long option) |
| R80 | `["/usr/bin/R", "-f", "{f}"]` | 2 | D (`r` is an interpreter `run` doesn't know: no script located) |
| R81 | `["/usr/bin/php", "-S", "127.0.0.1:8000", "{router}"]` | 3 | D (`-S` isn't in php's table: unexplained option) |
| R83 | `["/lib/libc.so", "{prog}"]` | 1 | G (musl's loader) |
| R84 | `["/usr/bin/kubectl1.29", "get", "pods", "{name}"]` | 3 | V (a family member `run` doesn't follow) |
| R85 | `["/usr/bin/python3.13t", "{script}"]` | 1 | D (`run` knows `python3.13t`: script at 1) |
| R86 | `["/usr/bin/python3.12-dbg", "./x.py", "{a}"]` | 2 | V (family with a distribution suffix) |
| R87 | `["/usr/bin/find", ".", "-exec", "./rotate", "{a}", ";", "{op}", "{tool}", "+"]`, `op` dash-allowed | 6 | C (find's expression after a group) |
| R88 | `["/usr/bin/find", ".", "-exec", "./x", "{a}", "-delete", ";"]`, `a` pattern `[;a-z]+` | 4 | C (can end the group) |
| R89 | `["/usr/bin/find", "/srv", "{a}-{b}"]`, `a` pattern `x*`, `b` `[a-z]+` | 2 | C (`{a}-{b}` is a dash word) |
| R90 | `["/usr/bin/sudo", "{a}-{b}", "./deploy.sh"]`, as R89 | 1 | A |
| R91 | `["/usr/bin/docker", "build", "-f", "{f}", "."]` | 3 | E (the option-word clause: word `k - 1` is `-f`) |
| R94 | `["/usr/bin/kubectl", "set", "image", "deploy/x", "app={tag}"]` | 4 | E (`deploy/x` normalises to the exec word `x`) |
| R96 | `["/usr/bin/oc", "rsh", "-c", "c", "pod/x", "{cmd}"]` | 5 | E (`pod/x` normalises to the exec word `x`) |
| R97 | `["/usr/bin/node", "--env-file", ".env", "{script}"]` | 3 | D (a long option `run`'s table doesn't know) |
| R98 | `["/usr/bin/php", "--php-ini", "./php.ini", "{script}"]` | 3 | D (unknown long option) |
| R99 | `["/usr/bin/fish", "-C", "echo", "{script}"]` | 3 | D (fish's `-C`) |
| R100 | `["/usr/bin/node", "--no-warnings", "./x.js", "{a}"]` | 3 | D (unknown long option; accepted over-refusal) |
| R101 | `["/usr/bin/ssh", "host", "{cmd}"]` | 2 | the existing check at `:265` decides first: the message contains `runs the command in a remote shell`, not T68's text |
| R102 | `["/lib/libc.musl-x86_64.so.1", "{prog}"]` | 1 | G |
| R103 | `["/usr/bin/rsync", "{a}e", "{rsh}", "./src/", "host:/dst/"]`, `a` pattern `[a-z./-]*` dash-allowed | 1 | F (a dash word: `a` may be `-`) |
| R104 | `["/usr/bin/find", ".", "{a}", "-exec", "./x", ";"]`, `a` pattern `[a-z-]*` dash-allowed | 2 | C |
| R105 | `["/usr/bin/tclsh", "-encoding", "utf-8", "{script}"]` | 3 | D (an option of unknown arity) |
| R106 | `["/usr/bin/fish", "-f", "somefeature", "{script}"]` | 3 | D (unknown arity) |
| R107 | `["/usr/bin/node", "--require", "./m.js", "--env-file", ".env", "{script}"]` | 5 | D (unknown long option after a known option's value) |
| R108 | `["/usr/bin/python3", "-W", "ignore", "--check-hash-based-pycs", "always", "{script}"]` | 5 | D |
| R109 | `["/usr/bin/php", "-c", "ini", "--php-ini", "x", "{script}"]` | 5 | D |
| R110 | `["/usr/bin/python3", "-u", "./x.py", "{a}"]` | 3 | D (`-u` isn't in `run`'s python table; accepted over-refusal) |
| R111 | `["/usr/bin/qemu-system-x86_64", "-hda", "{img}"]` | 2 | G |
| R112 | `["/usr/bin/rsync", "-e={x}", "./src/", "host:/dst/"]` | 1 | F (literal text starts with a cluster holding `e`) |
| R113 | `["/usr/bin/rsync", "-M--rsh={x}", "./src/", "host:/dst/"]` | 1 | F (cluster holding `M`) |
| R114 | `["/usr/bin/sudo", "--chdir={d}", "./deploy.sh"]` | 1 | A, F |
| R115 | `["/usr/bin/doas", "-C{c}", "./deploy.sh"]` | 1 | A, F |
| R116 | `["/usr/bin/rsync", "--dparam", "{p}", "--daemon"]` | 2 | F |
| R117 | `["/usr/bin/flock", "--start", "0", "/run/lock/deploy", "{cmd}"]` | 4 | T |
| R118 | `["/usr/bin/chrt", "-f", "-P", "100", "99", "{cmd}"]` | 5 | T |
| R119 | `["/usr/bin/sudo", "-c", "default", "./deploy.sh", "{a}"]` | 4 | T (BSD sudo's `-c class` takes a value `run`'s table lacks) |
| R121 | `["/usr/bin/wsl", "--unregister", "{name}"]` | 2 | B (no command) |
| R122 | `["/usr/bin/wsl", "--export", "{name}", "./x.tar"]` | 2 | B (no command) |
| R123 | `["/usr/bin/wsl", "--set-version", "{name}", "2"]` | 2 | B (no command) |
| R124 | `["/usr/bin/rsync", "--dp", "{p}", "--daemon"]` | 2 | F (a prefix of `--dparam`; accepted over-refusal) |
| R125 | `["/usr/bin/sudo", "-nu", "deploy", "./deploy.sh", "{a}"]` | 4 | T (a cluster with a letter that isn't a listed flag) |
| R126 | `["/usr/bin/sudo", "-B", "./deploy.sh", "{a}"]` | 3 | T (an unlisted flag; accepted over-refusal) |
| R128 | `["/usr/bin/sudo", "-u", "{user}"]` | 2 | T (no command: sudo starts the user's shell) |
| R129 | `["/usr/bin/strace", "-b", "execve", "wsl", "-d", "{distro}", "-e", "./x"]` | 5 | B (wsl behind an untrusted wrapper) |
| R130 | `["/usr/bin/xvfb-run", "-w", "3", "wsl", "--export", "{name}", "./x.tar"]` | 5 | B (wsl behind an untrusted wrapper, no command) |
| R131 | `["/usr/bin/wsl", "-x", "{a}", "-e", "./x"]` | 2 | the existing check at `:265` decides first (`CheckWsl`'s unknown-option refusal) |
| R134 | `["/usr/bin/podman", "unshare", "./x", "{a}"]` | 3 | E (`./x` normalises to the exec word `x`) |
| R137 | `["/usr/bin/kubectl", "edit", "deploy/x", "{field}"]` | 3 | E (`deploy/x` normalises to the exec word `x`) |
| R138 | `["/usr/bin/oc", "new-app", "https://git.example/x", "{name}"]` | 3 | E (`https://git.example/x` normalises to the exec word `x`) |
| R141 | `["/usr/bin/lxc", "file", "push", "./x", "{target}"]` | 4 | E (`./x` normalises to the exec word `x`) |
| R146 | `["/usr/bin/sudo", "-e", "./x", "{a}"]` | 3 | T (`-e` is not a listed flag; traced: the existing check doesn't refuse it) |
| R147 | `["/usr/bin/sudo", "-l", "x", "{a}"]` | 3 | T (`-l` is not a listed flag; traced as R146) |
| R159 | `["/usr/bin/oc", "login", "{server}"]` | 2 | E (slot `P(k) + 2`; isolates it: no other clause refuses it, and a caller-chosen server would be offered the template's credentials) |
| R160 | `["/usr/bin/find", "/srv", "{op}", "-name", "x", "-print"]`, `op` pattern `[!a-z]+` | 2 | C (find's own expression; the pattern matches `!`) |
| R161 | `["/usr/bin/rsync", "-a", "--password-file={f}", "./src/", "host::mod/"]` | 2 | F (`--password-file`, attached) |
| R162 | `["/usr/bin/rsync", "-aT", "{dir}", "./src/", "host:/dst/"]` | 2 | F (a cluster holding `T`) |
| R163 | `["/usr/bin/find", "/srv", "-name", "x", "{op}", "-exec", "./rotate", "{}", ";"]`, `op` pattern `[a-z,]+` | 4 | C (find's own expression; the pattern matches `,`, GNU find's list operator, which would run `./rotate` for every file) |
| R164 | `["/usr/bin/rsync", "-af", "{rule}", "./src/", "host:/dst/"]` | 2 | F (a cluster holding `f`, `--filter`) |
| R165 | `["/usr/bin/rsync", "--files-from={f}", "./src/", "host:/dst/"]` | 1 | F (`--files-from`, attached) |
| R166 | `["/usr/bin/rsync", "--copy-dest-per-dir", "{d}", "./src/", "host:/dst/"]` | 2 | F (`--copy-dest-per-dir`, a separate value; not a prefix of any older listed option) |
| R167 | `["/usr/bin/rsync", "--rrsync-log-file", "{f}", "./src/", "host:/dst/"]` | 2 | F (`--rrsync-log-file`, hidden from `--help`; implementation ruling, code review r1) |
| R168 | `["/usr/bin/rsync", "{a}--rsh={x}", "./src/", "host:/dst/"]`, `a` pattern `x*` | 1 | F (literal text `--rsh=`; implementation ruling, code review r1) |
| R169 | `["/usr/bin/rsync", "{a}-e={x}", "./src/", "host:/dst/"]`, `a` pattern `x*` | 1 | F (literal text starts with a cluster holding `e`) |
| R170 | `["/usr/bin/kubectl", "get", "pods", "{a}--kubeconfig={cfg}"]`, `a` pattern `x*` | 3 | E (literal text starts with `-`) |
| R171 | `["/usr/bin/ssh", "{a}-oProxyCommand={x}"]`, `a` pattern `x*` | 1 | H (literal text starts with `-`: an option word) |

R82, R92, R93, R95, R132, R133, R135, R136, R139, R140, R142-R145 and R148-R158 (refused only by round 8-9's per-tool
list) moved to brief T68b, whose allow-list must still refuse them; their numbers are not reused here. R127 was never
assigned (a gap since round 7), and R120 became L23.

Interpreters, in the same theories:

| # | argv | k | Rule |
|---|---|---|---|
| I1 | `["/bin/bash", "{script}"]` | 1 | D |
| I2 | `["/usr/bin/python3", "{m}"]` | 1 | D |
| I3 | `["/usr/bin/python3", "-m", "{mod}"]` | 2 | D (no script: `-m` ends the walk) |
| I4 | `["/usr/bin/node", "{f}"]` | 1 | D |
| I5 | `["/usr/bin/perl", "{f}"]` | 1 | D |
| I6 | `["/usr/bin/ruby", "{f}"]` | 1 | D |
| I7 | `["/usr/bin/pwsh", "-File", "{f}"]` | 2 | D (all after `pwsh`) |
| I8 | `["/usr/bin/awk", "-f", "{f}", "data.txt"]` | 2 | D |
| I9 | `["/usr/bin/perl", "-M", "{mod}", "./x.pl"]` | 2 | D (before the script) |
| I10 | `["/usr/bin/sudo", "-u", "deploy", "/usr/bin/python3", "{s}"]` | 4 | D |
| I11 | `["/usr/bin/timeout", "5", "/bin/bash", "{s}"]` | 3 | D |
| I12 | `["/usr/bin/find", ".", "-exec", "/bin/bash", "{s}", ";"]` | 4 | D |
| I13 | `["/usr/bin/pwsh", "-File", "./x.ps1", "{a}"]` | 3 | D (all after `pwsh`; accepted over-refusal) |
| I14 | `["/usr/bin/python3", "-m", "tool", "{a}"]` | 3 | D (accepted over-refusal) |
| I15 | `["/usr/bin/awk", "-f", "prog.awk", "{opt}"]`, `opt` dash-allowed | 3 | C, D |
| I16 | `["/usr/bin/expect", "-f", "s.exp", "{opt}"]`, `opt` dash-allowed | 3 | C, D |

Loads (each asserts the parsed policy holds the template, with `Program` equal to the row's argv[0], as
`AWslArgvWithExec_Loads` does):

| # | argv |
|---|---|
| L1 | `["/usr/bin/sudo", "-u", "deploy", "./deploy.sh", "{a}"]` |
| L2 | `["/usr/bin/timeout", "5", "./deploy.sh", "{a}"]` |
| L3 | `["/usr/bin/timeout", "{secs}", "./deploy.sh"]` (timeout's duration; not dash-allowed) |
| L4 | `["/usr/bin/sudo", "./deploy.sh", "{opt}"]`, `opt` dash-allowed (the command's own argument) |
| L5 | `["/usr/bin/find", ".", "-exec", "./x", "{a}", ";"]` |
| L6 | `["/usr/bin/kubectl", "rollout", "restart", "deployment/{name}"]` |
| L7 | `["/usr/bin/git", "push", "origin", "{branch}"]` (the file's default) and `AWslArgvWithExec_Loads` (existing) |
| L8 | `["/usr/bin/sudo", "-u", "{user}", "./deploy.sh"]` |
| L9 | `["/usr/bin/ssh", "-p", "{port}", "-l", "{user}", "-i", "/keys/id", "host"]` |
| L10 | `["/usr/bin/ssh", "{host}"]` |
| L11 | `["/usr/bin/rsync", "-a", "./src/", "host:/dst/{dir}"]` |
| L12 | `["/usr/bin/curl", "-sS", "https://example.org/{path}"]` (a program in no list: the declared residual) |
| L13 | `["/bin/bash", "./x.sh", "--name={who}", "{who}"]` (the shape of `BrokerSandboxTests.cs:570`) |
| L14 | `["/bin/bash", "./x.sh", "--to={branch}"]` (the shape of `BrokerTemplateCallTests.cs:417`) |
| L15 | `["/usr/bin/ssh", "--", "{host}"]` |
| L16 | `["/usr/bin/python3.12", "./x.py", "{a}"]` (`run` knows `python3.12`, so its script is located) |
| L17 | `["/usr/bin/find", ".", "-name", "{pat}", "-exec", "./x", "{a}", ";"]` (no dash-capable word; neither pattern matches `;` or `+`) |
| L18 | `["/usr/bin/kubectl", "get", "pods", "-l", "app=x", "{name}"]` (no exec word; the word before is not an option) |
| L19 | `["/usr/bin/python3.13t", "./x.py", "{a}"]` (`run` knows `python3.13t`) |
| L20 | `["/bin/bash", "--", "./x.sh", "{a}"]` (`--` is explained) |
| L21 | `["/usr/bin/find", ".", "-name", "{pat}"]`, `pat` pattern `x*` (empty-able, not dash-allowed) |
| L22 | `["/usr/bin/flock", "-w", "5", "/run/lock/x", "./deploy.sh", "{a}"]` (`-w` is in flock's table) |
| L23 | `["/usr/bin/sudo", "-n", "./deploy.sh", "{a}"]` (`-n` is a listed zero-argument flag; was R120) |
| L24 | `["/usr/bin/sudo", "-nE", "-u", "deploy", "./deploy.sh", "{a}"]` (a cluster of listed flags, then a valued option) |
| L25 | `["/usr/bin/curl", "wsl", "{a}"]` (`wsl` as a plain program's argument, not after an untrusted wrapper) |
| L26 | `["/usr/bin/docker", "image", "inspect", "{img}"]` (no exec word after `docker`) |
| L27 | `["/usr/bin/kubectl", "config", "use-context", "{ctx}"]` (no exec word; picks the server: warned in the docs) |
| L28 | `["/usr/bin/sudo", "-h", "{host}", "./deploy.sh"]` (a `WrapperValued` value; picks the policy host: warned in the docs) |
| L29 | `["/usr/bin/rsync", "-a", "--exclude", "{pat}", "./src/", "host:/dst/"]` (`--exclude` is exactly an rsync option, not a prefix of `--exclude-from`) |
| L30 | `["/usr/bin/ssh", "-i", "/keys/id_{n}", "host"]` (a separate value of `-i` with literal text around the placeholder; ssh takes it whole) |
| IL1 | `["/bin/bash", "./deploy.sh", "{a}"]` |
| IL2 | `["/usr/bin/python3", "-W", "ignore", "./x.py", "{a}"]` |
| IL4 | `["/usr/bin/sudo", "/usr/bin/node", "./x.js", "{a}"]` |
| IL5 | `["/usr/bin/find", ".", "-exec", "/bin/bash", "./x.sh", "{a}", ";"]` |

Break it once (each in the commit message). Every prediction below was traced through the rules and `run`'s walks
(round 6): the rows named fail under the mutation; rows not named may or may not.
- Drop the whole check. Every R row but R101 and R131 (refused by the existing check) and every I row must fail.
- Drop rule A. R1-R6, R12, R37, R38 and R47-R49 must fail (R15 stays refused by C, R27 and R44 by H, R70, R114 and
  R115 by T; GLM r10's trace, checked row by row).
- Rule A with segment replacement (each argument segment replaced, literal text kept) instead of the whole word. R37,
  R38, R47, R48 and R49 must fail.
- Drop rule B. R11, R121-R123, R129 and R130 must fail. Rule B without its management part (option values only):
  R121-R123 and R130 must fail. Rule B keyed on positions only: R129 and R130 must fail.
- Drop rule C. R13, R14 and R39 must fail.
- Rule C's find clause back to `-exec` groups only (`;`/`+` inside a group). R160 must fail; L17 and L21 still load
  (traced: L17's `[a-z0-9./ -]+` and L21's `x*` match none of `!`, `(`, `)`, `;`, `+`; L17's `{pat}` is in find's
  own expression and its `{a}` inside the group, and neither pattern matches `;` or `+`).
- Rule C's find-expression clause without `,`. R163 must fail; L17 and L21 still load (traced: neither
  `[a-z0-9./ -]+` nor `x*` matches `,`).
- Drop rule D's all-after clause. R43 and R72-R75 must fail (expect, bun and jshell have tables, so their script is
  located and a placeholder after it loads; awk and pwsh have none, so `OptionRegionExplained` is false and R41, R42,
  R46, I7, I8 and I13 stay refused). Drop `jshell` from it: R75 must fail. Drop `bun`: R72-R74 must fail.
- Drop the rest of rule D (keep the all-after clause). I1-I6, I9-I12 and I14 must fail.
- In rule D, refuse only `k == s`. I9 must fail.
- In rule D, refuse every placeholder after any interpreter. IL1, IL2, IL4, IL5, L13, L14, L16, L19 and L20 must fail.
- Drop D's unexplained-option clause. R81, R97-R99 and R105-R110 must fail.
- That clause with round 4's region (only `--` words before the first non-option). R81, R99, R105-R110 must fail.
- `--` not explained. L20 must fail.
- `OptionRegionExplained` not passing over a valued letter's separate value. IL2 must fail (`ignore` is read as an
  unexplained word).
- Drop rule E's package-manager clause. R51, R52 and R53 must fail (their middle words are in no exec-word list; R18
  stays refused by the two-slot clause, R50 by the option-word clause).
- Drop rule E's two-slot clause. R59 and R159 must fail. The two-slot clause as `P(k) + 1` only: R159 must fail.
- Drop rule E's exec-word clause (`run`'s `ExecSubcommands`). R17 must fail.
- Drop rule E's two option clauses. R54, R55, R56 and R91 must fail.
- `IsExecSubcommand` without `ProgramName`. R60, R94, R96, R134, R137, R138 and R141 must fail.
- Drop rule F. R19, R21, R32, R33, R57, R61-R64, R77-R79, R103, R112, R113, R116, R124, R161, R162 and R164-R166
  must fail (traced: rule A is inert for them, since `rsync` is in no `run` set).
- Drop rule F's rsync cluster clause: R61 and R62 must fail. Its abbreviation clause: R63 and R124. `--config`: R77.
  The attached long-option clause: R78 and R79. The "literal text starts with a short cluster" clause: R112 and R113.
  `--dparam`: R116 and R124. `--password-file`: R161. `--files-from`: R165. The three options from rsync's `master` (`--compare-dest-per-dir`,
  `--copy-dest-per-dir`, `--placement-log`): R166 (`--copy-dest-per-dir`). `T` in the cluster letters: R162; `f`:
  R164. The exact-option exception (`--exclude`, `--include`, `--partial`, `--backup`): with it
  dropped L29 must fail (refused as a prefix of `--exclude-from`).
- Drop rule G. R22-R25, R34-R36, R40, R58, R69, R71, R76, R83, R102 and R111 must fail.
- Rule G's QEMU pattern back to `^qemu-[a-z0-9_]+(-static)?$`. R111 must fail.
- Drop rule H. R26, R28, R29, R30, R31, R45 and R65 must fail.
- In rule H, let `--` be skipped as `CheckSsh` does. R65 must fail.
- In rule H, allow every valued option's separate value. R26, R28-R30 and R45 must fail.
- Drop rule T. R117-R119, R125, R126, R128, R146 and R147 must fail.
- `WrapperOptionsExplained` explaining a cluster when any one letter is listed (not every letter). R125 must fail.
- `WrapperOptionsExplained` true when `WrappedCommand` finds no command. R128 must fail.
- Drop `WrapperZeroArgFlags`. L23 and L24 must fail (they are then refused by rule T).
- Drop rule V. R84 must fail (R66-R68 and R86 stay refused by rule D: `run` doesn't know them, so no script is
  located).
- Match names exactly instead of by family. R66-R68, R76, R84 and R86 must fail (R80 stays refused: `R` is exactly
  `r` ignoring case).
- `IsInterpreterLike` without the family match (`IsInterpreterWord` only). R80 must fail.
- The family pattern back to `[0-9._-]*` (no ABI letter, no distribution suffix). R86 must fail (`python3.12-dbg` holds
  letters after the version, which `[0-9._-]*` can't take, and `PythonName` doesn't take it either; traced).
- The family match without `IgnoreCase`. R68 must fail.
- Rules C and D read `P(k)` instead of `R(k)`. R87 must fail.
- Drop rule C's `;`/`+` clause. R88 must fail.
- (Code review r1.) Rule F reading the raw word instead of its literal text: R168 and R169 must fail. Rule E's
  option-word clause on the raw word: R170. Rule H reading the raw word: R171. Drop `--rrsync-log-file`: R167.
- Make every word whose literal text starts with `-` a dash word. L13 and L14 must fail.
- `dashWords` without the dash-allowed-segment case. R13, R14, R31, R33 and R39 must fail.
- `dashWords` without dropping leading empty-matching segments before literal text (only before a dash-allowed
  segment, as in round 3). R89 must fail.
- `dashWords` dropping every leading empty-matching segment, dash-allowed ones too (round 4). R103 and R104 must fail.

If an existing broker test's template is now refused, stop and list it.

## Docs

- `docs/BROKER.md:722`, "`{arg}` placeholders are allowed in `argv[1..]` only." becomes "`{arg}` placeholders are
  allowed in `argv[1..]` only, and only where they can't choose the program or the code (below)."
- `docs/BROKER.md`, after T67's bullet after `:723`, these bullets:
  - "A placeholder may not stand where a caller's value could choose the program or the code that runs: a wrapper's
    command (`timeout 5 {prog}`, `sudo {prog}`, `find -exec {prog}`, `wsl -e {prog}`), including a word that would be
    the command if the caller filled it (`sudo {v}={x} ./x`, `sudo run-{tool} x`); an interpreter's script, module or
    anything before its script (`bash {script}`, `python3 -m {mod}`, `perl -M {mod} x.pl`); and anything after `pwsh`,
    `powershell`, `deno` or `cmd`."
  - "Nor after a wrapper whose options the check doesn't follow (`npx`, `strace`, `valgrind`, `xvfb-run`, `runuser`,
    `bwrap`, `systemd-run`, `unshare`, `nsenter`, `firejail`, …), after `bun`, `jshell`, `awk` or `expect` (which read
    more code after their first program file), or a launcher it knows (`prlimit`, `setpriv`, `fakeroot`, `gdb`, `qemu-*`, the dynamic
    loader, `java`, `dotnet`, `go`, `cargo`, `pip`, `scp`, `sftp`, `sshpass`, `tmux`, …), nor after a package manager
    (`npm`, `pnpm`, `yarn`, `uv`, `poetry`, `pipenv`, `pdm`, `hatch`, `conda`, `pixi`, `bundle`). Every program name
    here matches with a version suffix too (`pip3.11`, `python3.12`, `kubectl1.29`)."
  - "After another tool with subcommands (`docker`, `podman`, `kubectl`, …): not in the first two words after it, not
    in an option word or the word after one (`--kubeconfig={cfg}`, `-f {f}`, `docker run --rm -e K={v} img`), not
    where a value can start with `-`, and not anywhere after `run`, `exec`, `x`, `dlx`, `shell`, `enter`, `debug`,
    `attach`, `start`, `create` or `compose` (or a word whose file name is one of those, such as `./x` or `deploy/x`).
    The check knows no other subcommand of these tools: review a template that calls one that runs, installs or
    publishes something (`flatpak spawn`, `kubectl apply`, `docker image push`, `oc observe`, `docker build --file
    Dockerfile {ctx}`, `oc rsh pod {cmd}`, …); these load.
    `kubectl config use-context {ctx}` loads and picks the server the client talks to (`oc login {server}` is refused,
    a placeholder in the first two words): allow it only if that is intended."
  - "After a trusted wrapper (`sudo`, `doas`, `timeout`, `nice`, `flock`, `chrt`, …), an option the check doesn't model
    refuses every placeholder after the wrapper: `flock -n`, `time -v`, `setsid -w`, `chrt -f`, `sudo -B`, `sudo
    --user=deploy`, `doas -n`. Only `sudo -n`, `-E`, `-H`, `-k`, `-K` (and their long names) are known flags; write an
    option's value as its own word (`sudo -u deploy`)."
  - "Values that pick a folder code runs from, a configuration that names a command, or a command: `sudo -D`/`--chdir`/`-R`/`--chroot`, `chroot`'s folder,
    `doas -C`, `rsync -e`/`--rsh`/`--rsync-path`/`-M`/`--remote-option`/`--config`/`--dparam`, rsync options that name a file or folder it reads or writes (`--password-file`, `--files-from`, `--exclude-from`, `--include-from`, `--filter`, `--early-input`, `--read-batch`, `--temp-dir`, `--log-file`, …; checked against rsync 3.5.2 and rsync's `master` source of 2026-12-02. An rsync option added later is unknown and is a residual: recheck the list when upgrading), and every placeholder in `wsl`'s options and management operands. After `ssh`, only the destination and a
    separate value after `-l`, `-p`, `-i`, `-L`, `-R`, `-D` or `-W` may be a placeholder (write `-p {port}`, not
    `-p{port}`); those still let the caller pick the remote account (`-l`) and open forwards or a stdio tunnel through
    the remote side (`-L`, `-R`, `-D`, `-W`), pick the identity file (`-i`) and the port (`-p`); after `--` only the
    destination may be one; and a caller-chosen destination picks the host the template's identity and secrets are
    offered to; a caller-chosen rsync destination ships the template's files wherever the caller names. Likewise `sudo
    -u {user}` (and `-g`, `-r`, `-t`, `-U`), `sudo -h`/`--host {host}` (the host sudo's policy is matched against, which
    the command and its environment follow), `time -o {file}` (a caller-chosen write path), `doas -u {user}` and `chroot --userspec`/`--groups`
    let the caller pick the user, group, role or type the command runs as; and a `find` start path (`find /srv {root}
    -exec …`) or GNU find's `--files0-from={f}` (a caller-named file of start paths) lets the caller widen the files
    searched, though it runs no caller code; rsync's `--copy-as={user}`, `--chown`, `--usermap` and `--groupmap` let
    the caller pick the user or group the files land as. Allow these
    only if that is intended. (`doas -C` only checks a configuration file and exits; it is refused all the same.)"
  - "A value that can start with `-` (`allow_leading_dash`, or a word such as `-{flag}`) is refused when the nearest
    program before it is a wrapper, `find` (anywhere in find's own expression, also after an `-exec … ;` group) or an
    interpreter, and after `ssh` (at the destination and in every option word; a separate value after one of ssh's
    seven allowed options is taken whole by ssh, so a leading dash there doesn't make it an option) or `rsync`; after a plain
    program the check doesn't refuse it (`sudo ./deploy.sh {opt}` loads), but for a program in no list a caller-chosen
    option name can still be flag injection (`tar -{a}`): the declared residual. The check fails closed, so it also refuses some templates no value of the
    argument's pattern could misuse (`npx tool {a}`, `docker run img deploy {a}`, `docker run --rm -e K={v} img`, `docker cp app:/out/{f} /x`, `docker pull {image}`, `kubectl set image deploy/x app={tag}`, `flatpak update {app}`, `snap refresh {snap}`, `npm install {pkg}`, `kubectl get
    pods -n {ns}`, `docker tag {a} {b}`, `awk -f prog.awk {file}`, `pwsh -File ./x.ps1 {a}`, `python3 -m tool {a}`,
    `deno run x.ts {a}`, `java -jar app.jar {arg}`, `uv run ./deploy.py {a}`, `npm test -- {a}`, `ruby3.1 ./x.rb {a}`,
    `sudo -u{user} ./x` (write `-u {user}`), `sudo BRANCH={b} ./x`: use the template's `env` there): write such a word as
    a literal, or call a script of your own that takes the value."
  - "tswap refuses placeholders where a program it knows would run a caller-chosen program or code; it can't know
    every program that runs another program, or every option whose value is code (`make -f {f}`, `psql -f {f}`, `git
    -c {cfg}`), or every subcommand of a tool with subcommands that runs code beyond the words above: review your
  templates. A program the check doesn't know is taken as a plain program, whose later words
    are its arguments."
- `docs/BROKER.md`, the "Changed in v0.2.0 (breaking)" section (`:869`): a sibling `###` "Changed in v0.3.3 (breaking)" section, with an in-page link to the argv rules (DocLinkTests checks the anchor), as one line
  pointing at the bullets above: a template whose placeholder could choose the program or the code now makes the
  broker refuse its whole configuration at load; then the common shapes it now over-refuses (from the accepted
  over-refusals above: `python3 -u ./x.py {a}`, `bash -e ./x.sh {a}`, `node --no-warnings ./x.js {a}`, `kubectl get pods
  -n {ns}`, `docker pull {image}`, `docker run img … {a}`, `kubectl set image deploy/x app={tag}`, `flock -n …`,
  `doas -n …`, `php -f x.php {a}`, `stdbuf -oL …`, and the rest of that list, none of which is refused for a subcommand beyond `run`'s
  exec words), so an operator can check a `broker.json` before upgrading.
- `docs/broker-threat-model.md:529-531`, after T67's sentence: "A placeholder where a caller's value could choose the
  program or the code (a wrapper's command, an interpreter's script, an option that runs code, a word whose value
  could move them) is refused at load too, as far as the check knows the program ([BROKER.md](BROKER.md#the-argv-rules)). tswap refuses
  placeholders where a program it knows would run a caller-chosen program or code; it can't know every program that
  runs another program: review your templates."

Platforms: Linux (the broker's only platform). Release note (give it in the report; there is no
`docs/release-notes/v0.3.3.md` at a4ddda0, the release brief writes the notes): "The broker refuses at load a template where a placeholder
could choose the program or the code that runs: a wrapper's command (`timeout 5 {prog}`), a word after a program it
can't follow or a package manager, an interpreter's script or module (`bash {script}`, `python3 -m {mod}`), an option
that runs code (`ssh -oProxyCommand={x}`, `kubectl --kubeconfig={cfg}`), or a word whose value (a leading dash, a space,
a folder) could move the command. Write those words as literals. A template like that makes the broker refuse its whole
`broker.json` at load: check yours before upgrading."

## Out of scope

- Programs in no list (the declared residual) and options of plain programs whose value is code: `tar
  --checkpoint-action={a}`, `rsync` remote paths, `git -c {cfg}`, `make -f {f}`, `psql -f {f}`, `sed -e {x}` (GNU `e`),
  `apt install {pkg}`, `helm --post-renderer {x}`, `ncat -e {x}`, `socat … EXEC:{x}`, `redis-cli --eval {x}`, `nmap
  --script {x}`, positional code (`sqlite3 {db} {sql}`, `psql -c {sql}`, `mysql -e {sql}`), `vim -s {script}`. `docs/BROKER.md`'s
  own `psql … -f /srv/reports/{report}.sql` example (`:779-818`) is one: its residual sentence says so. Propose one
  issue in the report (with `run`'s `CheckSsh` `--` gap, and `run`'s `WrapperValued` lacking flock's `--start`/
  `--length`/`--fd` (util-linux `sys-utils/flock.c` long options, newer than 2.41, whose `--help` lists none of the
  three: name the version in the issue), chrt's `-P`/`-U`/`-X` and BSD sudo's `-c`/`--login-class` (`parse_args.c:130`, `:320-328`; R119), so `tswap run flock --start 0 /run/lock/x bash -c …` walks to `/run/lock/x`
  as the command), naming also `systemctl`, `service`, `crontab`, `perf`, `rr`,
  `crictl`/`ctr`/`runc`, `buildah`/`skopeo`, `mosh --ssh`, `lftp -e`, `ansible -m shell -a`, `tox`, `pytest`,
  `gradle`, `mvn`, `sbt`, `lein`, `sudoedit`, `ipython`, `dart`, `swift`, `jq -f`, `octave`, `gnuplot`, `perl6`,
  `micropython`, `qjs`, `guile`, `gjs`, `erl`, `sbcl`, `bb`, `jbang`, `elvish`, `xonsh`, `yash`, `zig`, `dnf`/`apk`/`pacman`/`brew`, `direnv exec`, `op run --cmd`, `aws-vault exec`, `kubectl delete -n
  prod {file}`, `php-cgi {f}`, `php-fpm -y {cfg}`, `podman-remote`, `nix-env`, `nix-develop`, `corepack`, `volta`, `fnm`,
  `asdf`, `mise`, `ssh-agent {prog}`, `ssh-add -s {lib}`, `ssh-keygen -D {lib}`, the `RSYNC_RSH` environment name,
  an rsync option added after rsync's `master` of 2026-12-02 (`RsyncRefusedLong` is pinned to it; recheck when
  upgrading),
  `run`'s own `fish -C 'code'` gap, and wsl's exec-command arguments should wsl.exe re-split them beyond option values
  (`wsl -e ./x {a}` loads, pinned by `AWslArgvWithExec_Loads`), and `importctl` (the image verbs machinectl moved
  there in systemd 256), `distrobox-export` and `distrobox-host-exec` (separate programs, in no list).
- Subcommands of the tools with subcommands beyond rule E's clauses (`flatpak spawn`, `oc observe`, `docker image
  push`, `kubectl apply`, `snap install`, …): brief T68b (`docs/briefs/t68b-broker-subcommand-allowlist.md`, a
  draft allow-list), not a residual of this brief. Rounds 8 and 9 tried a per-tool blocklist; each review found one
  more missing verb, so it moved there.
- A placeholder filled into a template at call time is not checked again (the check is at load); the rules above are
  written so that, as far as the check knows the programs involved, no value can choose the program or the code.
- `run`'s own `CheckSsh` skips `--` (`:1711`), so `tswap run ssh -- -p {{x}} host` is not refused as a remote command;
  a `run` gap, out of scope here; name it in the proposed issue.

## Report

The commit sha; each test's first failure (quoted); each break-it-once mutation and the test that failed under it; the
`./runtests.sh --unit` summary line after the task and the full `./runtests.sh` summary at the end; every existing
template in the repository's tests and docs the check refuses (expected: none; the templates with placeholders are
`BrokerTemplateConfigTests`' default `git push origin {branch}` (L7) and `AWslArgvWithExec_Loads`, its `:208`
(`git push {remote} {branch}`, the undeclared argument), `:306` (a control character) and `:670` (`{{api-key}}`, the
`{{secret}}` refusal), all three refused earlier with their existing messages and unaffected,
`BrokerTemplateCallTests.cs:230`, `:281-282` (`/bin/bash <script> {who}`/`{branch}`, the IL1 shape) and `:417` (L14),
`BrokerSandboxTests.cs:570` (L13), `BrokerTemplateFixRound1Tests.cs:281-287` (`oneEntry`, still refused by the size
check with its own message, and `separate`, which must still load), T67's `ALinuxBashArgv_Loads`, and `docs/BROKER.md`'s
curl, psql and openssl examples (`:779-818`)); the release-note line above; and the proposed issue (Out of scope). The
new BROKER.md text must pass `TswapTests/Docs/SpellingTests` and `DocLinkTests` (British spelling, link checks), which
read every tracked file.

## Amendment history

- **Split from T67 (its Task 7, through T67 review round 4).** Owner ruling 2026-12-01: fixed in 0.3.3, no separate
  issue. Controller rulings 2026-12-01: interpreters included; `ssh` option values refused; launchers by a known list,
  unknown programs allowed and the residual documented; sudo's `VAR=value` refused (fail closed); the split into T68.
  T67's review rounds 1-4 shaped rules A-H (T67's amendment history records them).
- **Brief round 1 (split from T67 round 4; GLM r4 and MiMo r4 folded).** GLM I1 (controller: the `=` narrowing must not
  reopen code-running options): every placeholder after `awk`/`expect` is refused (rule D), and after `ssh` only the
  destination and a separate value of `-l -p -i -L -R -D -W` may hold one (rule H), so `-oProxyCommand={x}`, `-o
  ProxyCommand={x}`, `-o{x}`, `awk --file={x}`, `-i {x}`, `expect -f s.exp -f {x}` are refused (R41-R46); `awk -f
  prog.awk {file}` becomes an accepted over-refusal (was IL3). MiMo I-1: rule A replaces the whole word (an embedded
  placeholder, `sudo run-{tool}`, and sudo's `VAR=value` now land on sudo's command, and every placeholder word after a
  wrapper the walk can't follow, `npx --package={pkg}`, `systemd-run --property={p}`, is found by rule 2's scan). MiMo I-2: rule
  E refuses everything after a package manager, and option words and the word after a literal option word after the
  other subcommand tools (R50-R56); L6 still loads. Minors: GLM M1 (R15 is rule A's; C's rows are R13, R14, R39), M2
  (`parts` passed in), M3 (the eleven exec words listed; the BROKER.md bullet split), M4 (`doas -C`, R57), M5 (`sshpass`,
  `rlwrap`, `chronic`, `entr`, `watchexec`, `mpiexec`, `mpirun`, `ccache`; R58); MiMo M-2 (the weak attribution
  mutation dropped; each break-it-once names rows that must fail), M-3 (`IsExecSubcommand` normalised, R60). Rule F's
  separate `VAR=value` clause from T67 round 4 is now rule A's (whole-word replacement covers it).
- **Brief round 2 (GLM r1 + MiMo r1, both not ready; folded 2026-12-01).** GLM I1 and MiMo 2 (rsync, fail closed):
  rule F reads popt's spellings: a value after any short cluster holding `e` or `M`, after `--rsh`, `--rsync-path`,
  `--remote-option` or a four-character-or-longer prefix of one (older popt abbreviates), attached with `=`, and dash
  words (R61-R64). GLM I2 (controller: a family pattern): `VersionedInterpreter` (a known interpreter name followed by
  digits, dots or dashes, optional `.exe`, case ignored) makes a versioned name an interpreter for rules C and D; `run`
  doesn't know it, so no script is located and every placeholder after it is refused (R66-R68; L16 shows `python3.12`
  keeps its located script). MiMo 1 (ssh `--`, fail closed): rule H's walk ends the options at `--` (it doesn't inherit
  `CheckSsh`'s skip); after `--` only the destination may hold a placeholder (R65, L15); `run`'s own `CheckSsh` gap goes
  to the proposed issue. MiMo 3: the package-manager break-it-once now expects R51-R53 only; R18 and R50 relabelled.
  Minors: GLM M1 and MiMo 4 (`command` in `ProgramRunners`, R69; the table row corrected), GLM M2 (`gem`, `composer`,
  `mamba`, `micromamba`, `docker-compose`, `podman-compose`, `ansible-playbook`, `nix-build`, `raku`, `groovy`,
  `coffee`, `ts-node`, `tsx`, `luajit` in `ProgramRunners`), M3 (the exec-word normalisation stated as fail closed), M4
  (`ld64.so.N`, R71), M5 and MiMo 5 (the ssh/sudo warnings and the over-refusal list extended), M6 (`doas -C`'s
  behaviour stated), M7 (R70 pins sudo's abbreviation), M8 and MiMo 8 (citations: T67's brief after the merge, the
  threat model's end); MiMo 6 (the report's inventory of existing templates completed), 7 (the private members
  named), 9 (the `find -exec` "reads past" difference declared), 10 (case ignored throughout), §6.7 (the docs tests
  named), §6.8 (the proposed issue's examples); GLM's ambiguity notes (the method returns the text and `Validate`
  throws it, `positions` materialised once, `Pattern.IsMatch("")`, sudo/doas clusters left to rule A). The Out of scope
  claim that no value can choose the program now reads "as far as the check knows the programs involved".
- **Brief round 3 (GLM r2 + MiMo r2, both not ready; folded 2026-12-01).** Controller rulings: (1) every name list
  (interpreters, launchers, package managers, and the programs of rules C to H) matches by family, one pattern stated
  once ("Name families"), which closes MiMo I-3 (versioned launcher names, `pip3.11`) as a class, and a family member
  `run` doesn't follow refuses everything after it (rule V, R84); (2) `bun`, `bunx` and `jshell` refuse every placeholder
  after them (GLM I1, MiMo I-1, I-2; R72-R75), and `rsync --config` is in rule F (MiMo I-4; R77); (3) the convergence
  rule is written into Scope: T68 claims precise coverage of named classes; a program outside them is a documented
  residual for a follow-up issue, a hole inside one is a defect. Minors folded: GLM M1 (`s`'s range), M2 (R78, R79
  isolate F's attached long options), M3 (clause (b)'s rows), M4 (`r` and `irb` interpreters; R80), M5 (`php -S`; R81),
  M6 (`ExtraExecWords` `ssh`, `build`, `kube`; R82; the rest residual), M7 (musl's `libc.so`; R83), M8 (docs wording:
  ssh's destination and option words, rsync `-M`, `sudo -g/-r/-t`, `runuser`/`valgrind`/`xvfb-run`), M9 (the `command`
  row), M10 (`BrokerTemplateValidator`), M12 (L16 in the over-refusal mutation), M13 (the residual list); MiMo M-1 (R51
  and R53's middle words outside `ExecSubcommands`), M-2 (`ssh -vl`, `runuser -u`, `wsl --cd` listed), M-3 (option
  names matched case-sensitively, as each tool does), M-4 (citations), M-5 (a "Changed in v0.3.3 (breaking)" pointer in
  BROKER.md). GLM M11 kept: the `.exe` part of the family pattern is the controller's stated form, harmless.
- **Brief round 4 (GLM r3 + MiMo r3, both not ready; folded 2026-12-01).** Holes inside claimed classes, folded fail
  closed under the convergence rule (kept). MiMo I1 (`find`): rules C and D read the word's walk region `R(k)`, so a
  word in find's expression after a completed `-exec … ;` group is find's (R87); inside a group, a placeholder that can
  be `;` or `+` is refused (R88). MiMo I2: `IsInterpreterLike` includes `Validation.IsInterpreterWord` (`python3.13t`,
  R85, L19), and the family pattern allows `run`'s ABI letters and a distribution suffix (`python3.12-dbg`, R86); a
  version must start with a digit, so `rm` and `node-gyp` stay out. MiMo I3 and GLM I4: `ExtraExecWords` gains `install`,
  `launch`, `plugin`, `set`, `apply`, `replace`, `patch`, `rsh`, `load`, `import` (R92-R96; L6 and L18 still load). GLM
  I1: R56 is now a row only the option clause refuses (`kubectl scale --replicas {n}`); the old shape is R91. GLM I2: the
  family-match mutation now expects R80 (R66-R68 are rule V's, relabelled). GLM I3: `dashWords` drops leading
  empty-matching segments before literal text too (`{a}-{b}`, R89, R90). GLM I5: an interpreter with a long option
  `run`'s table doesn't know in its option region, or fish's `-C`, refuses every placeholder after it (new member
  `IsKnownLongOption`; R97-R100; the over-refusals listed). Minors folded: GLM 1 and MiMo 2 (`bunx` out of the
  all-after list), GLM 2 (the ssh docs wording), 3 (Alpine's `libc.musl-*.so.1`, R102), 4 (`ExtraExecWords` matching
  stated), 5 (which names are exact and which are by family), 6 (release-note location; the `###` section and its
  link), 7 (L rows assert the parsed template), 8 (regexes built once), 9, 10 (rsync `-e=`/`-M--rsh=`), 11, 12, 13,
  14 (`:297`); MiMo 1 (rules F and H by family; `KnownProgramNames` gains `ssh`, `rsync`, `ShellAsUser`, `CodeRunners`,
  `BlockedCommands`), 3 (awk's code options corrected: no `-u`), 4 (R101 pins that the existing check decides first;
  `sudoedit` in the residual).
- **Brief round 5 (GLM r4 + MiMo r4, both not ready; folded 2026-12-01; convergence rule kept).** MiMo I-1: `dashWords`
  now skips only empty-able segments that may not start with `-`; a dash-allowed segment anywhere among the leading
  ones makes a dash word (general clause: an empty-able placeholder next to an option letter is part of that option;
  R103 `rsync {a}e {rsh}`, R104 `find . {a} -exec`; L21 loads). MiMo I-2 and GLM I1: rule D's unknown-option clause is
  now general: any option whose arity tswap doesn't know, short or long, anywhere in the region `run`'s walk passes
  over before the script, refuses every placeholder after the interpreter (new member `OptionRegionExplained` replaces
  `IsKnownLongOption`; fish's `-C` special case dropped; `--` is explained; R105-R110, L20). MiMo I-3: rule G's QEMU
  pattern takes `qemu-system-*` (R111), matching the docs. Minors: GLM M1 (the whole-check mutation excludes R101),
  M2 (`--`), M3 (`KnownProgramNames` stated once; `su` is in `ShellAsUser`), M4 (`PythonName` allows only `t`; the
  others fall to rule V), M5 (R112-R115), M6 (`wish` and fish clusters by the general clause; `--dparam`, R116), M7
  (three regexes), M8 (`s` once per interpreter position), M9 (residual names); MiMo M-1 (R51, R52 middle words outside
  every exec list), M-2 (the destination warning), M-3 (`doas -u`, `chroot --userspec`/`--groups`), M-4
  (`ProgramName`'s normalisation stated), M-5 (wsl's shell-mode command start), M-6 (the plain-program sentence no
  longer reads as a safety statement), M-7 (popt's abbreviation claim reworded), M-8 (rule D uses `P` = `R(k)`
  throughout).
- **Brief round 6 (GLM r5 + MiMo r5, both not ready; folded 2026-12-02; convergence rule kept).** Controller rulings:
  (1) new rule T, the general clause for trusted wrappers (an option whose arity `run`'s table doesn't know refuses
  every placeholder after the wrapper; member `WrapperOptionsExplained`), stated once for every trusted wrapper (GLM
  I-1; R117 flock, R118 chrt, R119 sudo `-c`, R120 an accepted over-refusal; L22 loads); (2) rule B now refuses every
  placeholder in wsl's option region and, when the walk finds no command, every placeholder after wsl (MiMo I-2; member
  `WslCommandStart`; R121-R123), replacing the `"x y"` sentinel; (3) one rule for table-less interpreters: `pwsh`,
  `powershell`, `deno` and `cmd` join the all-after list, the "reads past" probe and the dead `php -S` clause are gone,
  `OptionRegionExplained` is true for an empty region and only called for interpreters with a table (MiMo I-1); (4)
  **every break-it-once prediction was traced** through the rules and `run`'s walks and the list rewritten: the
  all-after mutation now names R41, R42, R43, R46, R72-R75 and I13; the dead `php -S` mutation is gone; the "rest of
  D" mutation no longer names I7 or I13; GLM I-2.3 is rebutted with the trace (`python3.12-dbg` doesn't match
  `[0-9._-]*`, so R86 does fail). Minors folded: GLM M-1 (rule C after subcommand tools stated), M-2 (`--dparam` in
  the docs), M-3 (`KnownProgramNames`' summary complete), M-4 (the broker's own find and chroot option lists), M-5
  (`+o` read as a cluster), M-7 (L19, L20 in the over-refusal mutation), M-8 (left for the residual issue); MiMo M-1
  (popt's cluster rule stated correctly), M-2 (prefixes counted with the `--`; `--dp` row R124), M-3 (rule F's docs
  wording narrowed to code-relevant values), M-4 (rule H is deliberately stricter than ssh's second pass), M-5
  (literal text; `P(k)` strictly below `k`). GLM M-6 (args JSON per row) is left to the implementer, as every row
  states its patterns. Members: ten (`WrapperOptionsExplained`, `WslCommandStart` added).
- **Brief round 7 (GLM r6 + MiMo r6, both not ready; folded 2026-12-02; convergence rule kept).** **The controller's
  round-6 note was wrong as written**, and both reviewers were right: "add sudo `-n`/`-E`/`-H`/`-k` to the table" could
  only mean `WrapperValued`, whose next word `WrappedCommand` and `CheckWrapper` skip as the option's value, so `run
  sudo -n bash -c …` would lose its inline-code refusal and `sudo -n ./deploy.sh {a}` would make `{a}` the walk's
  command, a fail-open regression in `run` itself; it also contradicted R120 and the rule-T break-it-once. Replaced by
  the design both reviewers converged on: a new private per-wrapper list `WrapperZeroArgFlags`, read only by
  `WrapperOptionsExplained` and only after `WrapperValued`; sudo's `-n -E -H -k -K` (and their long names, exact) as
  verified in sudo's `src/parse_args.c`; a cluster explained only when every letter is listed; `-e -i -s -l -v` left
  out; abbreviations and BSD `-c class` stay unknown; R120 moved to the Loads table (L23), new T rows R125, R126, R128
  (no command: refused, since sudo would start a shell; MiMo M4, GLM M2), L24; `WrapperValued` untouched. GLM I-1:
  rule B also covers `wsl`/`wslg` behind an untrusted wrapper (R129, R130; L25 loads), and `WslCommandStart` is null
  whenever `WalkWsl` ends (GLM M1; R131 pins the existing check deciding first). Minors folded: GLM M3 and MiMo M5
  (popt matches long options exactly; abbreviations are an accepted over-refusal), M4 (regex timeouts; the loader
  pattern without overlapping alternatives), M5 (`KnownProgramNames` a case-ignoring set), M6 (over-refusals and the
  message's remedy), M7 (residual names), M8 (the threat-model link), M9 (mutation lists completed), M10 (wording);
  MiMo M2 (wsl management operands removed from the residual: rule B covers them), M3 (rule F's chroot scan reads the
  broker's mirror list). Every break-it-once prediction was traced again after these changes.
- **Brief round 8 (GLM r7 + MiMo r7, both not ready; folded 2026-12-02; convergence rule kept).** GLM I-1: two more
  members, `IsTrustedWrapper` (reads `TrustedWrappers` through `ProgramName`) and `NamesWslOrWslg` (reads a word as
  `NameBashWord` does); twelve in all; the broker keeps no copy of either list, since a copy could drift fail-open;
  `WrapperOptionsExplained` is true for a position that isn't a trusted wrapper. GLM M-1 in the same edit: awk has no
  table (`OptionRegionExplained` is false for it), so the all-after mutation now predicts R43 and R72-R75 only. MiMo
  I-1 (controller: close by enumeration): `ExtraExecWords` became the per-tool `SubcommandExecWords`, enumerated from
  each non-package-manager subcommand tool's cited command reference (docker, podman, nerdctl, kubectl, oc, lxc, incus,
  flatpak, snap, machinectl, toolbox, distrobox); Scope now claims exactly that list; "outside the claimed classes" is
  gone from Out of scope, which names the residual subcommands instead; rows R132-R145, L26, L27. Minors folded: GLM
  M-3 and MiMo M-5 (`sudo -h`/`--host`, `-U`, `time -o` in the warning; L28), M-4 (timeout citation `:192`; timeouts
  count as a match; `WslCommandStart`'s `argv.Count` and argv-index return; placeholder words are never explained
  options), M-5 (`runlabel`, R135), M-6 (the breaking-change section lists the over-refused shapes), M-7 (`doas -n`),
  M-8 (R146, R147 pin sudo `-e`/`-l` as unknown); MiMo M-1 (`WrapperOptionsExplained` walks as `WrappedCommand` does,
  checking only option words), M-2 (taskset's clean words named), M-3 (argv index), M-6 (rsync destination warning),
  M-7 (wsl exec-command re-splitting in the residual). GLM M-2 (more sudo flags) not taken: optional, and R126 pins
  `-B` as unlisted. Every break-it-once prediction was re-traced after these changes.
- **Brief round 9 (MiMo r8 not ready, GLM r8 ready with Minors; folded 2026-12-02; convergence rule kept).** MiMo I-1:
  `oc observe` in oc's row (R148). MiMo I-2: the outbound halves `machinectl copy-from` and `lxc`/`incus` `export`
  (R149-R151). Completeness pass (controller item 2), done per tool against its cited reference, both directions of
  every file or copy verb and every subcommand that runs a caller-chosen command or hook: docker (added `save`,
  `export`, `pull`, `join`), podman (row stated on its own, without docker-only words: added `save`, `export`, `pull`,
  `scp`, `artifact`, `extract`, `service`, `secret`, `volume`), nerdctl (only implemented commands: dropped `import`,
  `plugin`, `context`, `service`, `config`, `secret`, `stack`, `deploy`; added `save`, `export`, `pull`), kubectl (added
  `edit-last-applied`, `set-last-applied`, `set-credentials`, `set-cluster`, `set-context`), oc (added `observe`,
  `policy`, `add-role-to-user`, `new-admin-kubeconfig`, `new-kubelet-bootstrap-kubeconfig`), lxc and incus (added
  `pull`, `export`, `remote`, `query`), flatpak (added `document-export`, `create-usb`), snap (added `remodel`,
  `download`, `import-snapshot`, `export-snapshot`, `restore`), machinectl (added `copy-from`, `edit`; the importctl
  verbs marked as systemd 255 and earlier, with `export-tar`, `export-raw`), toolbox (nothing to add), distrobox
  (dropped `export`, not a subcommand). Rows R148-R158 and their break-it-once. Minors folded: GLM M1 (working
  citations: podman's latest command list, snap's command list; rows trimmed to each reference), M2 (BROKER.md bullet 3
  names the table and its common shapes, a rule-T bullet, `docker run --rm -e K={v} img`), M3 (`pull`, `service`,
  `policy`, `join`, `remote` listed; the server-picking subcommands warned), M4 (`KnownProgramNames` declared once, as
  a case-ignoring set), M5 (`WslCommandStart` takes the spelling from `NameBashWord`; a subcommand tool with no row
  refuses everything after it, guarded by `EverySubcommandToolIsCovered`); MiMo M-1 to M-6 (`machinectl edit` R152,
  `oc policy` R153, `snap remodel` R154, `set-credentials` R155 and the exact-leaf sentence, machinectl and distrobox
  citations) and the ambiguities (the cluster letters are `WrapperZeroArgFlags`' only; a `-` word before `k` counts
  whether literal or not; chroot's scan skips unknown `--flag`s; R146 and R147 traced to rule T). Every break-it-once
  prediction was re-traced after these changes.
- **Brief round 10 (GLM r9 and MiMo r9 not ready, each on one more missing subcommand: `flatpak spawn`, and `push`
  for docker, podman and nerdctl; folded 2026-12-02).** Controller ruling: a blocklist of subcommands won't converge,
  so T68 is split along that seam (brief-writer rules, "Sizing and splitting"). This file is now **T68a**: the
  per-tool `SubcommandExecWords` table, its no-row clause, `EverySubcommandToolIsCovered`, the exact-leaf sentence and
  the completeness paragraph are removed; rule E keeps the package-manager, two-slot, `run`'s `ExecSubcommands` and
  option clauses (round 8 had also dropped round 2-7's `ExtraExecWords`; it is not restored). Rows refused only by the
  table (R82, R92, R93, R95, R132, R133, R135, R136, R139, R140, R142-R145, R148-R158) and their break-it-once lines
  moved to the new draft brief **T68b** (`docs/briefs/t68b-broker-subcommand-allowlist.md`, an allow-list of
  subcommand shapes), with the round-9 holes as more refusals there. Rows the exec-word normalisation still refuses
  (R94, R96, R134, R137, R138, R141: a literal `./x`, `deploy/x` or `…/x` names `x`) stay, relabelled, and pin that
  normalisation's break-it-once; R91 is relabelled to its option-word clause and joins that clause's mutation. Scope
  names subcommand tools beyond `run`'s exec words as T68b's, not a residual; BROKER.md bullet 3 lists only the exec
  words and tells operators to review other subcommands. Round-9 Minors not about the table, folded: GLM M-1 (`oc
  login {server}` is refused, the docs say so; R159), M-2 (R159 isolates the `P(k) + 2` slot, with a `P(k) + 1`-only
  mutation), M-8 (`KnownProgramNames` built on first use, `field ??=`, since a static initialiser after `:297` would
  read sets declared later), M-10's residual names (`importctl`, `distrobox-export`, `distrobox-host-exec`), M-11
  (`docker pull {image}`, `kubectl set image deploy/x app={tag}`, `docker run img … {a}` in the over-refusal list and
  the breaking section), M-12 (`cmd` in bullet 1); MiMo M-4 (ssh.c citation `:1145-1148`, `opt_terminated`
  `:1106-1107`). Moved to T68b with the table: GLM I-1, M-3 to M-7, M-9, M-10's subcommand items; MiMo I-1, M-1 to
  M-3. File ownership and the member count (twelve, plus `WrapperZeroArgFlags`) are unchanged apart from
  `SubcommandExecWords` leaving the broker's list.
- **Brief round 11 (GLM r10 + MiMo r10, both not ready on the same two split leftovers; folded 2026-12-02).** I-1 (both):
  the accepted-over-refusals paragraph still claimed refusals after `install`, `launch`, `plugin`, `set`, `apply`,
  `replace`, `patch`, `rsh`, `load`, `import`, `build`, `ssh` and `kube`, which rule E no longer has. Both clauses are
  gone, and the paragraph now says which subcommand shapes load and are T68b's. The breaking-section list draws only
  from the corrected paragraph, and docs bullet 3 names `docker build --file Dockerfile {ctx}` and `oc rsh pod {cmd}`
  as loading. I-2 (both): R56's `deploy/x` named the exec word `x`, so dropping the option clauses didn't free it; its
  target is now `deploy/web`, traced to the option clause alone. GLM minors: a drop-rule-A mutation (1), an IL2
  mutation for `OptionRegionExplained`'s value skip (2), `Inline` letters only in a `-` word (3), one regex per list
  declared after it (4), a thirteenth member `WrapperTakesValue` for chroot's valued options instead of a copy (5),
  `php -f` and `stdbuf -oL` as over-refusals (6), the sudo comment's bare spellings (7), the flock/chrt `run` gaps in
  the proposed issue (8). MiMo minors: `WslCommandStart` tests `.Kind == BashWord.Wsl` (M-1), flock's non-existent
  `--fd` is dropped (M-2). Sweep for references to the moved table, rows and words: see the round-11 reply.
- **Brief round 12 (MiMo r11; GLM r11 to be rerun; folded 2026-12-02).** MiMo I-a: rule F's chroot clause still
  described a broker-side `--userspec`/`--groups` copy, which contradicted round 11's `WrapperTakesValue`. Rule F now
  asks `Validation.WrapperTakesValue("chroot", option)` and copies nothing. The ownership row names only rule F's
  rsync/sudo/doas option spellings and rule H's seven allowed options. A sweep found no other broker-side chroot list:
  the remaining `--userspec`/`--groups` mentions are `WrapperTakesValue`'s summary, the Name families note that
  points to it, the docs warning and the history. Minors: the breaking-section
  phrase now reads "none of which is refused for a subcommand beyond `run`'s exec words" (M-1); the awk branch is
  cited as `GetBlockedInvocation`'s (M-2); `WslCommandStart` returns null for a family-only wsl word, so rule B
  refuses after it (M-3); BSD sudo's `-c`/`--login-class` is in the proposed issue (M-4); `perl -I`, `node -r` and
  `wsl -u` moved out of the over-refusals into a "real protections" sentence (M-5).
- **Brief round 13 (MiMo r12 not ready; GLM r12 ready with Minors; folded 2026-12-02).** MiMo I-1, controller ruling:
  rule C's find clause also refuses a placeholder in find's own expression whose pattern can match `!`, `(`, `)`, `;`
  or `+` (R160, a break-it-once; L17 and L21 traced, still load). A start-path operand (`find /srv {root} -exec …`)
  is not refused; the docs warn beside `sudo -u {user}`: it widens the files searched and runs no caller code. MiMo
  I-2, controller ruling: rule F's rsync spellings become the list `RsyncRefusedLong`, checked against rsync 3.5.2's
  `--help` and `options.c`. It adds the files rsync reads (`--password-file`, `--files-from`, `--exclude-from`,
  `--include-from`, `--filter`, `--early-input`, `--read-batch`) and, fail closed, the folders and files it reads
  from or writes (`--compare-dest`, `--copy-dest`, `--link-dest`, `--backup-dir`, `--temp-dir`, `--partial-dir`,
  `--log-file`, `--write-batch`, `--only-write-batch`, `--confine-root`). The short letters `T` (`--temp-dir`) and
  `f` (`--filter`) join `e` and `M`. Exact rsync options that are prefixes of a listed one (`--exclude`,
  `--include`, `--partial`, `--backup`) are excepted, pinned by L29. R161, R162, break-it-once lines. MiMo minors:
  flock `--fd` back in the proposed issue with a version note (M-1), `longOptionStrcmp` (M-2), the `dashWords`
  wording (M-3), the walk table's awk citation (M-4). GLM minors: rule B's "any position `q' < q`" (1), ssh's
  separate value may have literal text around it, L30 (2), rule T's "by family" dropped because rule V covers it, and
  rule B's family match is the generic matcher (3), citations `:729-775` and `:840-841` (4), R127 explained as never
  assigned (5), `KnownProgramNames`' summary says `SubcommandTools` is a subset, and more interpreters are named in
  the proposed issue (6).
- **Brief round 14 (MiMo r13; folded 2026-12-02).** MiMo I-1: GNU find's list operator `,` joins rule C's
  find-expression characters (R163, a break-it-once; L17 and L21 traced, still load). Checked against find(1)'s
  OPERATORS (GNU findutils 4.10): the bare-character operators are `(`, `)`, `!`, `,` (with `;`/`+` ending a group),
  and `-not`, `-a`, `-and`, `-o`, `-or` start with `-`, so the dash-word clause already covers them; the brief says
  so. Minors: R164 (`-af`) and R165 (`--files-from=`) isolate the `f` letter and a file-read sibling (1); every
  pattern probe is wrapped and a timeout counts as a match, stated once under "Probes" (2); a fourteenth member
  `IsFindExecOption` replaces the broker's copy of find's group options (3); the docs warning names find's
  `--files0-from` and rsync's `--copy-as`/`--chown`/`--usermap`/`--groupmap` (4); the rsync exception reads "whose
  option name (before any `=`)" (5); "Drop rule F" names R161, R162, R164, R165 (6); `command` appears in one walk
  table row only (7); `R(k)` takes the greatest `find` position.
- **Brief round 15, final (MiMo r14 ready once I-1 is folded; GLM r14 ready; folded 2026-12-02).** MiMo I-1: rsync's
  `master` adds `--compare-dest-per-dir`, `--copy-dest-per-dir` (`options.c:789-790`) and `--placement-log` (`:823`),
  now in `RsyncRefusedLong` (R166; the rsync break-it-once line extended; "Drop rule F" names R166). The list is pinned:
  "checked against rsync 3.5.2 and rsync's `master` source of 2026-12-02. An rsync option added later is unknown and
  is a residual: recheck the list when upgrading", in the constant's comment, in BROKER.md and in the residual list.
  Minors: the rsync exception names its four spellings as the complete set (M-1); `R(k)` tests `find` as
  `RunsALaterWord` does, with family members left to rule V (M-2); `dashWords` is an ordered procedure (M-3); a
  placeholder word's literal text is defined for rule D's probe (M-4); the report's inventory adds
  `BrokerTemplateConfigTests` `:208`, `:306` and `:670` (M-5). The code review checks this fold; no further brief round.
- **Implementation rulings, code review round 1 (MiMo r1 on f80aee1; coordinator, 2026-12-02).** (1) Rules E, F and H
  read a placeholder word's **literal text** (its literal segments joined, as round 15 M-4 defined it for rule D) in
  every "starts with" option test, not the raw word or its first segment: `rsync {a}--rsh={x}` with `a` matching `""`
  became `rsync --rsh=<command>`, a fail-open hole. Fail closed: a word whose literal text starts with `-` after an
  argument segment counts as an option word. Rows R168-R171, break-it-once lines above. chroot's leading-positional scan
  keeps the raw word on purpose: a placeholder-led word there is taken as the folder and refused (fail closed). (2)
  `--rrsync-log-file` (rsync `master` `options.c:821`, `POPT_ARGFLAG_DOC_HIDDEN`, a log file rsync writes) joins
  `RsyncRefusedLong` (R167). The whole of master's option table (commit 4da56401d840, 2026-12-02), `DOC_HIDDEN` entries
  included, was rescanned for options taking a value: no other one names a command, a file or a folder (the rest take a
  number, a size, a mode (`--chmod-dest`), a marker file name (`--skip-dir-with`), a name list, a format, a charset, an
  algorithm, a time or socket options; `--copy-as`, `--chown`, `--usermap`, `--groupmap` pick a user or group and are
  warned in BROKER.md).
