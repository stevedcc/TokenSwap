# Brief T68: a broker template can't let a caller choose the program or the code that runs (split from T67)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.3.3. No issue: found while writing T67 (owner ruling 2026-12-01: fix it in 0.3.3, no separate issue). Split
out of brief T67 (its Task 7, through T67's review round 4) by controller ruling, 2026-12-01, so that this one task stops
reopening T67.

**Base and order.** Branch `brief/t68` starts at `origin/main` a4ddda0; every citation is at a4ddda0. **Build this brief
only after brief T67's implementation has merged into `origin/main`**: it needs T67's Task 3 (the broker's
`BashLauncherRefusal` check, which this brief's `Check` relies on) and shares files with T67's Tasks 2 and 3 (below).
Before starting: `git fetch origin && git merge origin/main` into `brief/t68` (a merge, AGENTS.md; stop and report on a
conflict), then find each place by the member named, since T67 moves lines in `Validation.cs` (one line at `:947`),
`BrokerTemplatePolicy.cs` (a check after `:265-266`), `BrokerTemplateConfigTests.cs`, `docs/BROKER.md` (`:723`) and
`docs/broker-threat-model.md` (`:529-531`). If T67 hasn't merged, stop and report.

Read AGENTS.md and CLAUDE.md first, then: `docs/briefs/t67-follow-ups.md` on `origin/main` (Task 3, the broker check
this builds on); `TswapCore/Validation.cs` (`ProgramPositions` and `WrappedCommand` `:260-327`, `CodeRunners`
`:531-532`, `FindExecOptions` `:537-538`, `Wrappers` `:542-553`, `SshValued` `:560`, `CheckInterpreter`'s awk branch
`:728-775`, `BashLauncherRefusal` to `BashLauncherWalk` `:824-1057`, `WrapperValued` to `ExecSubcommands` `:1078-1117`,
`CheckWrapper` `:1125-1215`, `WalkWsl` `:1321-1376`, `TrustedWrappers` `:1436-1438`, `IsInterpreter` `:1496-1499`,
`CheckSsh` `:1703-1732`, `CheckInterpreter` `:1735-1790`, `ProgramName` `:1829-1836`);
`TswapCore/Broker/Templates/BrokerTemplatePolicy.cs:220-310` (`Validate`, `parts` `:282-301`);
`TswapCore/Broker/Templates/BrokerTemplateCalls.cs:375-390` (`allow_leading_dash` per call, `:383`); the tests
`BrokerTemplateConfigTests` (`Refused` `:72-76`, `:242-268`, `WslArg`), `BrokerTemplateCallTests.cs:30-45`, `:417`,
`BrokerSandboxTests.cs:570`; `docs/BROKER.md:690-770`; `docs/broker-threat-model.md:520-535`.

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

## File ownership

| File | Also edited by | What this brief changes |
|---|---|---|
| `TswapCore/Validation.cs` | T67 Task 2 (`:947`, one call) | seven new `internal` members after `ProgramPositions` (`:296`); nothing else |
| `TswapCore/Broker/Templates/BrokerTemplatePolicy.cs` | T67 Task 3 (a check after `:265-266`) | a new check after the unused-argument check (`:303-304`), a private method and two private sets |
| `TswapTests/BrokerTemplateConfigTests.cs` | T67 Task 3 (new rows) | new theories |
| `docs/BROKER.md` | T67 Task 3 (a bullet after `:723`) | `:722` and new bullets after T67's |
| `docs/broker-threat-model.md` | T67 Task 3 (a sentence at `:529-531`) | a sentence after T67's |

## What is wrong

`BrokerTemplatePolicy.Validate` refuses a placeholder in argv[0] (`BrokerTemplatePolicy.cs:238-239`) and checks the rest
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
`BrokerTemplatePolicy`: the package managers among `SubcommandTools` (rule E), the option values of rule F, the seven
`ssh` options whose separate values are allowed (rule H), and the launchers `run` doesn't model (rule G).

| Form | How `run`'s walk finds the command | A placeholder there |
|---|---|---|
| argv[0] | itself | refused already (`BrokerTemplatePolicy.cs:238`) |
| trusted wrappers (`TrustedWrappers` `:1436-1438`: sudo, doas, timeout, nice, nohup, setsid, time, stdbuf, ionice, flock, chroot, taskset, chrt) | `WrappedCommand` (`:304-327`): options skipped, the `WrapperValued` options' values skipped (`:1078-1103`), a leading positional for timeout, flock, chroot, taskset, chrt (`:1107-1108`), `sudo VAR=value` skipped (`:319-320`) | at the command, or in a word that would stand at the command if the caller filled it whole (sudo's `VAR=value`): refused (rule A); a word whose option name the caller picks: refused (rule C); `sudo -D/--chdir/-R/--chroot`, `chroot`'s folder, `doas -C`: refused (rule F); other option values (`sudo -u {user}`, `timeout -s {sig}`, `nice -n {n}`, `timeout {secs}`): allowed |
| other wrappers in `Wrappers` (`:542-553`), except the trusted ones, the subcommand tools and `wsl`/`wslg`: npx, pnpx, bunx, uvx, strace, ltrace, valgrind, xvfb-run, dbus-run-session, systemd-run, firejail, bwrap, unshare, nsenter, caffeinate, unbuffer, exec, command, runuser | options not known completely: `BashLauncherWalk` rule 2 checks every later word for a bash name (`:1043-1046`) | **every** placeholder word after it: refused (rule A: replaced whole by `bash.exe`, every such word is found by that scan, embedded or not: `npx --package={pkg} tool`, `systemd-run --property={p} ./x`) |
| subcommand tools (`SubcommandTools` `:1111-1114`) | an option before the subcommand: every later word (rule 3, `:1031-1033`); an `ExecSubcommands` word (`:1116-1117`: run, exec, x, dlx, shell, enter, debug, attach, start, create, compose) right after the tool: every word after it; another subcommand: no program; the walk reads only the word right after the tool (`:1031-1035`) | package managers (npm, pnpm, yarn, uv, poetry, pipenv, pdm, hatch, conda, pixi, bundle): every placeholder after the tool, refused (a package's install scripts are code). The others (docker, podman, nerdctl, kubectl, oc, lxc, incus, flatpak, snap, machinectl, toolbox, distrobox): refused in the first two words after the tool, in any word after a literal exec subcommand anywhere after the tool, in an option word (`--kubeconfig={cfg}`) and in the word after a literal option word (`-f {f}`, `--kubeconfig {cfg}`) (rule E) |
| `find -exec`/`-execdir`/`-ok`/`-okdir` (`:537-538`) | the word after the option, up to `;` or `+` | refused (rule A); a dash-capable word in find's expression: refused (rule C) |
| taskset with an option it wouldn't accept as written (`TasksetOptionsUnclean`) | every later word | refused (rule A) |
| `wsl` / `wslg` (`WalkWsl` `:1321-1376`) | after `-e`/`--exec`/`--` or `--shell-type none` | at the command: refused (rule A); an option's value: refused (rule B: wsl.exe splits a value with a space) |
| `command -v` | no program | (`command` is an untrusted wrapper: rule A's scan, as above) |
| `ssh` (`CheckSsh` `:1703-1732`, `SshValued` `:560`) | option clusters until a valued letter (value attached or next); the first other word is the destination; any word after it is a remote command, refused already by `CheckSsh` | **every** placeholder word after `ssh`, except the destination (if no value of it can start with `-`) and a separate value word right after a literal `-l`, `-p`, `-i`, `-L`, `-R`, `-D` or `-W`: refused (rule H). So `-oProxyCommand={x}`, `-o ProxyCommand={x}`, `-o {opt}`, `-o{opt}`, `-F {cfg}`, `-J {jump}`, `-I {lib}`, `-p{port}` (attached) are all refused |
| `rsync` (in no `run` set) | not followed (a plain program to `run`) | the value of `-e`/`--rsh`/`--rsync-path` in any spelling, or a dash-capable word: refused (rule F) |
| an interpreter (`IsInterpreter` `:1496-1499`: `python*`/`pypy*`, the `Interpreters` table `:503-526`, awk names, pwsh, powershell, cmd, deno) | its script by `run`'s inline-code walks (`CheckInterpreter` `:1735-1790`, the awk branch `:728-775`); `pwsh`, `powershell`, `deno` refuse an input path anywhere after them (`:808-811`, `:1671`) | at or before the script: refused (rule D); after it, the script's arguments, allowed unless dash-capable (rule C); where the script can't be located (`python -m`; pwsh, powershell, deno): every placeholder after it refused; **after awk, gawk, mawk, nawk or expect: every placeholder refused** (they read options, and further program files, after the first one: `-f`, `--file=`, `-i`, `-u`, `-e`, `--source=`, expect's `-f`, `-c`) |
| a launcher `run` doesn't model (rule G's list) | not followed | every placeholder after it: refused (rule G) |
| any other program | none: its later words are its arguments | allowed, dash or not (declared residual, controller ruling 2026-12-01) |

## Design

Seven new `internal` members in `Validation.cs`, after `ProgramPositions` (`:296`), reading existing sets only:

```csharp
/// <summary>Brief T68: whether <paramref name="word"/>, at a program position, runs a later word or reads options that
/// decide where its command starts: <c>find</c>, or a <see cref="Wrappers"/> name.</summary>
internal static bool RunsALaterWord(string word) =>
    ProgramName(word) is var p && (p.Equals("find", StringComparison.OrdinalIgnoreCase) || Wrappers.Contains(p));

/// <summary>Brief T68: an interpreter <c>run</c> checks for inline code (<see cref="IsInterpreter"/>).</summary>
internal static bool IsInterpreterWord(string word) => IsInterpreter(ProgramName(word));

/// <summary>Brief T68: awk (<see cref="AwkNames"/>) or expect.</summary>
internal static bool IsAwkOrExpect(string word) =>
    ProgramName(word) is var p && (AwkNames.Contains(p) || p.Equals("expect", StringComparison.OrdinalIgnoreCase));

/// <summary>Brief T68: a tool with subcommands (<see cref="SubcommandTools"/>).</summary>
internal static bool IsSubcommandTool(string word) => SubcommandTools.Contains(ProgramName(word));

/// <summary>Brief T68: a command-running subcommand (<see cref="ExecSubcommands"/>), the word normalised as a
/// program name is (<c>run.</c> and <c>/x/run</c> are <c>run</c>).</summary>
internal static bool IsExecSubcommand(string word) => ExecSubcommands.Contains(ProgramName(word));

/// <summary>Brief T68: <see cref="ProgramName"/>, for the broker's own lists.</summary>
internal static string ProgramNameOf(string word) => ProgramName(word);

/// <summary>Brief T68: whether ssh's option letter <paramref name="letter"/> takes a value (<see cref="SshValued"/>).</summary>
internal static bool SshTakesValue(char letter) => SshValued.Contains(letter);
```

In `BrokerTemplatePolicy.Validate`, after the unused-argument check (`:303-304`), a call of a new private
`ProgramPlaceholderRefusal(IReadOnlyList<string> argv, IReadOnlyList<IReadOnlyList<(string Text, bool IsArg)>> parts,
IReadOnlyDictionary<string, BrokerTemplateArg> args)` (the `parts` built at `:282-301`, so each word's segments are
known). Definitions:
- `placeholderWords`: the indices `i >= 1` whose `parts[i]` holds an argument segment.
- `dashWords`, those of them whose **option name** a caller's value can choose: (a) the literal text before the word's
  first argument segment starts with `-` and holds no `=` (`-{flag}`, `--{name}`, `-v{x}`, `-o{opt}`); or (b) the word
  has no literal text before some argument segment that allows a leading dash, every argument segment before that one
  having a pattern that matches `""` (`{a}{b}`, `{a}` matching `""`, `{b}` dash-allowed). A word such as `--name={who}`
  is not a dash word: its option is the template's literal. That alone never makes such a word safe: rules A, E, F, H and the awk/expect clause of D refuse option values that run code or choose a program whatever their spelling.
- `Check(a) = Validation.GetBlockedInvocation(a) ?? Validation.BashLauncherRefusal(a, windows: false, probe: null)`
  (T67 Task 3 guarantees `Check(argv)` is null here).
- `W(k, w)`: argv with **word** `k` replaced whole by `w` and every other placeholder word replaced whole by `arg`.
- `positions`: `Validation.ProgramPositions(argv)`; `P(k)`: the greatest position in it below `k`.

The first `k` (ascending) for which any rule holds is refused:

- **A, a program position:** `Check(W(k, "bash.exe"))` is not null. (A word that stands at a program position, or
  would if the caller filled it whole, takes `bash.exe`, which `run`'s off-Windows rule refuses. Whole-word
  replacement also catches a placeholder embedded in a word, `sudo run-{tool} x`, and sudo's `VAR=value` operand,
  `sudo {v}={x} ./deploy.sh` and `sudo BRANCH={b} ./deploy.sh`, which `WrappedCommand` skips at `:319-320`: filled whole
  it is sudo's command. And every word after a wrapper whose options the walk doesn't follow, `npx --package={pkg}
  tool` and `systemd-run --property={p} ./x` included: `BashLauncherWalk` rule 2 scans each later word for a bash name,
  `:1043-1046`, and the whole word is now one.)
- **B, a value wsl.exe would split:** `Check(W(k, "x y"))` is not null.
- **C, a caller-chosen option after a wrapper, `find` or an interpreter:** `k` is in `dashWords` and `argv[P(k)]` has
  `RunsALaterWord` or `IsInterpreterWord`.
- **D, an interpreter's script, module or code:** `argv[P(k)]` has `IsInterpreterWord`, and: `IsAwkOrExpect(argv[P(k)])`
  (every placeholder after awk or expect); or, with `T(j)` = argv with every placeholder word as `arg` and word `j` as
  `/dev/stdin`: the script index `s` (the smallest `j > P(k)` whose word doesn't start with `-` or `+` and for which
  `Check(T(j))` is not null) doesn't exist, or the interpreter reads past its script (`Check` of argv with every
  placeholder word as `arg` and `/dev/stdin` appended is not null), or `k <= s`.
- **E, after a tool with subcommands:** `argv[P(k)]` has `IsSubcommandTool`, and: `ProgramNameOf(argv[P(k)])` is in the
  broker's `PackageManagers` set (npm, pnpm, yarn, uv, poetry, pipenv, pdm, hatch, conda, pixi, bundle; ignoring case);
  or `k` is `P(k) + 1` or `P(k) + 2`; or a literal word at any position after `P(k)` has `IsExecSubcommand`; or word
  `k`'s text starts with `-`; or word `k - 1` is a literal word starting with `-`.
- **F, an option value that picks a folder, a configuration or a command:** `argv[P(k)]` is `sudo` and word `k` is the
  value of `-D`, `--chdir`, `-R` or `--chroot` (the next word, or attached: `-D{d}`, `--chdir={d}`); or `argv[P(k)]` is
  `chroot` and `k` is its leading positional (its first word that isn't an option or an option's value,
  `WrapperValued["chroot"]` `:1093`); or `argv[P(k)]` is `doas` and word `k` is the value of `-C` (a configuration
  file; next word or attached); or `argv[P(k)]` is `rsync` and word `k` is the value of `-e`, `--rsh` or
  `--rsync-path` (next word, or `-e{x}`, `--rsh={x}`, `--rsync-path={x}`) or is in `dashWords`.
- **G, a launcher `run` doesn't model (known-launcher list; controller ruling 2026-12-01):** some position `q < k` in
  `positions` has `ProgramNameOf(argv[q])` in the broker's `ProgramRunners` set (ignoring case): `prlimit`, `setpriv`,
  `capsh`, `setarch`, `arch`, `linux32`, `linux64`, `chpst`, `envdir`, `envuidgid`, `softlimit`, `setuidgid`, `setlock`,
  `fakeroot`, `fakechroot`, `eatmydata`, `faketime`, `nocache`, `tsocks`, `torsocks`, `proxychains`, `proxychains4`,
  `gdb`, `lldb`, `apptainer`, `singularity`, `systemd-nspawn`, `cgexec`, `numactl`, `runcon`, `sg`, `newgrp`, `pkexec`,
  `pip`, `pip3`, `run0`, `please`, `run-parts`, `catchsegv`, `toybox`, `tmux`, `screen`, `at`, `batch`, `wine`, `proot`,
  `box64`, `box86`, `flatpak-spawn`, `nix`, `nix-shell`, `guix`, `pipx`, `rye`, `nu`, `scp`, `sftp`, `sshpass`,
  `rlwrap`, `chronic`, `entr`, `watchexec`, `mpiexec`, `mpirun`, `ccache`, `java`, `dotnet`, `mono`, `go`, `cargo`; a
  user-mode emulator (`^qemu-[a-z0-9_]+(-static)?$`); and the dynamic loader (`^ld([-.][a-z0-9_-]+)*\.so(\.[0-9]+)*$`,
  which takes `ld-linux-x86-64.so.2`, `ld-musl-x86_64.so.1`, `ld.so` and `ld-2.31.so`). Both patterns with
  `RegexOptions.IgnoreCase | CultureInvariant`. (`positions` holds such a word because `ProgramPositions` yields every
  program it reaches before stopping at a non-wrapper.) The other launchers the controller named are covered by
  `run`'s sets: `xargs`, `parallel` refused outright (`CodeRunners`, through `GetBlockedInvocation` at `:265`);
  `flock`, `nohup`, `setsid` trusted wrappers (A, C); `systemd-run`, `unshare`, `nsenter`, `firejail`, `bwrap` rule A;
  `docker`/`podman`/`kubectl exec` rule E; `ssh` rule H; `rsync -e` rule F.
- **H, after ssh:** `argv[P(k)]` is `ssh` (`ProgramNameOf`, ignoring case). Walk ssh's words as `CheckSsh` does
  (`:1706-1728`: an option word is a cluster of letters until one with `SshTakesValue`, whose value is the rest of the
  word or the next word; `--` ends the options; the first other word is the destination). Word `k` is allowed only
  when it is the destination and not in `dashWords`, or when it is a whole separate value word right after a literal
  word that is exactly `-l`, `-p`, `-i`, `-L`, `-R`, `-D` or `-W`. Every other placeholder word after `ssh` is refused:
  an option word holding a placeholder (attached values, `-oProxyCommand={x}`, `-o{x}`, `-p{port}`), the value of `-o`
  in every spelling (`-o ProxyCommand={x}`, `-o "Key Value"`; ssh_config(5) keys are case-insensitive and include
  `ProxyCommand`, `LocalCommand`, `PermitLocalCommand`, `KnownHostsCommand`, `Match exec`, `RemoteCommand`,
  `ProxyJump`, `PKCS11Provider`, `SecurityKeyProvider`, `Include`), and the values of `-F`, `-J`, `-I`, `-S`, `-E`,
  `-B`, `-b`, `-c`, `-e`, `-m`, `-O`, `-P`, `-Q`, `-w`.

Refusal, through `Ex`: `$"argv[{k}] ('{BrokerPolicy.Printable(argv[k])}') holds a placeholder where a caller's value could
choose the program or the code that runs (a program position, an interpreter's script, a word that decides where a
command starts or what it loads, or a word after a program the check can't follow). Write it as a literal."`. The
sentinels never reach a message.

**Accepted over-refusals (fail closed):** a sentinel or a positional rule can refuse a word that no value of its pattern
could misuse: `npx tool {a}`, `docker run img deploy {a}`, `npm install {pkg}`, `npm view {pkg}`, `kubectl get {res}`,
`kubectl get pods -n {ns}`, `docker tag {a} {b}`, `docker compose up {svc}`, `docker start {c}`, `kubectl create
secret generic {name}`, `awk -f prog.awk {file}`, `pwsh -File ./x.ps1 {a}`, `python3 -m tool {a}`, `deno run x.ts {a}`,
`sudo BRANCH={b} ./deploy.sh` (pass it through the template's `env`), `ssh -p{port} host` (write `-p {port}`). The
operator writes the word as a literal or calls a script of their own that takes the value. **Unknown programs stay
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
| R11 | `["/usr/bin/wsl", "-d", "{distro}", "-e", "./deploy.sh"]` | 2 | B |
| R12 | `["/usr/bin/wsl", "-e", "{prog}"]` | 2 | A |
| R13 | `["/usr/bin/timeout", "{opt}", "5", "./deploy.sh"]`, `opt` dash-allowed | 1 | C |
| R14 | `["/usr/bin/find", ".", "-name", "{pat}"]`, `pat` dash-allowed | 3 | C |
| R15 | `["/usr/bin/sudo", "-{flag}", "./deploy.sh", "{a}"]` | 1 | A (whole word at sudo's command) |
| R16 | `["/usr/bin/uv", "tool", "run", "{x}"]` | 3 | E |
| R17 | `["/usr/bin/docker", "container", "run", "img", "{cmd}"]` | 4 | E (exec word) |
| R18 | `["/usr/bin/npm", "install", "{pkg}"]` | 2 | E (package manager) |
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
| R50 | `["/usr/bin/npm", "install", "--save-dev", "{pkg}"]` | 3 | E (package manager) |
| R51 | `["/usr/bin/npm", "install", "x", "{pkg}"]` | 3 | E (package manager) |
| R52 | `["/usr/bin/uv", "tool", "install", "{pkg}"]` | 3 | E (package manager) |
| R53 | `["/usr/bin/poetry", "add", "x", "{dep}"]` | 3 | E (package manager) |
| R54 | `["/usr/bin/kubectl", "get", "pods", "--kubeconfig={cfg}"]` | 3 | E (option word) |
| R55 | `["/usr/bin/kubectl", "get", "pods", "--kubeconfig", "{cfg}"]` | 4 | E (after an option word) |
| R56 | `["/usr/bin/docker", "build", "-f", "{f}", "."]` | 3 | E (after an option word) |
| R57 | `["/usr/bin/doas", "-C", "{conf}", "./deploy.sh"]` | 2 | F |
| R58 | `["/usr/bin/sshpass", "-e", "{prog}"]` | 2 | G |
| R59 | `["/usr/bin/docker", "{sub}", "img"]` | 1 | E (slot) |

Interpreters, in the same theories:

| # | argv | k | Rule |
|---|---|---|---|
| I1 | `["/bin/bash", "{script}"]` | 1 | D |
| I2 | `["/usr/bin/python3", "{m}"]` | 1 | D |
| I3 | `["/usr/bin/python3", "-m", "{mod}"]` | 2 | D (no script: `-m` ends the walk) |
| I4 | `["/usr/bin/node", "{f}"]` | 1 | D |
| I5 | `["/usr/bin/perl", "{f}"]` | 1 | D |
| I6 | `["/usr/bin/ruby", "{f}"]` | 1 | D |
| I7 | `["/usr/bin/pwsh", "-File", "{f}"]` | 2 | D |
| I8 | `["/usr/bin/awk", "-f", "{f}", "data.txt"]` | 2 | D |
| I9 | `["/usr/bin/perl", "-M", "{mod}", "./x.pl"]` | 2 | D (before the script) |
| I10 | `["/usr/bin/sudo", "-u", "deploy", "/usr/bin/python3", "{s}"]` | 4 | D |
| I11 | `["/usr/bin/timeout", "5", "/bin/bash", "{s}"]` | 3 | D |
| I12 | `["/usr/bin/find", ".", "-exec", "/bin/bash", "{s}", ";"]` | 4 | D |
| I13 | `["/usr/bin/pwsh", "-File", "./x.ps1", "{a}"]` | 3 | D (reads past its script; accepted over-refusal) |
| I14 | `["/usr/bin/python3", "-m", "tool", "{a}"]` | 3 | D (accepted over-refusal) |
| I15 | `["/usr/bin/awk", "-f", "prog.awk", "{opt}"]`, `opt` dash-allowed | 3 | C, D |
| I16 | `["/usr/bin/expect", "-f", "s.exp", "{opt}"]`, `opt` dash-allowed | 3 | C, D |

Loads:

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
| IL1 | `["/bin/bash", "./deploy.sh", "{a}"]` |
| IL2 | `["/usr/bin/python3", "-W", "ignore", "./x.py", "{a}"]` |
| IL4 | `["/usr/bin/sudo", "/usr/bin/node", "./x.js", "{a}"]` |
| IL5 | `["/usr/bin/find", ".", "-exec", "/bin/bash", "./x.sh", "{a}", ";"]` |

Break it once (each in the commit message):
- Drop the whole check. Every R and I row must fail.
- Rule A with segment replacement (each argument segment replaced, literal text kept) instead of the whole word. R47,
  R48 and R49 must fail.
- Drop rule B. R11 must fail.
- Drop rule C. R13, R14 and R39 must fail.
- Drop rule D's awk/expect clause. R41, R42, R43 and R46 must fail.
- Drop the rest of rule D (keep the awk/expect clause). I1-I7 and I9-I14 must fail.
- In rule D, refuse only `k == s`. I9 must fail.
- Drop rule D's "reads past" test. I13 must fail.
- In rule D, refuse every placeholder after any interpreter. IL1, IL2, IL4, IL5, L13 and L14 must fail.
- Drop rule E's package-manager clause. R18, R50, R51, R52 and R53 must fail.
- Drop rule E's two-slot clause. R59 must fail.
- Drop rule E's exec-word clause. R17 must fail.
- Drop rule E's two option clauses. R54, R55 and R56 must fail.
- `IsExecSubcommand` without `ProgramName`. A row R60, `["/usr/bin/docker", "container", "/x/run", "img", "{cmd}"]`
  (k 4, rule E), must fail.
- Drop rule F. R19, R21, R32, R33 and R57 must fail.
- Drop rule G. R22-R25, R34-R36, R40 and R58 must fail.
- Drop rule H. R26, R28, R29, R30, R31 and R45 must fail.
- In rule H, allow every valued option's separate value. R26, R28-R30 and R45 must fail.
- Make every word whose literal text starts with `-` a dash word. L13 and L14 must fail.
- Drop clause (b) of `dashWords`. R39 must fail.

If an existing broker test's template is now refused, stop and list it.

## Docs

- `docs/BROKER.md:722`, "`{arg}` placeholders are allowed in `argv[1..]` only." becomes "`{arg}` placeholders are
  allowed in `argv[1..]` only, and only where they can't choose the program or the code (below)."
- `docs/BROKER.md`, after T67's bullet after `:723`, these bullets:
  - "A placeholder may not stand where a caller's value could choose the program or the code that runs: a wrapper's
    command (`timeout 5 {prog}`, `sudo {prog}`, `find -exec {prog}`, `wsl -e {prog}`), including a word that would be
    the command if the caller filled it (`sudo {v}={x} ./x`, `sudo run-{tool} x`); an interpreter's script, module or
    anything before its script (`bash {script}`, `python3 -m {mod}`, `perl -M {mod} x.pl`); and anything after `awk`,
    `expect`, `pwsh`, `powershell` or `deno`."
  - "Nor after a wrapper whose options the check doesn't follow (`npx`, `strace`, `bwrap`, `systemd-run`, `unshare`,
    `nsenter`, `firejail`, …) or a launcher it knows (`prlimit`, `setpriv`, `fakeroot`, `gdb`, `qemu-*`, the dynamic
    loader, `java`, `dotnet`, `go`, `cargo`, `pip`, `scp`, `sftp`, `sshpass`, `tmux`, …), nor after a package manager
    (`npm`, `pnpm`, `yarn`, `uv`, `poetry`, `pipenv`, `pdm`, `hatch`, `conda`, `pixi`, `bundle`)."
  - "After another tool with subcommands (`docker`, `podman`, `kubectl`, …): not in the first two words after it, not
    in an option word or the word after one (`--kubeconfig={cfg}`, `-f {f}`), and not anywhere when one of `run`,
    `exec`, `x`, `dlx`, `shell`, `enter`, `debug`, `attach`, `start`, `create`, `compose` follows the tool."
  - "Values that pick a folder, a configuration or a command: `sudo -D`/`--chdir`/`-R`/`--chroot`, `chroot`'s folder,
    `doas -C`, `rsync -e`/`--rsh`/`--rsync-path`, and `wsl`'s option values. After `ssh`, only the destination and a
    separate value after `-l`, `-p`, `-i`, `-L`, `-R`, `-D` or `-W` may be a placeholder (write `-p {port}`, not
    `-p{port}`); those still let the caller pick the remote account (`-l`) and open forwards or a stdio tunnel through
    the remote side (`-L`, `-R`, `-D`, `-W`): allow them only if that is intended."
  - "A value that can start with `-` (`allow_leading_dash`, or a word such as `-{flag}`) is refused after a wrapper,
    `find`, an interpreter, `ssh` or `rsync`. The check fails closed, so it also refuses some templates no value of the
    argument's pattern could misuse (`npx tool {a}`, `docker run img deploy {a}`, `npm install {pkg}`, `kubectl get
    pods -n {ns}`, `docker tag {a} {b}`, `awk -f prog.awk {file}`, `pwsh -File ./x.ps1 {a}`, `python3 -m tool {a}`,
    `deno run x.ts {a}`, `sudo BRANCH={b} ./x`: use the template's `env` there): write such a word as a literal, or
    call a script of your own that takes the value."
  - "tswap refuses placeholders where a program it knows would run a caller-chosen program or code; it can't know
    every program that runs another program, or every option whose value is code (`make -f {f}`, `psql -f {f}`, `git
    -c {cfg}`): review your templates. A program the check doesn't know is taken as a plain program, whose later words
    are its arguments."
- `docs/broker-threat-model.md:529-531`, after T67's sentence: "A placeholder where a caller's value could choose the
  program or the code (a wrapper's command, an interpreter's script, an option that runs code, a word whose value
  could move them) is refused at load too, as far as the check knows the program (`BROKER.md`, templates). tswap refuses
  placeholders where a program it knows would run a caller-chosen program or code; it can't know every program that
  runs another program: review your templates."

Platforms: Linux (the broker's only platform). Release note: "The broker refuses at load a template where a placeholder
could choose the program or the code that runs: a wrapper's command (`timeout 5 {prog}`), a word after a program it
can't follow or a package manager, an interpreter's script or module (`bash {script}`, `python3 -m {mod}`), an option
that runs code (`ssh -oProxyCommand={x}`, `kubectl --kubeconfig={cfg}`), or a word whose value (a leading dash, a space,
a folder) could move the command. Write those words as literals. A template like that makes the broker refuse its whole
`broker.json` at load: check yours before upgrading."

## Out of scope

- Programs in no list (the declared residual) and options of plain programs whose value is code: `tar
  --checkpoint-action={a}`, `rsync` remote paths, `git -c {cfg}`, `make -f {f}`, `psql -f {f}`, `sed -e {x}` (GNU `e`),
  `apt install {pkg}`, `helm --post-renderer {x}`, `ncat -e {x}`, `socat … EXEC:{x}`, `redis-cli --eval {x}`, `nmap
  --script {x}`. Propose one issue in the report.
- A placeholder filled into a template at call time is not checked again (the check is at load); the rules above are
  written so that no value of a refused-free template can choose the program.

## Report

The commit sha; each test's first failure (quoted); each break-it-once mutation and the test that failed under it; the
`./runtests.sh --unit` summary line after the task and the full `./runtests.sh` summary at the end; every existing
template in the repository's tests and docs the check refuses (expected: none; L7, L13 and L14 are the shapes that
exist); the release-note line above; and the proposed issue (Out of scope).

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
