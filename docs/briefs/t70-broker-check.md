# Brief T70: `tswap broker check` says, without changing anything, whether `broker.json` loads

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.3.3. No issue: owner decision 2026-12-02 (add `broker check` to 0.3.3). Base `origin/main` at 9889c6d
(T68a merged at 101f663); branch `brief/t70`; every citation is at 9889c6d.

Read AGENTS.md and CLAUDE.md first, then: `TswapCli/Commands/BrokerCommand.cs` (`HelpUsage` `:22`, `Description`
`:23-24`, `Usage` `:29-45`, the dispatch `:51-67`, `Serve`'s load `:100` and reload `:137`, `ControlTarget`'s root
refusal `:330-335`, `Owner` `:537-538`, `Host` `:560-574`, `ResetSeamsForTests` `:285-291`);
`TswapCore/Broker/BrokerConfigFile.cs` (`ReadRaw` `:24-42`, `Load` `:49-54`, `HostFor` `:57-58`, `LockForEdit`
`:69-112`, `Save` `:120-128`, `TryReload`'s catch `:177`); `TswapCore/Broker/BrokerPolicy.cs` (`Deserialize`
`:107-118`, `Validate` `:132-211`); `TswapCore/Broker/Templates/BrokerTemplatePolicy.cs` (`BrokerTemplateValidator.Validate`
`:226`, T68a's check `:309-310`); `TswapCore/Broker/BrokerServer.cs` (`StartAsync`'s checks `:136-142`, `Reload`
`:383-388`); `TswapCore/Broker/BrokerContainerHost.cs` (`Real`, `StartRefusal` `:39`); `TswapCore/Validation.cs`
(`TerminalSafe` `:79`); `TswapTests/BrokerCommandTests.cs`, `TswapTests/BrokerTemplateConfigTests.cs` (the T68a theories
`:323-547`), `TswapTests/Docs/CommandReferenceTests.cs` (`:174-257`, `SudoTableDrive` `:419-425`); `docs/BROKER.md`
(`:154-158`, `:932-940`); `docs/commands.md` (`:12-46`).

One commit for this brief's one task, test first, a break-it-once check per key test (name in the commit message which
line you changed and which test failed), `./runtests.sh --unit` after the task, the full `./runtests.sh` at the end. No
hardware suites, `ykman`, `sudo`, real YubiKeys or `~/.config/tswap`. Commits end with
`Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`, explicit-path commits, no push, merge or rebase. Stop and
report when the brief can't be built as written. **No existing test's assertion changes except the one named in
"Existing tests"**. No message and no custom test failure text contains a secret value.

**Test first:** write the tests below, run them and quote the failures, then write the code. A test that pins behaviour
that already holds passes as soon as it is written; its break-it-once mutation is then the evidence.

## What is wrong (evidence)

v0.3.3 tightens the template rules (T68a, `BrokerTemplatePolicy.cs:309-310`), so a `broker.json` that loaded under
v0.3.2 can be refused by v0.3.3 as a whole: `serve` loads it at start with `BrokerConfigFile.Load`
(`BrokerCommand.cs:100`), which throws at the first problem (`BrokerPolicy.Validate`, "naming the first problem",
`BrokerPolicy.cs:125-126`), so a broker restarted after the upgrade doesn't start; a SIGHUP keeps the old config
(`BrokerConfigFile.cs:177-181`). BROKER.md tells operators to "check your `broker.json` before upgrading" (`:939-940`),
but there is no read-only way to do it: `sudo tswap broker template add` validates the whole file (`Save`,
`BrokerConfigFile.cs:122`) but writes it and takes the edit lock (`BrokerCommand.cs:811-815`), validates with the socket
binding rule suspended (`requireBinding: false`, `:122`), runs as root (bind paths resolved with root's access), and
names only the first problem. The operator must run the **new** binary's check before installing it.

## Owner decisions (2026-12-02)

1. The change to `CommandReferenceTests.Subcommands_TokenisesBothUsageShapes` (`"check"` added to the broker list, see
   "Existing tests") is sanctioned.
2. Exit codes keep the repository's convention: bad arguments exit 1, the same as a file that doesn't load; no new
   exit code (D5).

## Design decisions

**D1. Read-only.** `broker check` reads `broker.json` exactly as `serve` does (`ReadRaw`: `FileExists`, the mode and
owner checks, one read) and nothing else of the config folder but `config.json` (through `Owner(ctx)` and `Host(ctx)`,
which `serve` uses too: they read the machine fields only, `RecordVaultStore.cs:283-296`, to find the vault folder the
bind rule protects). It never writes or creates anything (no `broker.json`, no `broker.json.lock`, no `broker.log`, not
the config folder), takes **no lock** (`Load` takes none either; `broker.json` is written by an atomic rename,
`BrokerConfigFile.cs:125`, so a read sees the old file or the new one whole; `LockForEdit` would create the lock file
and folder, `:73-83`, which is a write), never unlocks the vault and never calls hardware, the agent or a terminal.
Why: an operator runs it on a live broker host with the old broker serving.

**D2. Who runs it: the vault user, never root.** `broker.json` is 0600 and the vault user's (`ReadRaw`'s owner check,
`BrokerConfigFile.cs:131-141`); `serve`, `unlock`, `lock` and `status` run as the vault user and refuse root
(`BrokerCommand.cs:85-86`, `:330-335`), and BROKER.md runs them with `sudo -iu vault` (`:373-375`). `check` follows
that pattern and refuses euid 0 with `Run 'tswap broker check' as the vault user (<name>), without sudo.` Why, beyond
the pattern: fail closed. The verdict includes the bind rule, which resolves paths with the running process's access
(`BrokerNative.RealPath` and `Identify`, `BrokerTemplatePolicy.cs:979-995`); as root it would resolve a bind or `cwd`
the vault user can't reach, and could say OK for a file `serve` then refuses. `sudo -iu vault` is not privileged, so
the config folder is the vault user's own (`CliEnvironment.ResolveConfigDir` uses `SUDO_USER` only when privileged,
AGENTS.md "Which vault sudo uses"); `TSWAP_CONFIG_DIR` still names another folder. The broker's SELinux domain is
files-unconfined (`contrib/selinux/tswap-broker.cil:33`), so the vault user's shell sees the same files `serve` does.
No permission is loosened: no new sudo path, nothing readable by anyone new.

**D3. The verdict is `serve`'s, by construction.** `check` doesn't re-implement validation: its verdict is what `serve`
applies to the file, the same calls with the same inputs: `BrokerConfigFile.Load(Owner(ctx), ConfigDir, host:
Host(ctx))` (`BrokerCommand.cs:100`, `:137`; `requireBinding` stays true), then the two start checks that depend on
the file: no sockets (`BrokerServer.cs:138-139`) and `BrokerContainerHost.StartRefusal` (`:141`, and every reload,
`:387`). OK only when all three pass; anything else is "does not load". The collection of further problems (D4) never
decides the verdict, and `serve`'s own message is always in the list. Not part of the verdict, because they are not
the file and an upgrade doesn't change them: the socket folder's state (`BrokerServer.cs:275-317`), whether bwrap runs
(a logged refusal of template calls, `:170-171`, and checking it would run a process), the vault (record store, this
machine's slot, `BrokerCommand.cs:79-91`); the docs say so.

**D4. Every problem, without changing `serve`.** `Validate` stays exactly as it is. A new `BrokerPolicy.Problems`
calls `Validate` itself on parts of the file, one part per refusable element, and collects each part's message, so each
line is the text `Validate` gives for that element (for a template, exactly what `serve` would log). Elements that fail
alone are dropped from the later parts, and a socket's references to them are dropped too, so a refused template
doesn't add a false "allows template …, which is not defined" line. A file `Deserialize` can't read (JSON syntax,
unknown member, duplicate key) or `ReadRaw` refuses (missing, mode, owner, symlink, unreadable) is one problem: there is
nothing further to read.

**D5. Output and exit codes.** On stdout, one header line, then one line per problem, then a count. Exit 0 when the
file loads (D3), 1 when it doesn't. Bad arguments (`broker check <anything>`) throw `TswapException(Usage)` like every
other broker subcommand (`BrokerCommand.cs:66`); the repository's usage-error code is 1 (`TswapException.cs:9`,
`UsageException` `:17`), so a script reads any non-zero exit as "don't install" (owner decision 2: no new code). Root and a Windows host are errors
(exit 1) through `CliRunner`.

**D6. Escaping.** Every line the command prints (the path, each problem, each warning) goes through
`Validation.TerminalSafe` (as #474 did for the generic error output, `CliRunner.cs:47`), and a line break left inside a
problem becomes a space, so one problem is one line and a value from the file can't draw a fake line. Messages that
already escape with `BrokerPolicy.Printable` keep doing so; `TerminalSafe` is applied on top, never instead.

## Task 1: `tswap broker check`

### Code

`TswapCore/Broker/BrokerConfigFile.cs`:

```csharp
/// <summary>Brief T70: what <c>broker check</c> found. <see cref="Loads"/> is true exactly when <see cref="Problems"/> is
/// empty; <see cref="Warnings"/> are the loaded policy's (a refused file has none).</summary>
public sealed record BrokerCheckResult(bool Loads, IReadOnlyList<string> Problems, IReadOnlyList<string> Warnings)
{
    /// <summary>A refused file: <paramref name="verdict"/> is serve's own message, first unless already in
    /// <paramref name="collected"/>, so serve's message is always shown (fail closed).</summary>
    internal static BrokerCheckResult Refused(string verdict, IReadOnlyList<string> collected) =>
        new(false, collected.Contains(verdict) ? collected : [verdict, .. collected], []);
}
```

In `BrokerConfigFile`: a private `ReadExisting(owner, configDir, ownership)` holding `Load`'s first statement (`ReadRaw`
or the "does not exist" exception, `:51-52`, text unchanged); `Load` calls it (behaviour unchanged). And:

```csharp
/// <summary>
/// Brief T70: whether <c>broker serve</c> would load this folder's <c>broker.json</c>, read-only: <see cref="ReadExisting"/>,
/// then <see cref="BrokerPolicy.Validate"/> with <see cref="HostFor"/> (exactly <see cref="Load"/>), then serve's
/// start checks on the file (<see cref="BrokerServer.NoSocketsText"/> and <paramref name="containerHost"/>'s
/// <see cref="BrokerContainerHost.StartRefusal"/>). Takes no lock and writes nothing.
/// </summary>
public static BrokerCheckResult Check(DirectoryOwnerMatcher owner, string configDir, BrokerHostContext? host,
    BrokerContainerHost containerHost, IUnixOwnership? ownership = null)
```

Its body, in this order:

1. `raw = ReadExisting(…)`; on `TswapException`, `IOException` or `UnauthorizedAccessException` (the kinds `TryReload`
   catches, `:177`): `BrokerCheckResult.Refused(ex.Message, [])`.
2. `effective = HostFor(raw, configDir, host)`; `policy = BrokerPolicy.Validate(raw, effective)` (default
   `requireBinding: true`); on those three kinds: `Refused(ex.Message, BrokerPolicy.Problems(raw, effective))`.
3. Start problems, in this order: `BrokerServer.NoSocketsText` when `policy.Sockets.Count == 0`;
   `containerHost.StartRefusal(policy)` when not null. Any: `new(false, those, [])`. None: `new(true, [],
   policy.Warnings)`.

Any other exception propagates (exit 1 through `CliRunner`: never an OK).

`TswapCore/Broker/BrokerServer.cs`: `public const string NoSocketsText = "broker.json defines no sockets; add one with
'sudo tswap broker socket add'.";`, used at `:139` (same text; pure refactor).

`TswapCore/Broker/BrokerPolicy.cs`, next to `Validate`:

```csharp
/// <summary>
/// Brief T70: every problem <see cref="Validate"/> refuses <paramref name="config"/> for, one message per refused part,
/// each the text Validate itself throws for that part. Only Validate decides: this calls it on parts of the file and
/// never on its own judgement. It is not a verdict (<see cref="BrokerConfigFile.Check"/> decides with Validate on the
/// whole file). <paramref name="host"/> is the host context already resolved for the whole file.
/// </summary>
public static IReadOnlyList<string> Problems(BrokerConfig config, BrokerHostContext? host)
```

Its algorithm (`Try(part)` = `Validate(part, host)` returning null, or the message of a `TswapException`,
`IOException` or `UnauthorizedAccessException`; `Add` appends a non-null message not already in the list, ordinal):

1. When `config.Version` isn't `BrokerConfig.CurrentVersion`, or `Sockets` or `Routes` is null: `Add(Try(config))`
   and return (nothing else can be read in that file's terms).
2. `bare = config with { Sockets = [], Routes = [], Templates = null, SshKeys = null }`.
   `bwrapProblem = Try(bare with { SocketDir = null })`, `dirProblem = Try(bare with { BwrapPath = null })`; `Add` both.
   `clean = bare with { BwrapPath = bwrapProblem is null ? config.BwrapPath : null, SocketDir = dirProblem is null ?
   config.SocketDir : null }`.
3. Each route `r` in file order: `Try(clean with { Routes = [r] })`; refused: `Add`, and its non-null `Name` into
   `refusedRoutes`; else kept. The same for each template (`Templates = [t]`, into `refusedTemplates`) and each ssh key
   (`SshKeys = [k]`, into `refusedKeys`).
4. `sockets` = each socket of the file (a null one stays null) with its `Routes`, `Templates` and `SshKeys` lists (a
   null list stays null) minus the names in the matching refused set. `kept = clean with { SocketDir =
   config.SocketDir, Routes = kept routes, Templates = kept templates (null when none), SshKeys = kept keys (null when
   none) }`.
5. Each socket `s` of `sockets`: `Add(Try(kept with { Sockets = [s] }))`. Then `Add(Try(kept with { Sockets = sockets
   }))` (duplicates, a socket defined twice, socket_dir with sockets).
6. Return the list.

Why this is complete enough and safe: each element's line is `Validate`'s own; an element refused alone is reported by
name; file-level problems (version, lists, `bwrap_path`, `socket_dir`) are their own parts; a duplicate name is found
by step 5. A socket whose own problem `Validate` would only reach after a duplicate's is shown once the duplicate is
fixed: accepted, because the verdict (D3) and `serve`'s message never depend on this list.

`TswapCli/Commands/BrokerCommand.cs`:

- `HelpUsage`: `broker <serve|check|unlock|lock|status|forward|call|route|socket|template> ...`.
- `Description`: `… (serve and check, and unlock|lock|status for a broker whose slot has the vault password, as the vault
  user; forward/call in the container; sudo for route|socket|template add|remove)`.
- `Usage`, second line (right after `tswap broker serve`, so `CommandArgumentErrorTests.cs:143` still holds):
  `  tswap broker check   (as the vault user: whether this tswap would load broker.json; changes nothing)\n`.
- Dispatch: `["check", ..] => Check(ctx, args[1..])`.
- Extract `ControlTarget`'s root refusal (`:330-335`) into `private static void RefuseRoot(CommandContext ctx, string
  op)`, called by `ControlTarget` (same text; `BrokerLockedTests.cs:1196` pins it) and by `Check`.
- `internal static BrokerContainerHost ContainerHost = BrokerContainerHost.Real;` (test seam; reset in
  `ResetSeamsForTests`). `serve` keeps its own (`BrokerServerOptions.ContainerHost`); nothing in `serve` changes.
- `Check(ctx, args)`: non-empty `args`: `throw new TswapException(Usage)`. Then `RefuseRoot(ctx, "check")`. Then
  `result = BrokerConfigFile.Check(Owner(ctx), ctx.Env.ConfigDir, Host(ctx), ContainerHost)`, write
  `CheckReport(BrokerConfigFile.PathIn(ctx.Env.ConfigDir), result)` to `ctx.Console.Out`, return `result.Loads ? 0 : 1`.
- `internal static string CheckReport(string path, BrokerCheckResult result)`, each piece through
  `Line(s) = Validation.TerminalSafe(s).Replace("\r\n", " ").Replace('\n', ' ')`, lines ending in `\n`:
  - loads: `broker.json loads: <path>`, then `warning: <w>` per warning;
  - refused: `broker.json does not load: <path>`, then `  <problem>` per problem (two spaces), then `<n> problem: 'tswap
    broker serve' refuses the whole file until it is fixed.` for one, `<n> problems: 'tswap broker serve' refuses the
    whole file until each is fixed.` for more.

### Tests

New `TswapTests/BrokerCheckTests.cs` (CLI through `FleetMachine`, `Sudo = false`; the class sets
`BrokerCommand.Ownership = new AgentOwnership(privileged: false)` and calls `BrokerCommand.ResetSeamsForTests()` in
`Dispose`; `[UnixTheory]`/`[UnixFact]`, rows with templates `[LinuxTheory("templates are Linux only (bwrap)")]`).
`broker.json` is written with mode 0600 into the machine's folder. Templates have no binds and no `cwd` (no host
paths). `serveVerdict(dir)` is: `BrokerConfigFile.Load(DirectoryOwnerMatcher.Default, dir, host:
BrokerHostContext.ForVault(dir, null))`, then `NoSocketsText` when it has no sockets, then
`BrokerCommand.ContainerHost.StartRefusal(policy)`: the calls `serve` makes (D3).

**T1, the verdict theory** (`ACheck_SaysWhatServeWouldSay`): for each row, `broker check`'s exit is 0 exactly when
`serveVerdict` passes; when refused, its exception message (or start text) is one of the output's problem lines, after
`Line()`; and the output contains the fragment.

| Row | `broker.json` | Exit | Output contains |
|---|---|---|---|
| V1 | valid: an https route, a `uid_only` socket allowing it, `socket_dir`, a template `["/usr/bin/git", "push", "origin", "{branch}"]` | 0 | `broker.json loads: <path>` |
| V2 | V1 with the socket's `uids` `["0"]` | 0 | `warning: socket lane1 admits uid 0` |
| V3 | template T68a R1 `["/usr/bin/timeout", "5", "{prog}", "./x"]` | 1 | `argv[2] ('{prog}') holds a placeholder` |
| V4 | template T68a I1 `["/bin/bash", "{script}"]` | 1 | `argv[1] ('{script}') holds a placeholder` |
| V5 | template T68a I3 `["/usr/bin/python3", "-m", "{mod}"]` | 1 | `argv[2] ('{mod}') holds a placeholder` |
| V6 | `{ "version": 1, ` (truncated) | 1 | `broker.json can't be read:` |
| V7 | empty file | 1 | `broker.json can't be read:` |
| V8 | no `broker.json` | 1 | `does not exist` |
| V9 | V1, mode 0000 (return early when `Environment.IsPrivilegedProcess`: root reads it) | 1 | `can't be read:` |
| V10 | V1, mode 0620 | 1 | `is writable by group or others` |
| V11 | `broker.json` a symlink to a V1 file | 1 | `is a symlink` |
| V12 | V1 with `"version": 2` | 1 | `version 2 is not supported` |
| V13 | V1's socket with neither `container` nor `uid_only` (the v0.1 shape `template add` would still write) | 1 | `names no container` |
| V14 | V1 with `"bwrap_path": "bwrap"` | 1 | `bwrap_path must be an absolute path` |
| V15 | V1 without `socket_dir` | 1 | `has sockets but no socket_dir` |
| V16 | V1 with its template listed twice | 1 | `Template 'deploy' is defined twice.` |
| V17 | V1 with an unknown top-level member `"extra": 1` | 1 | `broker.json can't be read:` |
| V18 | V1 with no sockets (routes and template only) | 1 | `broker.json defines no sockets` |
| V19 | V1's socket with `"container": { "cgroup": "/system.slice/lane1.service" }`, `ContainerHost` faked with `IsLinux = () => false` (V19's control: the same file with every fact true, `IsLinux` and `PeerPidfdAvailable` true, `ReadOwnCgroup = () => "0::/a.service\n"u8.ToArray()`, `SelinuxEnabled` true, as `BrokerContainerGateTests.cs:509`, loads, exit 0) | 1 | `"container" needs Linux` |

**T2, every problem** (`ACheck_NamesEveryProblem_InServesWords`, Linux): one file with templates `ok` (V1's), `r1`
(V3's argv), `i1` (V4's), `i3` (V5's), routes `good` (V1's) and `bad` (upstream `http://a.example`), an ssh key `k`
(`"secret": "deploy-key"`, `allowed_host_keys` `["SHA256:x"]`), and a `uid_only` socket allowing route `good`,
templates `ok` and `r1` and no keys. Exit 1; exactly five problem lines, in this order: the three template messages, each **equal** to the message
`BrokerPolicy.Parse` throws for a file holding only that template (same name); `Route 'bad': the upstream must be an
https:// URL (got 'http://'); …`; the ssh key's message; then `5 problems: 'tswap broker serve' refuses the whole file
until each is fixed.` No line contains `which is not defined`, and none names `ok`.

**T3, the T68a corpus invariant** (in `BrokerTemplateConfigTests`, `EveryT68aRow_CheckAgreesWithLoad`, `[LinuxFact]`,
using that class's `WithTemplate`, `Template`, `ArgsFor` and `Host()`): read by reflection every `InlineData` row of
`APlaceholderThatCouldChooseTheProgram_IsRefused`, `APlaceholderTheExistingCheckRefuses_KeepsItsMessage` and
`APlaceholderThatCantChooseTheProgram_Loads` (argv and args spec as each method uses them). For each, write the file a
row's method parses into a fresh 0700 folder (0600 file) and assert `BrokerConfigFile.Check(…, Host(), facts-all-true
container host)` agrees with `BrokerConfigFile.Load(…, host: Host())`: `Loads` equals Load's success, and Load's message
is in `Problems`. Then one file holding every refused row as a template named `r<i>` (socket `templates: []`): `Problems`
equals, in order, each row's message from `BrokerPolicy.Parse` of a file holding only `r<i>`. Counters with floors, so
coverage can't drop silently: refused rows and loading rows each at least the count at 9889c6d (the implementer
counts them, expected 160 and 34, and writes those numbers as the floors; a lower count fails).

**T4, read-only and no vault** (`ACheck_WritesNothing_TakesNoLock_AndNeverUnlocks`): a machine with
`SimulatedYubiKeyService.WithKeys(11111111)`, `init --yubikey`, a V1 file without its template; then
`Keys.PluggedIn = []`, and as the positive control `names` now fails (an unlock can't happen). The test takes
`BrokerConfigFile.LockForEdit` on the folder and holds it, snapshots the config folder recursively (every entry's
relative path, type, length, mode and last write time; the vault folder is inside it), runs `broker check`: exit 0,
`broker.json loads:`, and the snapshot is unchanged. A second run on a folder with no `broker.json` (lock not held):
exit 1, the folder's snapshot unchanged (no `broker.json`, no `broker.json.lock`).

**T5, root** (`ACheck_RefusesRoot`, sudo-refusal rules of AGENTS.md: `BrokerCommand.Ownership = new
AgentOwnership(privileged: true)`): exit 1, stderr contains `Run 'tswap broker check' as the vault user
(<BrokerNative.NameOf(MyUid)>), without sudo.`, stdout empty.

**T6, usage**: `broker check extra` exits 1, stderr contains `tswap broker check   (as the vault user`, stdout empty.

**T7, escaping** (unit, `CheckReport`): path `/x/\u001b[2Jbroker.json`, problems `["a\u001b]8;;e\u0007b‮c\r\nd",
"p2"]` gives exactly `broker.json does not load: /x/?[2Jbroker.json\n  a?]8;;e?b?c d\n  p2\n2 problems: 'tswap broker
serve' refuses the whole file until each is fixed.\n`; a loads result with warning `w\nx` gives `broker.json loads:
/x/?[2Jbroker.json\nwarning: w x\n`. And through the CLI: V17 with the unknown member named `"e\u001b[2Jx‮"`
(written as JSON escapes): the output holds no U+001B and no U+202E (whatever System.Text.Json's message quotes).

**T8, the fail-closed merge** (unit): `BrokerCheckResult.Refused("s", ["a", "b"]).Problems` is `["s", "a", "b"]`;
`Refused("a", ["a", "b"]).Problems` is `["a", "b"]`; `Refused("s", []).Problems` is `["s"]`; `Loads` false each time.

**T9, the sudo table driver**: in `SudoTableDrive`, after the broker config changes (`:419-425`), write a V1 file
without its template into `c`'s folder (0600) and record `results["broker check"] = R(check, check.Exit == 0 &&
check.Out.StartsWith("broker.json loads: ", StringComparison.Ordinal))`.

### Break-it-once (one at a time; name each in the commit message)

| Mutation | Must fail |
|---|---|
| `Check` step 2 validates with `requireBinding: false` | T1 V13 |
| delete step 3's `NoSocketsText` line | T1 V18 |
| delete step 3's `StartRefusal` line | T1 V19 |
| `Check` step 2 decides from the list instead (`problems.Count == 0`) and `Problems` skips templates (`continue` in its template loop) | T1 V3-V5, T3 |
| `Problems`' template loop `break`s after its first refused template | T2, T3 (the combined file) |
| step 4 doesn't drop refused names from the sockets' lists | T2 (`which is not defined`) |
| `Check` takes `BrokerConfigFile.LockForEdit` before reading | T4 (held lock) |
| `Check` calls `ctx.Unlock(ctx.Storage.LoadConfig(), warnIfNoTouch: false)` before reading | T4 |
| delete the `RefuseRoot(ctx, "check")` call | T5 |
| `Line` without `TerminalSafe` | T7 |
| `Refused` returns `collected` unchanged | T8 |

### Docs (last, same commit)

- `docs/commands.md`: a sudo-table row after `broker serve`: `| broker check | no | Runs as the vault user and changes
  nothing; it refuses sudo |`; regenerate the generated block (`TSWAP_REGENERATE_DOCS=1 dotnet test TswapTests --filter
  CommandReferenceIsCurrent`, a filtered run).
- `docs/BROKER.md`, a new `## Upgrading` section before `## Platforms` (`:953`):
  - "A new tswap can refuse a `broker.json` the old one loaded (v0.3.3 does, see [Changed in v0.3.3](#changed-in-v033-breaking)).
    `serve` refuses the whole file at start, so a broker restarted after the upgrade doesn't start (a SIGHUP keeps the
    running config). Before installing a new tswap on a broker host, run the **new** binary's `broker check` as the vault
    user, from a folder the vault user can read and run programs from:"
  - ```bash
    install -m 0755 ./tswap /tmp/tswap-check        # the new release's binary
    sudo -iu vault /tmp/tswap-check broker check
    rm /tmp/tswap-check
    ```
  - "It prints `broker.json loads: <path>` (exit 0), or `broker.json does not load: <path>` and every problem it finds,
    one a line, each in the words `serve` would log (exit 1). It writes nothing, takes no lock, and never unlocks the
    vault (no YubiKey, TPM, Secure Enclave or vault password). It refuses root, as `serve` does: as root it would
    resolve bind paths the vault user can't, and could pass a file `serve` then refuses. It checks the file, including
    the container bindings on this host; not the socket folder, bwrap or the vault, which `serve` checks when it starts.
    Fix what it names with the tswap you have (`sudo tswap broker template remove` and `add`), check again, then
    install (`tswap installscript`) and restart the broker."
- `docs/BROKER.md:154-158` ("After every tswap upgrade"): start with "Before it, run the new binary's `broker check`
  ([Upgrading](#upgrading))."
- `docs/BROKER.md:939-940`: "Check your `broker.json` before upgrading." becomes "Check your `broker.json` with the new
  binary's `broker check` before upgrading ([Upgrading](#upgrading))."
- `AGENTS.md:121` ("No sudo, the broker"): after the `broker unlock|lock|status` sentence: "`broker check` (brief T70)
  runs as the vault user, refuses root, and only reads `broker.json` (and `config.json` for the vault folder): exit 0
  when this tswap would load it, 1 with every problem otherwise."
- The new text must pass `SpellingTests` and `DocLinkTests` (the two in-page links: use the anchors `DocLinkTests` computes for
  the two headings, expected `#upgrading` and `#changed-in-v033-breaking`).

## Existing tests

One existing assertion changes, sanctioned by the owner (Owner decisions, 1) because the brief adds a subcommand to
`HelpUsage`:
`CommandReferenceTests.Subcommands_TokenisesBothUsageShapes` (`TswapTests/Docs/CommandReferenceTests.cs:204`), whose
expected broker list becomes `["serve", "check", "unlock", "lock", "status", "forward", "call", "route", "socket",
"template"]`. `SudoTableCoversSubcommands` (`>= 9`, `:180`) and `CommandArgumentErrorTests.cs:143` (usage starts with
`tswap broker serve`) hold unchanged. Any other existing assertion that changes: stop and report.

## Out of scope

- A `--json` form, and checking a file other than the config folder's `broker.json` (an operator who wants to check
  an edited copy points `TSWAP_CONFIG_DIR` at a folder holding it, owned by the vault user).
- The socket folder, bwrap, the vault and its slot (D3), and `serve`'s own refusals of them.
- Changing `Validate` to collect errors, or `template add`'s root-side validation (`requireBinding: false`, root's
  path access): unchanged.
- A release note: give it in the report (the release brief writes `docs/release-notes/v0.3.3.md`): "New: `tswap
  broker check`, run as the vault user, says whether this tswap would load `broker.json`, naming every problem, and
  changes nothing. Run the new binary's `broker check` before upgrading a broker host (BROKER.md, Upgrading)."

## Report

The commit sha; each test's first failure (quoted); each break-it-once mutation and the test that failed under it; the
T3 counts found (refused and loading rows); the `./runtests.sh --unit` summary line after the task and the full
`./runtests.sh` summary at the end; the release-note line above.

## Amendment history

- Round 1 (2026-12-02): first draft.
- Owner decisions (2026-12-02): the `Subcommands_TokenisesBothUsageShapes` change is sanctioned; exit codes keep the
  repository convention (bad arguments exit 1).
