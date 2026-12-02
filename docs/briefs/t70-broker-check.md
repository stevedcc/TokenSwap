# Brief T70: `tswap broker check` says, without changing anything, whether `broker.json` loads

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.3.3. No issue: owner decision 2026-12-02 (add `broker check` to 0.3.3). Base `origin/main` at 9889c6d
(T68a merged at 101f663); branch `brief/t70`; every citation is at 9889c6d.

Read AGENTS.md and CLAUDE.md first, then: `TswapCli/Commands/BrokerCommand.cs` (`HelpUsage` `:22`, `Description`
`:23-24`, `Usage` `:29-45`, the dispatch `:51-67`, `Serve` `:76-176` and `SshAgentFor` `:183-204`, `ControlTarget`'s root
refusal `:330-335`, `Owner` `:537-538`, `Host` `:560-574`, `ResetSeamsForTests` `:285-291`);
`TswapCore/Broker/BrokerConfigFile.cs` (`ReadRaw` `:24-42`, `Load` `:49-54`, `HostFor` `:57-58`, `LockForEdit`
`:69-112`, `Save` `:120-128`, `TryReload`'s catch `:177`); `TswapCore/Broker/SshAgent/SshKeys.cs`
(`SshAgentKeyLoader.Load` `:118-129`, `Validate` `:135-146`); `TswapCore/Broker/BrokerPolicy.cs` (`Deserialize`
`:107-118`, `Validate` `:132-211`); `TswapCore/Broker/Templates/BrokerTemplatePolicy.cs` (`BrokerTemplateValidator.Validate`
`:226`, T68a's check `:309-310`); `TswapCore/Broker/BrokerServer.cs` (`StartAsync` `:130-215`, `Reload` `:383-388`); `TswapCore/Broker/BrokerContainerHost.cs` (`Real`, `StartRefusal` `:39`); `TswapCore/Validation.cs`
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
3. Every problem stays in 0.3.3 (GLM r1 I4, option b): the full D4 design ships, and the docs say what it gives, the
   first problem of each element, not more.

## Design decisions

**D1. Read-only.** `broker check` reads `broker.json` exactly as `serve` does (`ReadRaw`: `FileExists`, the mode and
owner checks, one read) and nothing else of the config folder but `config.json` (through `Owner(ctx)` and `Host(ctx)`,
which `serve` uses too: they read the machine fields only, `RecordVaultStore.cs:283-296`, to find the vault folder the
bind rule protects). It never writes or creates anything (no `broker.json`, no `broker.json.lock`, no `broker.log`, not
the config folder), takes **no lock** (`Load` takes none either; `broker.json` is written by an atomic rename,
`BrokerConfigFile.cs:125`, so a read sees the old file or the new one whole; `LockForEdit` would create the lock file
and folder, `:73-83`, which is a write), never unlocks the vault and never calls hardware, the agent or a terminal. It
never calls `ctx.Storage.LoadConfig()` (on a record store that reads the keyring and can write `seen-keyring-*`,
`RecordVaultStore.Seen.cs:59`, `:90`). Why: an operator runs it on a live broker host with the old broker serving.

**D2. Who runs it: the vault user, checked, not assumed.** `broker.json` is 0600 and the vault user's (`ReadRaw`'s
owner check, `BrokerConfigFile.cs:131-141`, compares the file's owner with the config folder's owner, never with the
running uid; `CheckMode`, `:143-153`, refuses only group or other *write*). `serve`, `unlock`, `lock` and `status` run
as the vault user and refuse root (`BrokerCommand.cs:85-86`, `:330-335`), and BROKER.md runs them with `sudo -iu
vault` (`:373-375`). `check` refuses to run unless its effective uid **is** the config folder owner's uid: root is
refused first (the existing sentence), and then any other uid, with the same sentence: `Run 'tswap broker check' as the
vault user (<name>), without sudo.`, where `<name>` is `BrokerNative.NameOf` of the config folder's owner, as
`ControlTarget` prints it (`:331-333`). When the folder's owner can't be read, `check` goes on and `ReadRaw` refuses
the file (`does not exist` or `Can't read the owner`): never an OK. Why: fail closed. The verdict includes the bind and
`cwd` rules, which resolve paths with the running process's access (`BrokerNative.RealPath` and `Identify`,
`BrokerTemplatePolicy.cs:979-995`; `cwd` `:394`). Run by any other uid (root, or a user in a group that can read a
0640 file), they would resolve a path the vault user can't reach, and `check` could say OK for a file `serve` then
refuses; or fail to read a file `serve` reads. Only `check` gets the uid comparison: `unlock`, `lock` and `status` are
unchanged. `sudo -iu vault` is not privileged, so the config folder is the vault user's own
(`CliEnvironment.ResolveConfigDir` uses `SUDO_USER` only when privileged, AGENTS.md "Which vault sudo uses");
`TSWAP_CONFIG_DIR` still names another folder. The broker's SELinux domain is files-unconfined
(`contrib/selinux/tswap-broker.cil:33`), so the vault user's shell sees the same files `serve` does. No permission is
loosened: no new sudo path, nothing readable by anyone new.

**D3. The verdict is `serve`'s, by construction, from a line-by-line walk of `serve`'s start.** `check` doesn't
re-implement validation: its verdict is the same calls `serve` makes, with the same inputs, for every check of
`serve`'s start and reload that depends only on the file (and this host's fixed facts). The walk of `Serve`
(`BrokerCommand.cs:76-176`) and `BrokerServer.StartAsync` (`BrokerServer.cs:130-215`), in `serve`'s order:

| `serve` step | Depends on | In the verdict |
|---|---|---|
| record-store vault (`BrokerCommand.cs:79-82`) | the vault | no: a `warning:` line (below) |
| refuses root (`:85-86`; again `BrokerServer.cs:134-135`) | the process | `check` refuses root itself (D2) |
| this machine's slot (`LoadConfig`, `ServeStartsLocked`, `:90-91`, `:220-228`) | the vault | no (reading it can write, D1) |
| hardening (`:95`) | the process | no |
| **`BrokerConfigFile.Load` (`:100`; reload `:137`)** | the file | **yes**, `requireBinding` true |
| `BrokerLog` opens `broker.log` (`:101`; `BrokerLog.cs:55-66`, a bare `FileStream`, no catch) | the config folder's state | no (it writes) |
| **`SshAgentFor` → `SshAgentKeyLoader.Validate` (`:186-187` return when there are no keys; `:192` via `Load`, `SshKeys.cs:120`; `:197`)**: a socket listing more than 64 keys, two keys sharing a secret (`SshKeys.cs:139-145`) | the file | **yes**, when the policy has ssh keys |
| loading each ssh key (`SshKeys.cs:123`, the unlock) | the vault | no |
| **no sockets (`BrokerServer.cs:138-139`)** | the file | **yes** |
| **`BrokerContainerHost.StartRefusal` (`:141`; every reload `:387`)** | the file, this host's kernel and SELinux facts, and the running process's own cgroup (`/proc/self/cgroup`, `BrokerContainerHost.cs:97`) | **yes** |
| `CheckSocketDir`, `TakeLock`, `RemoveStaleSocket` (`:143-153`, `:272-376`) | the socket folder's state | no (and `TakeLock` writes) |
| bwrap (`:170-171`) | the host | no: a logged refusal of template calls, not a start refusal, and checking it runs a process |
| Kestrel's listen (`:185-201`), including the length of `<real socket_dir>/<name>.ssh.sock` | the socket folder's real path | no: no tswap check exists, it depends on how `socket_dir` resolves, and an upgrade doesn't change it |
| the control socket of a password broker (`BrokerCommand.cs:145-162`) | the vault | no |
| logs (`BrokerServer.cs:209-213`) | none | no |

OK only when every "yes" row passes; anything else is "does not load". The collection of further problems (D4) never
decides the verdict, and `serve`'s own message is always in the list.

**After a clean check, `serve` can still refuse to start** for exactly these reasons, none of which is in `broker.json`
(some, such as the ssh key rules, are code and can change with an upgrade), and each of which `serve` names when it starts; BROKER.md's Upgrading section
lists them all:
- no record-store vault in the folder (`check` says so in a `warning:` line, exit still 0);
- a `config.json` that `records.LoadConfig()` refuses (`BrokerCommand.cs:90`): not a record store's, or carrying its own
  keyring (`RecordVaultStore.cs:287-293`);
- this machine's slot: one that needs a newer tswap, is corrupt, or is a FIDO2 slot (`:90-91`, `:220-228`);
- the process: run as root (`check` refuses it too), or the hardening calls failing (`:95`,
  `BrokerPasswordState.HardenAtStart`);
- `broker.log` can't be opened or created (`:101`): for example a root-owned one left by an earlier run under sudo;
- an ssh key can't be loaded (`SshKeys.cs:152-183`): its secret can't be read or unlocked, it isn't a usable private key
  (unparsable, encrypted, unsupported or too small), or two keys hold the same one;
- the socket folder: missing, a symlink (`BrokerServer.cs:284`), not the vault user's, writable by others, a folder
  above it unsafe, its lock file that can't be created or is held by another `serve`, or an entry in the way of a
  socket (`BrokerServer.cs:143-153`, `:272-376`);
- listening on the sockets fails (`:185-201`), for example a socket path longer than the Unix limit;
- a password broker's control socket can't be set up (`BrokerCommand.cs:145-162`);
- `StartRefusal` reads the cgroup of the process that runs it: `check` sees the operator's `sudo -iu vault` session,
  `serve` its unit's; on an ordinary cgroup v2 host both pass, and a difference mostly gives a spurious "does not load".

bwrap is not on the list: a sandbox that can't run makes `serve` refuse template calls (logged, `:170-171`), not refuse
to start. The `warning:` line: when `ctx.Storage` is not a `RecordVaultStore`,
`check` adds `warning: <config folder> holds no record-store vault; 'tswap broker serve' refuses to start without one
(broker check reads only broker.json).` (the exit code is the file's verdict). A classic vault with its secrets file is
refused when `ctx.Storage` opens, as for every command (`CommandContext.cs:55-74`): exit 1.

**D4. Every problem, without changing `serve`: the first problem of each element.** `Validate` stays exactly as it is.
A new `BrokerPolicy.Problems` calls `Validate` itself on parts of the file, one part per refusable element, and collects
each part's message, so each line is the text `Validate` gives for that element (for a template, exactly what `serve`
would print, or log on a reload). It gives the **first** problem of each route, template, ssh key and socket, and the file-level ones; a
second problem in the same element shows on the next run. Elements that fail alone are dropped from the later parts,
and a socket's references to them are dropped too, so a refused template doesn't add a false "allows template …, which
is not defined" line. A file `Deserialize` can't read (JSON syntax, an empty file, unknown member, duplicate key), or whose content is the
JSON `null` (`broker.json is empty (null).`, `BrokerPolicy.cs:111-112`), or that `ReadRaw` refuses
(missing, mode, owner, symlink, unreadable) is one problem: there is nothing further to read.

**The order** is `Validate`'s (`BrokerPolicy.cs:134-208`): the version and lists, routes, `bwrap_path`, templates, ssh
keys, sockets (each socket, then the whole set), `socket_dir`; then the start problems of D3 in `serve`'s order (ssh
keys, no sockets, `StartRefusal`). One exception: a duplicate name (`Route 'x' is defined twice.`, and the same for
templates, ssh keys and sockets) is found only by the whole-set part, so it appears in the sockets' part of the list,
not in its element's. `serve`'s own message is first when it isn't
already in the list (`BrokerCheckResult.Refused`), otherwise where it falls.

**D5. Output and exit codes.** On stdout, one header line, then one line per problem, then a count. Exit 0 when the
file loads (D3), 1 when it doesn't. Bad arguments (`broker check <anything>`) throw `TswapException(Usage)` like every
other broker subcommand (`BrokerCommand.cs:66`); the repository's usage-error code is 1 (`TswapException.cs:9`,
`UsageException` `:17`), so a script reads any non-zero exit as "don't install" (owner decision 2: no new code). The
refusals of D2 throw `TswapException` (exit 1, printed by `CliRunner`, `CliRunner.cs:23-33`). Windows is refused by
`Execute`'s existing guard (`BrokerCommand.cs:49-50`) before dispatch: `Check` needs no Windows code.

**D6. Escaping.** Every line the command prints (the path, each problem, each warning) goes through
`Validation.TerminalSafe` (as #474 did for the generic error output, `CliRunner.cs:47`), and a line break left inside a
problem becomes a space, so one problem is one line and a value from the file can't draw a fake line. Messages that
already escape with `BrokerPolicy.Printable` keep doing so; `TerminalSafe` is applied on top, never instead. The lines
quote `broker.json` (escaped) as `serve`'s log does; nothing in them is a secret value (`Validate` names secrets, never
reads them).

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
/// Brief T70: whether <c>broker serve</c> would start with this folder's <c>broker.json</c>, read-only: the file checks of
/// serve's start (D3's "yes" rows), in serve's order. Takes no lock and writes nothing.
/// </summary>
public static BrokerCheckResult Check(DirectoryOwnerMatcher owner, string configDir, BrokerHostContext? host,
    BrokerContainerHost containerHost, IUnixOwnership? ownership = null)
```

`ownership` is passed to `ReadRaw` (`:24`, the owner check) and is a test seam: `BrokerCommand` never passes it (null:
the real one, as `serve`), and V25 uses it.

Its body, in this order ("the three kinds" are `TswapException`, `IOException` and `UnauthorizedAccessException`, the
kinds `TryReload` catches, `:177`):

1. `raw = ReadExisting(…)`; on the three kinds: `BrokerCheckResult.Refused(ex.Message, [])`.
2. `effective = HostFor(raw, configDir, host)`, computed **before** the `try`; then `policy = BrokerPolicy.Validate(raw,
   effective)` (default `requireBinding: true`); on the three kinds: `Refused(ex.Message, BrokerPolicy.Problems(raw,
   effective))`.
3. Start problems, each collected (not stopping at the first), in this order: the message of
   `SshAgentKeyLoader.Validate(policy)`'s `TswapException`, called only when `policy.SshKeys.Count > 0` (as
   `SshAgentFor`, `BrokerCommand.cs:186-187`); `BrokerServer.NoSocketsText` when `policy.Sockets.Count == 0`;
   `containerHost.StartRefusal(policy)` when not null. Any: `new(false, those, [])`. None: `new(true, [],
   policy.Warnings)`.

Any other exception propagates (exit 1 through `CliRunner`: never an OK).

`TswapCore/Broker/BrokerServer.cs`: `public const string NoSocketsText = "broker.json defines no sockets; add one with
'sudo tswap broker socket add'.";`, used at `:139` (same text; pure refactor).

`TswapCore/Broker/BrokerPolicy.cs`, next to `Validate`:

```csharp
/// <summary>
/// Brief T70: the first problem <see cref="Validate"/> finds in each part of <paramref name="config"/> (each route,
/// template, ssh key and socket, and the file-level fields), each the text Validate itself throws, in Validate's order.
/// Only Validate decides: this calls it on parts of the file and never on its own judgement. A second problem in the same
/// element, or one Validate would reach only after a duplicate name, is not shown. It is not a verdict
/// (<see cref="BrokerConfigFile.Check"/> decides with Validate on the whole file). <paramref name="host"/> is the host
/// context already resolved for the whole file.
/// </summary>
public static IReadOnlyList<string> Problems(BrokerConfig config, BrokerHostContext? host)
```

Its algorithm (`Try(part)` = `Validate(part, host)` returning null, or the message of one of the three kinds; `Add`
appends a non-null message not already in the list, ordinal):

1. When `config.Version` isn't `BrokerConfig.CurrentVersion`, or `Sockets` or `Routes` is null: `Add(Try(config))`
   and return (nothing else can be read in that file's terms).
2. `bare = config with { Sockets = [], Routes = [], Templates = null, SshKeys = null }`.
   `bwrapProblem = Try(bare with { SocketDir = null })` (an invalid `bwrap_path`); `dirProblem = Try(bare with {
   BwrapPath = null })` (a `socket_dir` that is present and invalid; a missing one with sockets is found in step 6).
   `clean = bare with { BwrapPath = bwrapProblem is null ? config.BwrapPath : null, SocketDir = dirProblem is null ?
   config.SocketDir : null }`.
3. Each route `r` in file order: `Try(clean with { Routes = [r] })`; refused: `Add`, and `r?.Name` into
   `refusedRoutes` when not null (a null element has no name: check the element before its `Name`); else kept.
4. `Add(bwrapProblem)`. Then each template `t` in file order: `Try(clean with { Templates = [t] })`, as routes, into
   `refusedTemplates`. With an invalid `bwrap_path` the templates are checked against the default
   (`BrokerPolicy.DefaultBwrapPath`), so their own problems still show; the one extra line this can give (a template
   binding the default bwrap's folder) is accepted.
5. Each ssh key `k` in file order: `Try(clean with { SshKeys = [k] })`, into `refusedKeys`.
6. `sockets` = each socket of the file (a null one stays null) with its `Routes`, `Templates` and `SshKeys` lists (a
   null list stays null) minus the names in the matching refused set. `kept = clean with { SocketDir =
   config.SocketDir, Routes = kept routes, Templates = kept templates (null when none), SshKeys = kept keys (null when
   none) }`. Each socket `s` of `sockets`: `Add(Try(kept with { Sockets = [s] }))`. Then `Add(Try(kept with { Sockets =
   sockets }))` (duplicate names, a socket defined twice, a missing `socket_dir`).
7. `Add(dirProblem)`; return the list.

Why this is safe: each line is `Validate`'s own; an element refused alone is reported by name; a duplicate name is
found by step 6. What it leaves out shows once the problem before it is fixed: the second problem of an element; a
socket's own problem behind a duplicate name; a duplicate socket name behind another socket's own problem (the
whole-set part stops at the first bad socket, `BrokerPolicy.cs:184-193`); and a template's bind problem that only a
fully-qualified but invalid `socket_dir` would give (`clean` drops an invalid `socket_dir`, `:162`). All are accepted (owner decision 3), because the verdict (D3) and `serve`'s message never depend
on this list.

`TswapCli/Commands/BrokerCommand.cs`:

- `HelpUsage`: `broker <serve|check|unlock|lock|status|forward|call|route|socket|template> ...`.
- `Description`: `… (serve and check, and unlock|lock|status for a broker whose slot has the vault password, as the vault
  user; forward/call in the container; sudo for route|socket|template add|remove)`.
- `Usage`, second line (right after `tswap broker serve`, so `CommandArgumentErrorTests.cs:143` still holds):
  `  tswap broker check   (as the vault user: whether this tswap would load broker.json; changes nothing)\n`.
- Dispatch: `["check", ..] => Check(ctx, args[1..])`.
- Extract `ControlTarget`'s refusal sentence (`:331-334`) into `private static string VaultUserOnly(CommandContext ctx,
  string op)` (returns `Run 'tswap broker <op>' as the vault user (<name>), without sudo.`), used by `ControlTarget` (same
  text and condition; `BrokerLockedTests.cs:1196` pins it) and by `Check`.
- `internal static BrokerContainerHost ContainerHost = BrokerContainerHost.Real;` (test seam; reset in
  `ResetSeamsForTests`). `serve` keeps its own (`BrokerServerOptions.ContainerHost`); nothing in `serve` changes.
- `Check(ctx, args)`, in this order: non-empty `args`: `throw new TswapException(Usage)`. `Ownership.IsPrivileged`:
  throw `VaultUserOnly(ctx, "check")`. `Ownership.GetOwner(ctx.Env.ConfigDir)?.Uid is { } folderUid && folderUid !=
  Ownership.EffectiveUid`: throw the same. Then `result = BrokerConfigFile.Check(Owner(ctx), ctx.Env.ConfigDir,
  Host(ctx), ContainerHost)`; the `warning:` line of D3 when `ctx.Storage is not RecordVaultStore` (added to the
  report's warnings, after the policy's); write `CheckReport(BrokerConfigFile.PathIn(ctx.Env.ConfigDir), result,
  extraWarnings)` to `ctx.Console.Out`; return `result.Loads ? 0 : 1`.
- `internal static string CheckReport(string path, BrokerCheckResult result, IReadOnlyList<string> extraWarnings)`,
  each piece through `Line(s) = Validation.TerminalSafe(s).Replace("\r\n", " ").Replace('\n', ' ')`, lines ending in
  `\n`:
  - loads: `broker.json loads: <path>`, then `warning: <w>` per warning (the policy's, then the extra ones);
  - refused: `broker.json does not load: <path>`, then `  <problem>` per problem (two spaces), then `warning: <w>` per
    extra warning, then `1 problem: 'tswap broker serve' would not start with this file.` or `<n> problems: 'tswap
    broker serve' would not start with this file.`

### Tests

New `TswapTests/BrokerCheckTests.cs`, `[Collection(StaticSeamCollection.Name)]` (it sets `BrokerCommand.Ownership`, as `BrokerLockedTests.cs:1104` does,
and the new `BrokerCommand.ContainerHost`; both reset by `ResetSeamsForTests`), CLI through `FleetMachine` with `Sudo = false`; the class
sets `BrokerCommand.Ownership = new AgentOwnership(privileged: false)` and calls `BrokerCommand.ResetSeamsForTests()` in
`Dispose`. Every test here is `[UnixFact]`/`[UnixTheory]` (the broker is Unix only), except those whose file has a template,
which are `[LinuxFact]`/`[LinuxTheory]` with `"templates are Linux only (bwrap)"`. `broker.json` is written with mode 0600 into the machine's folder.

**V1**, the base file: `socket_dir` `/run/tswap-broker`; route `good` (`https://a.example`, bearer, `"secret": "{{api-key}}"`
(a route's secret is written `{{name}}`, `BrokerPolicy.cs:255-257`; an ssh key's is a plain name), path `""`); socket `lane1` (`uid_only`, `uids` `["100999"]`, routes `["good"]`, templates `["deploy"]`); template
`deploy` (`["/usr/bin/git", "push", "origin", "{branch}"]`, `branch` pattern `brief/[a-z0-9-]+`, no binds, no `cwd`).
A row that replaces `deploy`'s argv replaces its `args` too, declaring exactly the new argv's placeholders (pattern
`[a-z0-9./-]+`): an argument declared but unused is refused first (`BrokerTemplatePolicy.cs:306-307`), before T68a's
check.
`allFacts` is a `BrokerContainerHost` with every fact true: `IsLinux` and `PeerPidfdAvailable` `() => true`,
`ReadOwnCgroup = () => "0::/a.service\n"u8.ToArray()` (as `BrokerContainerGateTests.cs:509`), and `SelinuxEnabled =
() => true` (which that line leaves real). `serveVerdict(dir)` is the D3 "yes" rows, in order:
`BrokerConfigFile.Load(DirectoryOwnerMatcher.Default, dir, host: BrokerHostContext.ForVault(dir, null))`, then
`SshAgentKeyLoader.Validate(policy)` when it has ssh keys, then `NoSocketsText` when it has no sockets, then
`BrokerCommand.ContainerHost.StartRefusal(policy)`.

**T1, the verdict theory**, two methods by the platform rule above: `ACheck_SaysWhatServeWouldSay_FileUnreadable`
(`[UnixTheory]`: V6, V7, V7b, V8, V17, whose files are refused before any template is read) and
`ACheck_SaysWhatServeWouldSay` (`[LinuxTheory]`: the other rows). `ContainerHost = allFacts` unless the row says
otherwise.
for each row, `broker check`'s exit equals the row's Exit column **and** is 0 exactly when `serveVerdict` passes (so the
table, not only the agreement, is asserted); when refused, its first message is one of
the output's problem lines, after `Line()`; and the output contains the fragment.

| Row | `broker.json` | Exit | Output contains |
|---|---|---|---|
| V1 | V1 | 0 | `broker.json loads: <path>` |
| V2 | V1 with `lane1`'s `uids` `["0"]` | 0 | `warning: socket lane1 admits uid 0` |
| V3 | V1, `deploy`'s argv T68a R1 `["/usr/bin/timeout", "5", "{prog}", "./x"]` | 1 | `argv[2] ('{prog}') holds a placeholder` |
| V4 | V1, `deploy`'s argv T68a I1 `["/bin/bash", "{script}"]` | 1 | `argv[1] ('{script}') holds a placeholder` |
| V5 | V1, `deploy`'s argv T68a I3 `["/usr/bin/python3", "-m", "{mod}"]` | 1 | `argv[2] ('{mod}') holds a placeholder` |
| V6 | `{ "version": 1, ` (truncated) | 1 | `broker.json can't be read:` |
| V7 | empty file (0 bytes) | 1 | `broker.json can't be read:` (System.Text.Json throws on input with no JSON token; checked with `dotnet fsi` on SDK 11, 2026-12-02) |
| V7b | the four bytes `null` | 1 | `broker.json is empty (null).` |
| V8 | no `broker.json` | 1 | `does not exist` |
| V9 | V1, mode 0000 (return early when `Environment.IsPrivilegedProcess`: root reads it) | 1 | `can't be read:` |
| V10 | V1, mode 0620 | 1 | `is writable by group or others` |
| V11 | `broker.json` a symlink to a V1 file | 1 | `is a symlink` |
| V12 | V1 with `"version": 2` | 1 | `version 2 is not supported` |
| V13 | V1, `lane1` with neither `container` nor `uid_only` (the v0.1 shape `template add` would still write) | 1 | `names no container` |
| V14 | V1 with `"bwrap_path": "bwrap"` | 1 | `bwrap_path must be an absolute path` |
| V15 | V1 without `socket_dir` | 1 | `has sockets but no socket_dir` |
| V16 | V1 with two `deploy` entries in the `templates` array (not a duplicate JSON key, which is `can't be read`) | 1 | `Template 'deploy' is defined twice.` |
| V17 | V1 with an unknown top-level member `"extra": 1` | 1 | `broker.json can't be read:` |
| V18 | V1 with no sockets | 1 | `broker.json defines no sockets` |
| V19 | V1, `lane1` with `"container": { "cgroup": "/system.slice/lane1.service" }` instead of `uid_only`, `ContainerHost = allFacts with { IsLinux = () => false }` (its control: the same file with `allFacts` exits 0) | 1 | `"container" needs Linux` |
| V20 | V1 with ssh keys `a` and `b`, both `"secret": "deploy-key"`, each `allowed_host_keys` `["SHA256:` + 43 × `A` + `"]` | 1 | `Ssh keys 'a' and 'b' use the same secret 'deploy-key'` |
| V21 | V1 with 65 ssh keys `k0`…`k64` (secrets `s0`…`s64`, V20's fingerprint), all in `lane1`'s `ssh_keys` | 1 | `Socket 'lane1' lists 65 ssh keys; at most 64 are allowed.` |
| V22 | V1, `deploy` with `binds` `[{ "path": "<scratch>/missing" }]` | 1 | `does not exist (or can't be resolved)` |
| V23 | V1, `deploy` with `binds` `[{ "path": "<scratch>/work" }]` and `"cwd": "/tmp"` | 1 | `must be inside one of the binds` |
| V24 | V1, `lane1`'s `templates` `["deploy", "nope"]` (an undefined name, which step 6 keeps) | 1 | `Socket 'lane1' allows template 'nope', which is not defined.` |

**V25, another owner** (unit, not through the CLI: a test can't chown): V1 written, and `BrokerConfigFile.Check(…,
ownership: fake)` and `BrokerConfigFile.Load(…, ownership: fake)` with the same fake `IUnixOwnership` whose `GetOwner`
of the `broker.json` path returns the test user's uid + 1 (the folder's the real one): `Check` refuses, `Load` throws,
and `Check`'s problems hold Load's message (`is owned by uid <n>, not by the vault folder's owner`,
`BrokerConfigFile.cs:140`).

`<scratch>` is a folder outside the machine's folder (which is the protected config folder), made as
`BrokerTemplateConfigTests`' constructor makes `_root` and `Work` (`:20-29`: resolved with `BrokerNative.RealPath`, mode
0755), so V23's bind passes the bind rule and only its `cwd` is refused; V22 and V23 exercise `Host(ctx)` →
`ForVault` → the bind rule through the CLI, which D2's rule protects.

**T2, every problem** (`ACheck_NamesEveryProblem_InServesWords`, Linux): one file with V1's `socket_dir`; routes
`good` (V1's) and `bad` (upstream `http://a.example`); templates `ok` (V1's `deploy` renamed), `r1` (V3's argv), `i1`
(V4's), `i3` (V5's); an ssh key `k` (`"secret": "deploy-key"`, `allowed_host_keys` `["SHA256:x"]`, deliberately not a valid fingerprint);
and `lane1` as V1's (`uid_only`, `uids` `["100999"]`) allowing route `good`, templates `ok` and `r1`, and no keys. Each
template's `args` declares its argv's placeholders only. Exit 1; exactly five problem lines, **in this order**
(D4's): `Route 'bad': the upstream must be an https:// URL (got 'http://'); …`; then the `r1`, `i1` and `i3` messages,
each **equal** to the message `BrokerPolicy.Parse` throws for a file holding only that template (same name); then `k`'s
message, **equal** to the one `BrokerPolicy.Parse` throws for a file holding only `k` (`Ssh key 'k': 'SHA256:x' is not a
SHA256: fingerprint …`); then `5 problems: 'tswap broker serve' would not start with this file.` No line contains `which is not
defined`, and none contains `'ok'`.

**T2b, `bwrap_path` and a template** (Linux): V1 with `"bwrap_path": "bwrap"` and `deploy`'s argv V3's: exactly two
problem lines, in this order: the `bwrap_path must be an absolute path` line, then the `argv[2] ('{prog}') holds a
placeholder` line.

**T3, the T68a corpus invariant** (in `BrokerTemplateConfigTests`, `EveryT68aRow_CheckAgreesWithLoad`, `[LinuxFact]`,
using that class's `WithTemplate`, `Template`, `ArgsFor` and `Host()`, and its own copy of `allFacts` (a private
field in that class, the same value as `BrokerCheckTests`'): read by reflection every `InlineData` row of
the three T68a theories, whose shapes differ: `APlaceholderThatCouldChooseTheProgram_IsRefused(row, argv, k, args =
"")`, `APlaceholderTheExistingCheckRefuses_KeepsItsMessage(row, argv, expected)` (args spec `""`) and
`APlaceholderThatCantChooseTheProgram_Loads(row, argv, args = "")`; a missing optional is `""`. Each row's file is
`WithTemplate(Template(argv: argv, args: ArgsFor(argv, spec)))`, which already holds `socket_dir` and the `lane1`
socket, so `Check`'s start checks pass. For each, write that file into a fresh 0700 folder (0600 file) and assert
`BrokerConfigFile.Check(…, Host(), allFacts)` agrees with `BrokerConfigFile.Load(…, host: Host())`: `Loads` equals
Load's success, and Load's message is in `Problems`. Then one file holding every refused row as a template named
`r<i>` (`Template()` writes `"name": "deploy"`, `:61`: replace that member's value with `r<i>` in each template's JSON;
`WithTemplate(…, socketTemplates: "")`, so the socket names none): `Problems` equals, in order, each row's
message from `BrokerPolicy.Parse` of a file holding only `r<i>`. Counters with floors, so coverage can't drop silently:
refused rows and loading rows each at least the count at 9889c6d (expected 160, that is 158 + 2, and 34; the
implementer confirms and writes those numbers as the floors; a lower count fails).

**T4, read-only and no vault** (`ACheck_WritesNothing_TakesNoLock_AndNeverUnlocks`, `[UnixFact]`): a machine with
`SimulatedYubiKeyService.WithKeys(11111111)`, `init --yubikey`, V1 without its template (and `lane1` without
`templates`); then `Keys.PluggedIn = []`, and as the positive control `names` now fails (an unlock can't happen). The
test takes `BrokerConfigFile.LockForEdit` on the folder and holds it, snapshots the config folder recursively (every
entry's relative path, type, length, mode and last write time; the vault folder is inside it), runs `broker check`:
exit 0, `broker.json loads:`, no `warning: … holds no record-store vault` line, and the snapshot is unchanged. Then a
**second, fresh** `FleetMachine` with no `broker.json` and no lock taken: exit 1, its folder's snapshot unchanged (no
`broker.json`, no `broker.json.lock`).

**T5, root** (`ACheck_RefusesRoot`, `[UnixFact]`): `BrokerCommand.Ownership` = a test-local `IUnixOwnership` with
`IsPrivileged` true and `EffectiveUid` the uid that owns the machine's folder (read with the real `GetOwner`), `GetOwner`
the real one, `ActAs` throwing; V1 without its template written. Exit 1, stderr contains `Run 'tswap broker check' as
the vault user (<name>), without sudo.`, where `<name>` is `BrokerNative.NameOf` of the folder's owner (here the test
user, as `BrokerLockedTests.cs:1196` writes it), stdout empty. Why this fake and not `AgentOwnership(privileged: true)`:
that one's `EffectiveUid` is 0 (`AgentTestSupport.cs:151`), so the folder-owner comparison would refuse it too, and
deleting the `IsPrivileged` refusal would change nothing T5 can see. With the euid equal to the folder owner's, only
the `IsPrivileged` refusal stands between root and the read.

**T5b, another user** (`ACheck_RefusesAUserOtherThanTheVaultUser`, `[UnixFact]`): `BrokerCommand.Ownership` = a
test-local `IUnixOwnership` with `IsPrivileged` false, `EffectiveUid` = the test user's uid + 1, `GetOwner` the real one,
`ActAs` throwing; V1 without its template written: exit 1, stderr contains the same sentence as T5, stdout empty.

**T6, usage** (`[UnixFact]`): V1 without its template written (so the mutation below would load it); `broker check
extra` exits 1, stderr contains `tswap broker check   (as the vault user`, stdout empty.

**T7, escaping** (`[UnixFact]`; the first half is a unit test of `CheckReport`): path `/x/\u001b[2Jbroker.json`, problems `["a\u001b]8;;e\u0007b‮c\r\nd",
"p2"]`, no extra warnings, gives exactly `broker.json does not load: /x/?[2Jbroker.json\n  a?]8;;e?b?c d\n  p2\n2
problems: 'tswap broker serve' would not start with this file.\n`; a loads result with warning `w\nx` and extra
warning `e‮` gives `broker.json loads: /x/?[2Jbroker.json\nwarning: w x\nwarning: e?\n`. And through the CLI: V17
with the unknown member named `"e\u001b[2Jx‮"` (written as JSON escapes): the output holds no U+001B and no U+202E
(whatever System.Text.Json's message quotes).

**T8, the fail-closed merge** (unit): `BrokerCheckResult.Refused("s", ["a", "b"]).Problems` is `["s", "a", "b"]`;
`Refused("a", ["a", "b"]).Problems` is `["a", "b"]`; `Refused("s", []).Problems` is `["s"]`; `Loads` false each time.

**T9, the sudo table driver**: in `SudoTableDrive`, after the broker config changes (`:419-425`), write V1 without its
template (and `lane1` without `templates`) into `c`'s folder (0600) and record `results["broker check"] = R(check,
check.Exit == 0 && check.Out.StartsWith("broker.json loads: ", StringComparison.Ordinal))`.

**T10, no record-store vault** (`[UnixFact]`): on a machine with no vault, V1 without its template (and `lane1`
without `templates`, so the file loads on macOS too, where templates are refused) prints `warning: <folder> holds no record-store
vault; 'tswap broker serve' refuses to start without one (broker check reads only broker.json).` and exits 0; T4's
(a record vault) doesn't print it.

### Break-it-once (one at a time; name each in the commit message)

| Mutation | Must fail |
|---|---|
| `Check` step 2 validates with `requireBinding: false` | T1 V13 |
| delete step 3's `SshAgentKeyLoader.Validate` call | T1 V20, V21 |
| delete step 3's `NoSocketsText` line | T1 V18 |
| delete step 3's `StartRefusal` line | T1 V19 |
| `Check` step 2 decides from the list instead (`problems.Count == 0`) and `Problems` skips templates (`continue` in its template loop) | T1 V3-V5, T3 |
| `Problems`' template loop `break`s after its first refused template | T2, T3 (the combined file) |
| `Problems` adds the templates before the routes | T2 (order) |
| step 4's `Add(bwrapProblem)` moves after the template loop (traced: T2b's two lines swap, the template's first) | T2b (order) |
| step 6 doesn't drop refused names from the sockets' lists | T2 (`which is not defined`) |
| `Check` takes `BrokerConfigFile.LockForEdit` before reading | T4 (held lock) |
| `Check` calls `ctx.Unlock(ctx.Storage.LoadConfig(), warnIfNoTouch: false)` before reading | T4 |
| delete the `IsPrivileged` refusal in `Check` (traced: T5's euid equals the folder owner's, so the comparison passes and V1 loads, exit 0) | T5 |
| delete the folder-owner comparison in `Check` (traced: T5b isn't privileged, so nothing else refuses, exit 0) | T5b |
| `Check` ignores extra arguments (`["check", ..]` reads none; traced: V1 loads, exit 0) | T6 |
| `Check` calls `ctx.RequireSudo("broker check")` first (traced: without sudo it refuses with "command requires") | `SudoTableMatchesBehaviour` (T9) |
| `Line` without `TerminalSafe` | T7 |
| `Refused` returns `collected` unchanged | T8 |
| delete the no-record-store warning | T10 |

### Docs (last, same commit)

- `docs/commands.md`: a sudo-table row after `broker serve`: ``| `broker check` | no | Runs as the vault user and changes
  nothing; it refuses sudo and any other user |`` (backticks as the other rows); regenerate the generated block (`TSWAP_REGENERATE_DOCS=1 dotnet test
  TswapTests --filter CommandReferenceIsCurrent`, a filtered run).
- `docs/BROKER.md`, a new `## Upgrading` section before `## Platforms` (`:953`):
  - "A new tswap can refuse a `broker.json` the old one loaded (v0.3.3 does, see [Changed in v0.3.3](#changed-in-v033-breaking)).
    `serve` refuses the whole file at start, so a broker restarted after the upgrade doesn't start (a SIGHUP keeps the
    running config). Before installing a new tswap, run the **new** binary's `broker check` on the broker host itself
    (not inside a container), as the vault user. Copy the binary, as yourself (not root), into a fresh folder the vault
    user can read and that isn't mounted `noexec` (if `/var/tmp` is, use another folder the vault user can read):"
  - ```bash
    dir=$(mktemp -d -p /var/tmp) && chmod 0755 "$dir"
    install -m 0755 ./tswap "$dir/tswap"            # the new release's binary
    sudo -iu vault "$dir/tswap" broker check
    rm -r "$dir"
    ```
  - "Use `sudo -iu vault` (`-i`): plain `sudo -u vault` can keep your `HOME`, and `check` would read another folder. If
    the broker uses `TSWAP_CONFIG_DIR`, pass it through sudo, which resets the environment: `sudo -iu vault env
    TSWAP_CONFIG_DIR=/path/to/folder "$dir/tswap" broker check`."
  - "It prints `broker.json loads: <path>` (exit 0), or `broker.json does not load: <path>` and its problems, one per
    line, each in the words `serve` would print (exit 1): the first problem of each route, template, ssh key and
    socket, and the file-level ones; a second problem in the same entry shows on the next run. The lines quote your
    `broker.json` as `serve` does. A `warning:` line says when the folder holds no record-store vault (`serve` needs
    one; the exit code is still the file's). It writes nothing, takes no lock, and never unlocks the vault (no YubiKey,
    TPM, Secure Enclave or vault password). It runs only as the vault user (it refuses root and any other user): another
    user would resolve bind paths the vault user can't, and could pass a file `serve` then refuses."
  - "It checks the file: its routes, templates (their binds against this host), ssh key list and sockets, and the
    sockets' `container` bindings against this host's kernel and SELinux and its own cgroup view (the session you run
    it from, not the broker's unit). After a clean check, `serve` can still refuse to start, each time naming why, for
    what isn't in the file: no record-store vault, or a `config.json` that isn't a record store's; this machine's slot
    (one that needs a newer tswap, is corrupt, or is a FIDO2 slot); `broker.log` that can't be opened (for example a
    root-owned one left by an earlier run under sudo); the process hardening failing; an ssh key that can't be loaded
    (its secret can't be read, it isn't a usable private key, or two keys hold the same one); the socket folder
    (missing, a symlink, not the vault user's, writable by others, its lock file can't be created or another `serve`
    holds it, an entry in the way); listening on a socket (for example a path longer than the Unix limit); a password
    broker's control socket; and the cgroup view (`check` sees your session's cgroup, `serve` its unit's). A sandbox bwrap can't run doesn't stop
    `serve`: it refuses template calls and logs why. Fix what `check` names with the tswap you have (`sudo tswap broker
    template remove` and `add`), check again, then install (`tswap installscript`) and restart the broker."
- `docs/BROKER.md:154-158` ("After every tswap upgrade"): start with "Before it, run the new binary's `broker check`
  ([Upgrading](#upgrading))."
- `docs/BROKER.md:939-940`: "Check your `broker.json` before upgrading." becomes "Check your `broker.json` with the new
  binary's `broker check` before upgrading ([Upgrading](#upgrading))."
- `AGENTS.md:121` ("No sudo, the broker"): after the `broker unlock|lock|status` sentence: "`broker check` (brief T70)
  runs only as the vault user (it refuses root and any other uid) and only reads `broker.json` (and `config.json` for
  the vault folder): exit 0 when this tswap would load it, 1 with the first problem of each entry otherwise."
- The new text must pass `SpellingTests` and `DocLinkTests` (the two in-page links: use the anchors `DocLinkTests` computes for
  the two headings, expected `#upgrading` and `#changed-in-v033-breaking`).

## Existing tests

One existing assertion changes, sanctioned by the owner (Owner decisions, 1) because the brief adds a subcommand to
`HelpUsage`: `CommandReferenceTests.Subcommands_TokenisesBothUsageShapes` (`TswapTests/Docs/CommandReferenceTests.cs:204`),
whose expected broker list becomes `["serve", "check", "unlock", "lock", "status", "forward", "call", "route", "socket",
"template"]`. `SudoTableCoversSubcommands` (`>= 9`, `:180`), `CommandArgumentErrorTests.cs:143` (usage starts with
`tswap broker serve`) and `BrokerLockedTests.cs:1196` (the unlock refusal text) hold unchanged. Any other existing
assertion that changes: stop and report.

## Out of scope

- A `--json` form, and checking a file other than the config folder's `broker.json` (an operator who wants to check
  an edited copy points `TSWAP_CONFIG_DIR` at a folder holding it, owned by the vault user).
- D3's "no" rows: the socket folder, bwrap, the vault, its slot and the ssh keys' secrets, the socket path length.
  Propose one issue in the report for the socket path length (`<real socket_dir>/<name>.ssh.sock` against the Unix
  socket path limit has no tswap check; Kestrel fails at `BrokerServer.cs:201`).
- Changing `Validate` to collect errors, or `template add`'s root-side validation (`requireBinding: false`, root's
  path access): unchanged. The uid comparison for `unlock`, `lock` and `status`.
- A release note: give it in the report (the release brief writes `docs/release-notes/v0.3.3.md`): "New: `tswap
  broker check`, run as the vault user, says whether this tswap would start with `broker.json`, naming the first
  problem of each entry, and changes nothing. Run the new binary's `broker check` before upgrading a broker host
  (BROKER.md, Upgrading)."

## Report

The commit sha; each test's first failure (quoted); each break-it-once mutation and the test that failed under it; the
T3 counts found (refused and loading rows); the `./runtests.sh --unit` summary line after the task and the full
`./runtests.sh` summary at the end; the release-note line above; the proposed issue.

## Amendment history

- Round 1 (2026-12-02): first draft.
- Owner decisions (2026-12-02): the `Subcommands_TokenisesBothUsageShapes` change is sanctioned; exit codes keep the
  repository convention (bad arguments exit 1).
- Round 2 (GLM r1 + MiMo r1; owner decision 3 on GLM I4: keep every problem). GLM I1: `SshAgentKeyLoader.Validate` in
  the verdict (V20, V21), and D3's table from a line-by-line walk of `serve`'s start. GLM I2 / MiMo I-1: `check` refuses
  any uid other than the config folder owner's (T5b). GLM I3 / MiMo I-2: one order, `Validate`'s (D4, T2). GLM M2 and
  the owner decision: "the first problem of each element" in D4 and the docs. Minors: GLM M1 (step 2's `socket_dir`
  wording; `kept` keeps the file's `socket_dir`), M3 (T2b), M4 (the collection), M5 (`effective` before the `try`), M6
  (V22, V23), M7 and MiMo M-7b (`allFacts` sets `SelinuxEnabled`), M8 (T4's fresh machine), M9 (`'ok'`), M10 and MiMo
  M-5 (the docs: `mktemp`, not root, `noexec`, `-i`, `TSWAP_CONFIG_DIR`, on the host, `container` bindings, "one per
  line"), M11 (the no-record-store warning, T10), M12 (D6, docs); MiMo M-1 (V1's names), M-2 (step 4, accepted extra
  line), M-3 (the footer says "would not start with this file"), M-4 (docs: ssh keys' secrets), M-6 (T5's name), M-7a
  (D5, Windows).
- Round 3 (GLM r2 + MiMo r2). MiMo I1: D3 and the Upgrading docs list every way `serve` can still refuse after a clean
  check (`broker.log`, hardening, the slot, ssh key secrets, the socket folder, listening, the control socket, the
  cgroup view), with the reason. GLM I1: T5 uses a root fake whose euid is the folder owner's, so deleting the
  `IsPrivileged` refusal makes T5 fail (with `AgentOwnership`'s euid 0 the comparison refused it too). GLM I2: the
  `bwrapProblem = null` row (which nothing could detect: a template without binds never meets the bwrap check) is
  replaced by moving `Add(bwrapProblem)` after the templates, which swaps T2b's order. Minors: GLM M1 (a replaced argv
  replaces `args`), M2 (T3's `allFacts` copy, the `r<i>` name replacement), M3 (T1's two methods), M4 (null element
  before `Name`), M5 and MiMo M7 (two more cases in "what it leaves out"), M6 and MiMo M6 (cgroup view of the running
  process), M7 (AGENTS.md "would load it"), M8 ("would print", the `env TSWAP_CONFIG_DIR=…` form), M9 (`ownership` is a
  test seam, used by V25), M10 (test attributes); MiMo M1 (sudo-table backticks), M2 (T2's `k` message and `lane1`'s
  binding), M3 (duplicates appear in the sockets' part), M4 (V24 undefined reference, V25 another owner), M5 (the
  collection citation), V1's route secret written `{{api-key}}`; break-it-once rows for T6 and T9.
- Round 4 (GLM r3 + MiMo r3; final: the implementer starts from this text, and the code review checks this fold
  against the code). GLM I1 (V7): pushed back with evidence: an empty file makes System.Text.Json throw (`dotnet fsi`
  on SDK 11: `JsonSerializer.Deserialize<obj>("")` throws `JsonException`), so V7 keeps `can't be read:`; the `null`
  case GLM describes is real for the four bytes `null`, added as V7b, and D4 names both. The implementer pins what the
  code gives; if V7 shows `is empty (null).` instead, that is this ruling being wrong: stop and report. MiMo I1: T10
  writes V1 without its template, so it passes on macOS. GLM M1 (D3 and the docs: a symlinked `socket_dir`, the lock
  file, a `config.json` that isn't a record store's, every ssh key load failure; "none of which is in `broker.json`"),
  M2 (T1 asserts the Exit column), M3 (V16's wording), M4 (`noexec` `/var/tmp`); MiMo M1 (the cgroup view in the
  docs' list).
