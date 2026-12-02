# Brief T68b: placeholders after a tool with subcommands load only in allow-listed shapes

**Draft.** A design brief, to review after brief T68a (`docs/briefs/t68-broker-program-placeholders.md`) is
implemented and merged. It is not ready to build: the shape grammar, the operator shapes, the seed list and the two
open owner questions below are for review first.

**Owner decisions (2026-12-02).** 1. An allow-list, not T68's per-tool blocklist (owner: "allow list"). 2. Operators
can add shapes in `broker.json` (owner: "Users should be able to modify for what they want … I have done enough
maintaining fixed lists in customer projects"): see "Operator shapes". So the built-in seed list stays small.
3. Package managers (owner: there are too many, one or more per language, for a complete built-in list): T68a's
built-in package-manager families keep refusing every placeholder after them unless an operator shape matches
(`npm view {}`), and a second `broker.json` list lets the operator name more programs that run code: see "Operator
programs that run code".

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.3.3 or later (owner). Split out of brief T68 after its review round 9 (controller ruling 2026-12-02,
brief-writer rules, "Sizing and splitting").

## Why

T68's rounds 8 and 9 closed rule E by enumeration: a per-tool list (`SubcommandExecWords`) of the subcommands of
`docker`, `podman`, `nerdctl`, `kubectl`, `oc`, `lxc`, `incus`, `flatpak`, `snap`, `machinectl`, `toolbox` and
`distrobox` that run, install, launch or publish code or configuration from a caller-chosen value. Each review round
found one more verb the list missed (round 8: `oc observe`, `machinectl copy-from`, `lxc`/`incus` `export`; round 9:
`flatpak spawn`, and `push` for docker, podman and nerdctl). These tools have hundreds of subcommand paths, and new
versions add more, so a blocklist can't be shown complete. An allow-list turns it around. The claim becomes "each
allowed shape is safe", which a reviewer can check shape by shape, and a verb nobody listed refuses (fail closed).

## Scope

T68b claims precise coverage of one class: a placeholder after a program that `Validation.IsSubcommandTool` accepts,
package managers included (T68a's `PackageManagers` families are all `SubcommandTools` names). Every such placeholder refuses unless the
template's words after the tool match an allowed shape exactly: a built-in shape or one the operator added in
`broker.json` ("Operator shapes"). Each built-in shape carries a reason why no value
of its placeholder can choose the program, the code, or a configuration that names either. A shape whose reason is
wrong is a defect of this brief; an operator shape is the operator's to judge (the docs say how). A subcommand path with no shape is refused, not a residual. For a package manager
no shape is built in: T68a's rule (every placeholder after it refuses) holds unless an operator shape matches. A
package manager or other code-running program that `run` doesn't know stays the documented residual, unless the
operator names it in `refuse_after` ("Operator programs that run code").

## File ownership

| File | What this brief changes |
|---|---|
| `TswapCore/Broker/Templates/BrokerTemplatePolicy.cs` | T68a's rule E for non-package-manager tools is replaced by a private `SubcommandShapes` list and a matcher; the package-manager clause consults the operator shapes first; a new clause for the operator's `refuse_after` families |
| `TswapCore/Broker/BrokerConfig.cs` | new `AllowShapes` and `RefuseAfter` properties (`allow_shapes`, `refuse_after` under the file's snake-case naming, `:224`) on the `broker.json` record |
| `TswapCore/Broker/BrokerPolicy.cs` | `Validate` parses and checks `allow_shapes` and `refuse_after` before the templates (`:155`) and hands the built-in plus operator shapes to the template validator |
| `TswapCli/Commands/BrokerCommand.cs` | `broker shape add` and `broker shape remove` (dispatch beside `template add`/`remove`, `:64-65`); `Usage` |
| `TswapTests/BrokerTemplateConfigTests.cs` | new theories (below) |
| `TswapTests/BrokerCommandTests.cs` | the two commands |
| `docs/BROKER.md` | T68a's bullet 3 lists the built-in shapes; a new "Operator shapes" subsection; the "Changed in v0.3.3 (breaking)" section (or the next release's) names the newly refused templates |

`Validation.cs` is not changed: the matcher uses T68a's `IsSubcommandTool` and `ProgramNameOf`.

## Design (fail closed)

Let `t = P(k)` be the subcommand tool before placeholder word `k`, named exactly as `run` names it. A name that only
matches by family (`kubectl1.29`) is already refused by T68a's rule V. The template's words `argv[t+1..]`, to the end of
argv, must match one shape of that tool word for word. If they don't, word `k` is refused. T68a's other rules (A, B,
C, D, F, G, H, T, V) still run first and keep their messages.

A shape is the tool and a list of shape words. Each shape word is one of:
- `word`: this exact literal, compared ignoring case. Options appear like this (`--rm`, `-e`, `-n`) and never as a
  pattern.
- `<lit>`: any one literal word with no placeholder that doesn't start with `-`.
- `{}`: one word that is a single whole placeholder.
- `prefix{}`: one word made of a literal prefix and then a single placeholder at its end, nothing after it. The prefix
  is exact text or `<lit>` text, and it ends in `=` or `/` (`<lit>={}`, `deployment/{}`). A placeholder in the prefix
  doesn't match.

There are no optional words, no repetition and no "any options". A template with an extra word, a missing word or
another option doesn't match. The argument's pattern still applies at call time: `allow_leading_dash` must be false
for every placeholder in a shape (the shape says nothing about a leading `-`), and a placeholder that is
dash-allowed doesn't match.

Refusal message, for a placeholder after a subcommand tool that matches no shape: `argv[k] ('<word>') holds a
placeholder after '<tool>' in a shape the broker doesn't allow (BROKER.md lists the built-in shapes); write the word
as a literal, call a script of your own that takes the value and runs '<tool>', or, if you are sure the shape is safe,
add it: sudo tswap broker shape add <tool> <word>...` Only `BrokerPolicy.Printable` text, as in T68a.

### Operator shapes (owner decision 2)

- **Field.** `broker.json` gains `allow_shapes`, a list of objects `{"tool": "docker", "words": ["start", "{}"]}`, in
  the same grammar as the built-in list. `tool` is a bare program name; `words` are the shape words after it. The
  template matcher uses the built-in shapes plus the operator's; an operator shape adds, it never removes or narrows a
  built-in one.
- **Where it is read.** Only when `broker.json` loads: at `broker serve` start and on SIGHUP. `broker.json` is the
  vault user's file and changing it needs sudo (as `broker route`/`socket`/`template` do), so an agent calling the
  broker can't widen the list. Nothing in a call or a template can add a shape.
- **Validated on load, fail closed.** A malformed shape is a `BrokerConfigException` that refuses the whole file, like
  every other `broker.json` error: `broker serve` won't start, and a SIGHUP reload keeps the current configuration (the
  existing reload behaviour). The message names the entry: `broker.json: allow_shapes[<i>] ('<tool> <words>'): <reason>`,
  with `BrokerPolicy.Printable` text. Malformed means any of these:
  - `tool` isn't exactly a name `Validation.IsSubcommandTool` accepts. A family member (`kubectl1.29`), a path, a
    wrapper (`sudo`) or a plain program (`curl`) is refused. A package manager (`npm`, `uv`, …) is accepted: its
    shape is the only way a placeholder after it loads (owner decision 3).
  - `words` is empty, or has no placeholder word.
  - A word fits none of the four forms. That covers `{}` with text after it (`{}x`), two placeholders in one word
    (`{}={}`), a placeholder in a prefix, a prefix that doesn't end in `=` or `/`, a word starting `<` that isn't
    exactly `<lit>`, and a `{` or `}` anywhere else.
  - A word isn't printable (`BrokerPolicy.Printable` changes it).
  - It repeats another operator shape (refused, like a duplicate route).
  - A shape equal to a built-in one loads with a warning (the policy's `warnings` list), not a refusal.
- **What an operator shape can't do.** It replaces only rule E's decision for that tool. T68a's other rules still run
  first, so a shape can't make a wrapper's command, an interpreter's script or an `ssh` option value a placeholder.
  And a placeholder whose argument is dash-allowed never matches any shape, built-in or operator.
- **Commands.** `sudo tswap broker shape add <tool> <word>...` and `sudo tswap broker shape remove <tool> <word>...`
  fit the existing `broker route|socket|template add|remove` commands. Each does `ctx.RequireSudo`, takes
  `BrokerConfigFile.LockForEdit`, reads the file and saves it (as `RouteAdd`, `BrokerCommand.cs:600-616`, does).
  `add` runs the load-time check on the new shape and refuses to save a malformed one, with the same message. Both
  print the SIGHUP reload hint. There is no `list`: none of the sibling commands has one, so the operator reads
  `broker.json`.
- **Docs (BROKER.md "Operator shapes").**
  - The operator owns the safety of every shape they add. tswap checks only the grammar, not what the tool does with
    the value.
  - A shape is unsafe when its placeholder sits where the tool:
    - runs the value as a program or command (`flatpak spawn --host {}`, `docker run --rm <lit> {}`);
    - reads it as a file or reference of code or configuration (`kubectl apply -f {}`, `docker build -f {}`,
      `--kubeconfig={}`, an image to run or pull);
    - takes it as a subcommand word (`docker {}`, `lxc storage volume {}`);
    - takes it as a destination that receives the template's data or credentials (`docker image push {}`,
      `oc login {}`).
  - One safe and one unsafe example: `kubectl get pods {}` is safe, `kubectl apply -f {}` is not.
  - Prefer a script of your own that checks the value.

### Operator programs that run code (owner decision 3)

- **Field.** `broker.json` gains `refuse_after`, a list of bare program names (`["mix", "nimble", "cabal"]`). Each
  names a family, matched as T68a's built-in lists match (its "Name families" pattern, the same timeout rule, so
  `mix1.15` is in `mix`'s family). A placeholder after a program position (T68a's `positions`) whose name is in one
  of those families is refused, whatever follows. It works like T68a's package-manager clause, and operator shapes
  don't apply to these names. Message: `argv[k] ('<word>') holds a placeholder after '<program>', which broker.json's
  refuse_after lists as running code; write the word as a literal or call a script of your own.`
- **Only adds.** An entry can only add refusals. Nothing in `refuse_after` can remove or narrow a built-in family:
  there is no negation syntax, and a malformed entry refuses the file. An entry that names a built-in family (`npm`)
  loads with a warning.
- **Validated on load, fail closed**, like `allow_shapes`: a malformed entry refuses the whole `broker.json` with
  `broker.json: refuse_after[<i>] ('<name>'): <reason>`. Malformed means:
  - not a string, or empty;
  - not matching `^[a-z0-9][a-z0-9._+-]*$` (ignoring case), which rules out a path, a space, a `!` or `-` prefix, and
    a pattern character (`*`, `?`, `[`);
  - a repeat of another entry.
- **No command for now.** The operator edits `refuse_after` by hand, with sudo, as the file needs. A
  `broker shape`-style command can come later if operators ask.
- **Docs.** A program the check doesn't know is taken as a plain program (the documented residual). Operators should
  add the package managers and task runners of the languages they use (`mix`, `nimble`, `cabal`, `stack`, `dub`,
  `opam`, `rebar3`, …) to `refuse_after`.

### Seed shapes (from T68a's L rows and its accepted over-refusals; BROKER.md has no subcommand-tool template)

| Tool | Shape | Reason the placeholder can't choose code |
|---|---|---|
| `kubectl` | `rollout restart deployment/{}` (T68a L6) | names an existing deployment; restart reruns its own spec |
| `kubectl` | `rollout status deployment/{}` | reads status |
| `kubectl` | `get <lit> {}` | reads one named object |
| `kubectl` | `get <lit> -l <lit> {}` (T68a L18) | as above, with a fixed label selector |
| `kubectl` | `get <lit> -n {}` | the namespace is read from, not written to |
| `kubectl` | `logs {}` | reads one pod's logs |
| `kubectl` | `config use-context {}` (T68a L27) | picks among contexts the kubeconfig already holds; it picks the server, so BROKER.md warns (as T68a does) |
| `kubectl` | `create secret generic <lit> --from-literal=<lit>={}` | the value is stored as data, never run |
| `docker` | `image inspect {}` (T68a L26) | reads metadata |
| `docker` | `run --rm -e <lit>={} <lit>` | an environment value for the operator's image, which runs its own entrypoint |
| `docker` | `logs {}` | reads one container's logs |
| `podman` | `image inspect {}`, `logs {}` | as docker |

Candidates the owner decides on (question 4), not seeded: `docker start {}`, `docker tag {} {}`, `docker compose
up {}`, `docker run <lit> <lit> {}` (an argument to an operator-chosen command in the image), `docker pull {}`,
`flatpak update {}`, `snap refresh {}`, `kubectl scale --replicas {} deployment/<lit>`.

## Tests (`BrokerTemplateConfigTests`, `[LinuxTheory]`, every pattern `[a-z0-9./ -]+`, not dash-allowed)

Loads: T68a's L6, L18, L26 and L27 (unchanged), and one row per seed shape (BL1, BL2, … in the table's order, each
with a concrete argv).

Refused, moved from T68a (they loaded only under its round 8-9 per-tool list; numbers kept):

| Row | argv | k |
|---|---|---|
| R82 | `["/usr/bin/podman", "machine", "ssh", "{vm}", "{cmd}"]` | 3 |
| R92 | `["/usr/bin/docker", "plugin", "install", "{name}"]` | 3 |
| R93 | `["/usr/bin/flatpak", "install", "flathub", "{app}"]` | 3 |
| R95 | `["/usr/bin/kubectl", "apply", "-n", "production", "{file}"]` | 4 |
| R132 | `["/usr/bin/docker", "stack", "deploy", "{file}"]` | 3 |
| R133 | `["/usr/bin/docker", "buildx", "bake", "{target}"]` | 3 |
| R135 | `["/usr/bin/podman", "container", "runlabel", "install", "{image}"]` | 4 |
| R136 | `["/usr/bin/nerdctl", "apparmor", "load", "{profile}"]` | 3 |
| R139 | `["/usr/bin/oc", "adm", "must-gather", "{image}"]` | 3 |
| R140 | `["/usr/bin/lxc", "config", "device", "add", "c1", "{name}", "disk", "source=/srv"]` | 5 |
| R142 | `["/usr/bin/incus", "launch", "images:debian/12", "{name}"]` | 3 |
| R143 | `["/usr/bin/flatpak", "remote-add", "flathub2", "{url}"]` | 3 |
| R144 | `["/usr/bin/snap", "set", "mysnap", "{kv}"]` | 3 |
| R145 | `["/usr/bin/machinectl", "import-tar", "./x.tar", "{name}"]` | 3 |
| R148 | `["/usr/bin/oc", "observe", "services", "--", "/bin/sh", "{script}"]` | 5 |
| R149 | `["/usr/bin/machinectl", "copy-from", "m", "/etc/hosts", "{dst}"]` | 4 |
| R150 | `["/usr/bin/lxc", "export", "c1", "{file}"]` | 3 |
| R151 | `["/usr/bin/incus", "export", "c1", "{file}"]` | 3 |
| R152 | `["/usr/bin/machinectl", "edit", "m", "{x}"]` | 3 |
| R153 | `["/usr/bin/oc", "policy", "add-role-to-user", "admin", "{user}"]` | 4 |
| R154 | `["/usr/bin/snap", "remodel", "./m.assert", "{x}"]` | 3 |
| R155 | `["/usr/bin/kubectl", "config", "set-credentials", "u", "{x}"]` | 4 |
| R156 | `["/usr/bin/docker", "image", "pull", "{img}"]` | 3 |
| R157 | `["/usr/bin/docker", "save", "-o", "x.tar", "{img}"]` | 4 |
| R158 | `["/usr/bin/lxc", "query", "/1.0/instances", "{x}"]` | 3 |

Refused, new (the round-9 holes and the grammar's edges):

| Row | argv | k | Why it must refuse |
|---|---|---|---|
| B1 | `["/usr/bin/flatpak", "spawn", "--host", "/bin/sh", "{script}"]` | 4 | GLM r9 I-1 |
| B2 | `["/usr/bin/docker", "image", "push", "{ref}"]` | 3 | MiMo r9 I-1 |
| B3 | `["/usr/bin/podman", "image", "push", "{ref}"]` | 3 | MiMo r9 I-1 |
| B4 | `["/usr/bin/nerdctl", "image", "push", "{ref}"]` | 3 | MiMo r9 I-1 |
| B5 | `["/usr/bin/docker", "manifest", "push", "{list}"]` | 3 | MiMo r9 I-1 |
| B6 | `["/usr/bin/oc", "observe", "services", "--for=condition=Available", "--", "/bin/sh", "{script}"]` | 6 | GLM r9 M-7 (R148 with oc's required `--for`) |
| B7 | `["/usr/bin/lxc", "storage", "volume", "{x}", "pool", "vol", "{z}"]` | 3 | GLM r9 M-9 (a placeholder at the third word picks the leaf) |
| B8 | `["/usr/bin/oc", "secrets", "new", "{name}", "--from-file=./x"]` | 3 | GLM r9 M-10 |
| B9 | `["/usr/bin/docker", "trust", "signer", "add", "{name}", "./key.pub"]` | 4 | GLM r9 M-10 |
| B10 | `["/usr/bin/nerdctl", "import", "./x.tar", "{name}"]` | 3 | MiMo r9 M-2 |
| B11 | `["/usr/bin/docker", "image", "inspect", "{img}", "{extra}"]` | 3 | a seed shape with an extra word |
| B12 | `["/usr/bin/kubectl", "config", "use-context", "{ctx}", "--kubeconfig", "./k"]` | 3 | a seed shape with an extra option |
| B13 | `["/usr/bin/docker", "run", "--rm", "-e", "K={v}", "img", "{cmd}"]` | 4 | the run seed with a command after the image |
| B14 | `["/usr/bin/docker", "run", "--rm", "-e", "K={v}", "{img}"]` | 4 | `<lit>` holding a placeholder (word 5 too) |
| B15 | `["/usr/bin/kubectl", "create", "secret", "generic", "s", "--from-literal={k}={v}"]` | 5 | a placeholder in the prefix |
| B16 | `["/usr/bin/kubectl", "get", "pods", "{name}"]`, `name` dash-allowed | 3 | a dash-allowed placeholder in a shape |

Operator shapes (`BrokerTemplateConfigTests` for loading, `BrokerCommandTests` for the commands):

| Row | broker.json | Expected |
|---|---|---|
| O1 | `allow_shapes: [{"tool": "docker", "words": ["start", "{}"]}]`, template `["/usr/bin/docker", "start", "{c}"]` | loads (`Program` is `/usr/bin/docker`) |
| O2 | the O1 template with no `allow_shapes` | refused with the shape message (k=2; T68a's slot clause decides first if it still runs, so assert the message T68b gives) |
| O3 | the O1 shape, its template's `c` dash-allowed | refused (a dash-allowed placeholder never matches) |
| O4 | `allow_shapes` entries, one file each: `{"tool": "kubectl1.29", …}`, `{"tool": "sudo", …}`, `{"tool": "curl", …}`, `"words": []`, `"words": ["start"]`, `["start", "{}x"]`, `["get", "{}={}"]`, `["get", "<x>"]`, `["get", "a{}"]`, a duplicate of another operator shape | the whole file refused with `allow_shapes[<i>]` in the message; no template loads |
| O5 | an operator shape equal to the built-in `image inspect {}` for docker | loads, with one warning |
| O6 | `sudo tswap broker shape add docker start {}`, then `shape remove docker start {}` | the saved `broker.json` holds the shape, then doesn't; without sudo both refuse; `shape add docker start {}x` refuses and leaves the file unchanged |
| O7 | `allow_shapes: [{"tool": "npm", "words": ["view", "{}"]}]`, template `["/usr/bin/npm", "view", "{pkg}"]` | loads |
| O8 | the O7 template with no `allow_shapes` | refused (T68a's package-manager clause) |
| O9 | `refuse_after: ["mix"]`, templates `["/usr/bin/mix", "run", "{x}"]` and `["/usr/bin/mix1.15", "deps.get", "./x", "{x}"]` | both refused (k=2 and k=3), with the `refuse_after` message |
| O10 | the O9 templates with no `refuse_after` | `mix run {x}` loads (a program in no list: the residual); `mix1.15` loads too |
| O11 | `refuse_after` entries, one file each: `""`, `"/usr/bin/mix"`, `"mix run"`, `"mi*"`, `"!npm"`, `"-npm"`, `5`, a duplicate | the whole file refused with `refuse_after[<i>]` in the message |
| O12 | `refuse_after: ["mix", "npm"]`, template `["/usr/bin/npm", "install", "--save-dev", "{pkg}"]` | still refused by T68a's package-manager clause, with its message (the built-in family is kept); the file loads with one warning for `npm` |

T68a's refused rows after subcommand tools (R17, R54-R56, R59, R60, R91, R94, R96, R134, R137, R138, R141, R159)
must still refuse, with the messages T68a gives where its other rules decide first.

Break it once:
- Drop the shape list (nothing matches). L6, L18, L26, L27 and every BL row must fail.
- Fall back to T68a's rule E when no shape matches, instead of refusing. B1-B10 and every moved row must fail.
- Match a shape as a prefix of the words, not all of them. B11, B12 and B13 must fail.
- Let `<lit>` and the prefix of `prefix{}` hold a placeholder. B14 and B15 must fail.
- Ignore `allow_leading_dash`. B16 and O3 must fail.
- Ignore `allow_shapes`. O1 and O7 must fail.
- Ignore `refuse_after`. O9 must fail (both templates).
- Match `refuse_after` names exactly, not by family. O9's `mix1.15` template must fail.
- Let a `refuse_after` entry that names a built-in family take that family out of the built-in list. O12 must fail
  (it is refused with the `refuse_after` message instead of T68a's).
- Accept every operator shape without the load-time check. O4 must fail, each entry on its own.

## Questions for the owner

Questions 1 (allow-list or blocklist), 2 (operator shapes) and 3 (package managers) were decided on 2026-12-02 (top
of this brief). Still open:

4. Which of the candidate shapes above should be seeded? Operators can add any of them themselves, so the draft
   keeps the seed list small.

## Out of scope

- Programs outside `run`'s `SubcommandTools` (T68a's residual list, `importctl`, `distrobox-export`,
  `distrobox-host-exec`, `buildah`, `crictl`, …): a later brief could extend the allow-list to them.
- The per-tool blocklist's open review items (GLM r9 M-3 to M-6, M-10's word list; MiMo r9 M-1 to M-3: dead or
  missing row words, citations, the criterion's wording). They don't apply to an allow-list, which the owner chose.

## Amendment history

- **Draft (2026-12-02).** Written from T68 round 9's split. The rows that only the round 8-9 per-tool list refused
  moved here from T68a. The round-9 holes (GLM I-1, M-7, M-9, M-10; MiMo I-1, M-2) were added as rows B1-B10.
- **Owner decisions (2026-12-02).** Question 1: an allow-list. Question 2: operators can add shapes in `broker.json`.
  Added the "Operator shapes" design: the `allow_shapes` field, load-time validation that fails closed,
  `broker shape add|remove` (no `list`, matching the sibling commands), the docs' safety text, rows O1-O6 and three
  more break-it-once mutations. Questions 3 and 4 stay open.
- **Owner decision (package managers, 2026-12-02).** Question 3: the built-in package-manager families keep refusing
  unless an operator shape matches. A second `broker.json` list, `refuse_after`, lets the operator name more programs
  that run code; it matches by family, is validated on load, fails closed and can only add refusals. Rows O7-O12 and
  four more break-it-once mutations. Only question 4 is still open.
