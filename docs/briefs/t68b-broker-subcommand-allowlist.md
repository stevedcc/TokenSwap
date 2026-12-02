# Brief T68b: placeholders after a tool with subcommands load only in allow-listed shapes

**Draft: owner may still choose the blocklist instead.** A design brief, to review after brief T68a
(`docs/briefs/t68-broker-program-placeholders.md`) is implemented and merged. It is not ready to build: the shape
grammar, the seed list and the owner questions below are for review first.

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

T68b claims precise coverage of one class: a placeholder after a program that `Validation.IsSubcommandTool` accepts
and that is not in a `PackageManagers` family (T68a's "Name families"). Every such placeholder refuses unless the
template's words after the tool match an allowed shape exactly. Each shape in the list carries a reason why no value
of its placeholder can choose the program, the code, or a configuration that names either. A shape whose reason is
wrong is a defect of this brief. A subcommand path with no shape is refused, not a residual. Package managers keep
T68a's rule (every placeholder after them refuses) unless the owner chooses otherwise (question 3).

## File ownership

| File | What this brief changes |
|---|---|
| `TswapCore/Broker/Templates/BrokerTemplatePolicy.cs` | T68a's rule E for non-package-manager tools is replaced by a private `SubcommandShapes` list and a matcher; the package-manager clause stays |
| `TswapTests/BrokerTemplateConfigTests.cs` | new theories (below) |
| `docs/BROKER.md` | T68a's bullet 3 lists the allowed shapes; the "Changed in v0.3.3 (breaking)" section (or the next release's) names the newly refused ones |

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
placeholder after '<tool>' in a shape the broker doesn't allow (BROKER.md lists the allowed shapes); write the word as
a literal, or call a script of your own that takes the value and runs '<tool>'.` Only `BrokerPolicy.Printable` text,
as in T68a.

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

T68a's refused rows after subcommand tools (R17, R54-R56, R59, R60, R91, R94, R96, R134, R137, R138, R141, R159)
must still refuse, with the messages T68a gives where its other rules decide first.

Break it once:
- Drop the shape list (nothing matches). L6, L18, L26, L27 and every BL row must fail.
- Fall back to T68a's rule E when no shape matches, instead of refusing. B1-B10 and every moved row must fail.
- Match a shape as a prefix of the words, not all of them. B11, B12 and B13 must fail.
- Let `<lit>` and the prefix of `prefix{}` hold a placeholder. B14 and B15 must fail.
- Ignore `allow_leading_dash`. B16 must fail.

## Questions for the owner

1. Allow-list (this brief) or T68's round-9 blocklist with more review rounds? The blocklist refuses fewer existing
   templates. The allow-list is the only one of the two that can be shown complete.
2. Should an operator be able to add shapes in `broker.json` (for example `"subcommand_shapes"`), or must every shape
   be in code and reviewed? Draft: code only.
3. Should package managers get shapes too (`npm view {}`), or keep T68a's rule that refuses every placeholder after
   them? Draft: keep it.
4. Which of the candidate shapes above should be seeded?

## Out of scope

- Programs outside `run`'s `SubcommandTools` (T68a's residual list, `importctl`, `distrobox-export`,
  `distrobox-host-exec`, `buildah`, `crictl`, …): a later brief could extend the allow-list to them.
- The per-tool blocklist's open review items (GLM r9 M-3 to M-6, M-10's word list; MiMo r9 M-1 to M-3: dead or
  missing row words, citations, the criterion's wording). They don't apply to an allow-list. They come back only if
  the owner chooses the blocklist (question 1).

## Amendment history

- **Draft (2026-12-02).** Written from T68 round 9's split. The rows that only the round 8-9 per-tool list refused
  moved here from T68a. The round-9 holes (GLM I-1, M-7, M-9, M-10; MiMo I-1, M-2) were added as rows B1-B10.
