# Brief B5g: extract explains itself, a short number never spreads, and metadata is not a secret (#557)

Milestone 0.4: before `v0.4.0-rc.2` (#552). Branch `brief/b5g`, made from `main` at 65fa941 (B5f, PR #578, merged). Code
citations are at ac0c02f (B5f's tip).

This is a **lighter brief**. It gives the outcome, the owner's decisions, the constraints and the acceptance tests.
How to build it is yours to decide; read the code. If something here is ambiguous, or the code does not do what this
brief says it does, stop and report.

## Background

B5f's acceptance rescan of 464 public Helm `values*.yaml` files (#557,
https://github.com/stevedcc/TokenSwap/issues/557) cut the noise from 798 items to 264. Both seeded scans caught 385/385,
with 0 leaks. Reading the 112 remaining conversions showed a class that is worse than noise: **extract would rewrite
settings that have nothing to do with any secret.**

Real examples (the orchestrator's probes with the ac0c02f binary, `extract --dry-run --json`):

| File | Line | Outcome today |
|---|---|---|
| bitwarden self-host `values.yaml` | `absoluteRefreshTokenLifetimeSeconds: "30"` | converted, `reused: new` |
| same file, 5 lines | `livenessProbe.initialDelaySeconds: 30`, `timeoutSeconds: 30` | converted, `reused: run` |
| authelia `values.yaml` | `configMap.totp.secret_size: 32` | converted, `reused: new` |
| same file, 2 lines | `…password.scrypt.key_length: 32`, `…password.[key].key_length: 32` | converted, `reused: run` |

A minimal probe reproduces it:

```yaml
absoluteRefreshTokenLifetimeSeconds: "30"
probe:
  initialDelaySeconds: 30
  other: 30
```

All three lines are converted, and the last two have `reused: run`. A real run would replace every `30` in the file
with a reference to one stored "secret", which breaks the chart. In the whole scan, 45 conversions have
`reused: run` (61 at b8bd2cd).

Two separate causes:
1. **The first value is stored at all.** `IsCount` (`TswapCore/Extract/Exclusions.cs:271`) silences a K-only number
   under a quantity word only when the scalar is plain (or a JSON number). A quoted `"30"` isn't plain, so the K hit
   from `Token` converts it. `lifetime` isn't a quantity word either. In the authelia case, `secret_size: 32` alone is
   silent but converts under a `totp:` parent, so a hit other than K-only is involved there: **find it and say which**.
2. **An equal value elsewhere converts with it.** Once a value is stored, every other scalar with the same value is
   judged stored and gets `reused: run` (`ExtractScan.cs:285-288`). For a real password that is right: every copy must
   go. For `30` it rewrites unrelated settings.

## The owner's goals

- **Never burn a secret.** No value, or any part of one, is ever printed, logged or put in `--json`.
- **Never silently miss a real secret.** Every value with a secret's shape (a V hit, an entropy hit, a Kubernetes or C
  hit) keeps today's outcome. Each item has "still caught" rows to prove it.
- **Trying extract must be safe.** A run must not rewrite settings that hold no secret. (Owner, 2026-12-15: a key like
  `absoluteRefreshTokenLifetimeSeconds` is metadata about a token, not a secret.)
- The keyword list stays strict (owner: quality keyword matching is what keeps the output readable).

## Item 0: `tswap -v extract` explains each item (owner request, 2026-12-15)

**Now.** Every judgement carries its rule hits (`RuleHits`: K, V, entropy, Kubernetes, C, F, Chosen, …) and its table
row, but the output shows only `action`, `reason` (for items left in place) and `reused`. Nobody can tell why a line
was converted without reading the code. That is how the authelia `totp` case above went unexplained.

**Decision.** The existing global verbose flag (`-v`/`--verbose`, before the command, `CliEnvironment.cs:106`) turns
on an explanation for extract:
- **Text:** under each item, one line saying why, naming every rule that hit it and what matched. For example:
  - `why: key word "token" (K)`
  - `why: random-looking value (entropy)`
  - `why: equal to the value stored at line 1`
  - `why: in the vault as <name>`
  - `why: Kubernetes Secret data`
  - `why: capability URL (C)`
  - for an item left in place or silenced by an exclusion, the exclusion as well, e.g. `excluded: built-in last word "namespace"`
- **`--json`:** each item gains a `why` object: the hits (stable lower-case names), the matched key words, the table
  row, and for an equal-value repeat the line and column of the value it equals. Without `-v` the JSON is unchanged.
- **Silenced values:** with `-v`, a value that a rule hit but that ended silent (a K-only silencer: placeholder, count,
  duration, setting, reference, template, …) is listed too, as a `silenced` line naming the hit and the silencer. This
  answers "why wasn't this flagged?". It is listed only with `-v`.

**Never a value.** A `why` line names rules, key words and positions only, never a value or any part of one. Key words
are key text, already printed in key paths, and pass through the same key-path redaction. A key word that is
redacted in the key path is redacted in the `why` line too.

**Rows:**
- One row per hit type (K, V, entropy, Kubernetes, C, F, Chosen, vault, equal-value repeat) and one per exclusion row,
  each asserting the `why` text and the `--json` `why` object.
- One `silenced` row per K-only silencer.
- Without `-v`: text and `--json` byte-for-byte as before on an existing fixture.
- `NoValue` on every row, with `-v`.
- Break-it-once: print the matched value instead of the key word in one hit's line → its `NoValue` fails.

Use it in items 1 and 2: each commit names the hits for its examples as `-v` prints them.

## Item 1: an equal short or numeric value is listed, never converted (the safety net)

**Decision.** When a scalar is judged stored **only because its value equals a value stored elsewhere in this run**
(it has no hit of its own that would store it), and that value is **all digits** (optionally with one `.` or a leading
`-`) **or shorter than 8 characters** (owner decision, 2026-12-15), it is not converted. It becomes an `elsewhere` item (left in place, as B5f's
item A lists repeats), so the user sees it. The value stays in redaction S, as today, so no output prints it.

A scalar with its own storing hit is unchanged: `password: 30` next to another `password: 30` still converts both.

**Rows** (each in text and `--json`, each with `NoValue`):
- The minimal probe above, with item 2 disabled by a test seam or with a key item 2 doesn't cover (for example
  `apiToken: "30"`): line 1 converted; `initialDelaySeconds: 30` and `other: 30` are `elsewhere` items, not converted.
- The same with a value of 7 letters (`hunter2`): the repeat is an `elsewhere` item.
- **Still caught:** a value of 8 or more non-digit characters (`Winter2025!`) under `password:` and repeated under
  `other:` → both converted, as today. A random 32-character value repeated → both converted.
- **Still caught:** a value already in the vault, repeated → as today.
- Break-it-once: drop the length/digit test → the first two rows fail.

## Item 2: metadata about a secret is not a secret

**Decision.**
1. `IsCount` also accepts a **quoted** scalar (YAML single- or double-quoted, or a JSON string) whose whole content is
   a plain integer or decimal number.
2. The quantity words gain `lifetime`, `ttl`, `timeout`, `interval`, `expiry`, `minutes`, `hours`, `days`, `ms`,
   `millis` and `milliseconds`. (`size`, `length`, `bits` and `seconds` are there already.)
3. The authelia `totp` case: once you have named the hit that converts `totp.secret_size: 32`, apply the decision
   below that fits. If none fits, stop and report.
   - If it is a K hit from the parent key, and the last key's words include a quantity word, the count rule applies
     as it does for a K hit from the key itself.
   - If it is any other hit (V, entropy, Kubernetes, C), stop and report: that is not a K-only value.

**Rows:**
- Silent: `absoluteRefreshTokenLifetimeSeconds: "30"`, `tokenLifetime: 30`, `tokenTtl: '3600'`, `sessionTimeout: "15"`,
  `secret_size: "32"`, `refreshTokenExpiry: 86400`, and `totp:` / `secret_size: 32`.
- **Still caught:** `tokenLifetime: s3cr3tV4lue!` (not a number) → as today. `pin: "1234"` and `passcode: "123456"`
  (no quantity word) → converted, as today. A random value under `secretTtl:` → as today (an entropy hit isn't K-only).
- Break-it-once: remove the quoted-number branch → the `"30"` and `'3600'` rows fail; remove `lifetime` → the
  `tokenLifetime` row fails.

## Constraints

- **Rules:**
  - AGENTS.md: TDD, one commit per item, UK spelling.
  - No hardware suites, `ykman`, `sudo` or real vaults.
- **Every new test** checks that no value appears in stdout, stderr or `--json` (`NoValue`). Short values that appear
  in ordinary report text (`30`, `32`) are checked through a sentinel value in the same file, as B5f's item D did.
- **"Still caught" rows** in every item. Silencing or un-converting a value with a V, entropy, Kubernetes or C hit is a
  stop and report.
- **Existing tests:** list every changed existing assertion in its commit (file:line, old → new, the rule that moved
  it). A changed outcome that this brief does not decide is a stop and report.
- **Docs:** update `docs/commands.md` (the `elsewhere` description and the count rule) and
  `docs/design/2026-12-171-bootstrap-design.md` where it states these rules.
- **Platform tests:** grep `[WindowsFact]`, `[MacFact]` and platform early-outs for tests asserting an outcome you
  changed.
- **Order:** item 0 (the explanation, so the rest can be checked with it), then item 1 (the safety net), then item 2.
- Never rebase. At the end, run the one full `./runtests.sh`, quote its summary line in an empty final commit, and
  report.

## Acceptance (the orchestrator's, after merge)

On the router VM, compared with ac0c02f:
- **Plain chart scan**, run with `-v`, so the remaining items can be grouped by cause: fewer than 264 items, and **no conversion with `reused: run` whose value is all digits or
  shorter than 8 characters**.
- **Seeded scan** and **lower-case seeded scan:** 385/385 each.
- **0 leaks** (every seeded value of 6+ characters, in text and `--json`).

## Out of scope

- Image `repository` values that convert through a C hit (`ghcr.io/external-secrets/external-secrets`), as in B5f.
- Usernames (`user: postgres`) and `secretType: kubernetes.io/tls`: earlier decisions.
- B5f's review minors (NoValue threshold, ID-converted suggestions, `IsDuration` width, the bare `secret` key, `.json`).
