# Brief B5g: extract explains itself, and a short repeat never spreads (#557)

Milestone 0.4: before `v0.4.0-rc.2` (#552). Branch `brief/b5g`, made from `main` at 65fa941 (B5f, PR #578, merged). Code
citations are at ac0c02f (B5f's tip; the extract code is the same at 65fa941).

This is a **lighter brief**. It gives the outcome, the owner's decisions, the constraints and the acceptance tests.
How to build it is yours to decide; read the code. If something here is ambiguous, or the code does not do what this
brief says it does, stop and report.

Revision 2 takes in the light reviews of r1 (GLM-5.4 and MiMo v2.6 Pro, both "not ready"). Their probes are the source
of the mechanisms stated below.

Revision 3 (owner, 2026-12-15): r2's item 2 (metadata is not a secret) is **removed**. The rule set has grown by
exceptions to exceptions, and the owner wants no more of them. Metadata keys will be handled in the next brief (B6),
which replaces the scattered silencers with one key-class × value-class table. B5g adds only the explanation and the
safety net, which are not detection rules. Cause 1 below is background for B6; nothing here changes it.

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

The causes, as the reviewers' probes found them:
1. **The first value is stored at all.**
   - `IsCount` (`TswapCore/Extract/Exclusions.cs:271`) silences a K-only number under a quantity word only when the
     scalar is plain or a JSON number. A quoted `"30"` isn't, so the K hit from `Token` converts it. (`seconds` is
     already a quantity word.)
   - `IsCount` also returns false whenever the last key's last word is a setting word (`Exclusions.cs:273`), and
     `size`, `length`, `lifetime`, `ttl`, `timeout` and `expiry` are setting words (`SettingShapes.cs:24-29`). Such
     keys rely on B5b's Setting rule instead. That rule is switched off by a PIN word on the path
     (`SettingShapes.cs:64-66`), so `totp.secret_size: 32` converts with K only, while `secret_size: 32` alone is a
     Setting. Same class today: `notify.token_size: 32` (capability word), `otp.token_length: 6`,
     `pin.password_length: 8`.
2. **An equal value elsewhere converts with it.**
   - Once a value is stored, the F pass (`ExtractScan.cs:596-599`, covering this run's stored values and the vault)
     re-judges every equal scalar with an F hit. The K-only silencers need `hits == K` (`Detection.cs:142-145`), so
     F also switches off the repeat's own silencer. The naming loop then gives the second stored item `reused: run`
     (`ExtractScan.cs:283-289`).
   - For a real password that is right: every copy must go. For `30` it rewrites unrelated settings.
3. **Containment revives a Setting.** `password: 30` then `tokenPort: 3000` converts `tokenPort` (`reused: new`),
   because B5b demotes a Setting whose value contains a stored value (`DemoteSettings`). Alone, it's a Setting.

## The owner's goals

- **Never burn a secret.** No value, or any part of one, is ever printed, logged or put in `--json`. This includes
  names, key words and anything else that can equal or contain a value.
- **Never silently miss a real secret.** Every value with a secret's shape (a V hit, an entropy hit, a Kubernetes or C
  hit) keeps today's outcome. Anything this brief stops converting is still listed, never silent.
- **Trying extract must be safe.** A run must not rewrite settings that hold no secret. (Owner, 2026-12-15: a key like
  `absoluteRefreshTokenLifetimeSeconds` is metadata about a token, not a secret.)
- The keyword list stays strict (owner: quality keyword matching is what keeps the output readable).

## Item 0: `tswap -v extract` explains each item (owner request, 2026-12-15)

**Now.** Every judgement carries its rule hits (`RuleHits`) and its table row, but the output shows only `action`,
`reason` (for items left in place) and `reused`. Nobody can tell why a line was converted without reading the code.

**Decision.** The existing global verbose flag (`-v`/`--verbose`, before the command, `CliEnvironment.cs:106`) turns
on an explanation for extract.
- **Text:** under each item, one `why:` line naming every rule that hit it. For example:
  - `why: key word "token" (K)`
  - `why: random-looking value (entropy)`
  - `why: equal to the value stored at values.yaml:1`
  - `why: equal to a vault value (<name>)`
  - `why: Kubernetes Secret data`
  - `why: capability URL (C)`
  - for an exclusion, the exclusion as well, e.g. `excluded: built-in last word "namespace"`
- **Silenced values:** a value that a rule hit but that ended with no item is listed as a `silenced:` line naming the
  hit and what silenced it: a K-only silencer (placeholder, count, duration, reference, template, quoted boolean,
  configuration word) or an exclusion row whose cell is silent. This answers "why wasn't this flagged?". A Setting is
  an item (a suggestion), so it gets a `why:` line, not a `silenced:` line.
- **`--json`:** each item gains a `why` object (the hits as stable lower-case names, the matched key words, the table
  row, and for an equal-value hit the reference below), and the report gains a `silenced` array. Without `-v`, text and
  `--json` are byte-for-byte as before.
- **The equal-value reference** names the display path, line and column of the value it equals, in this file or
  another; for a vault value, the vault name. The F hit is one flag; the `why` says which of the two it is, and says
  both when the value is stored by this run and is in the vault.

**Never a value.** These rules decide what `why` and `silenced` may contain:
- **V, entropy, Kubernetes, F, Fallback and C lines name the rule only.** Never a prefix the V rule matched, a URL or
  host the C rule found, a length, or any other part of the value.
- **Key words go through the key-path redaction.** A key word that is only *part of* a stored value (`pass` when
  `password` is stored) prints as the key path does today; that is intended. A key word that is equal to or contains a stored value is printed
  in the redacted form the key path uses. Example: `passphrase: passcode` then `adminPasscode: xy`: the second key's
  key word is the stored value `passcode`, so its `why` line must not print `key word "passcode"`.
- **Key paths** in `why:` and `silenced:` lines go through the same key-path redaction as the item lines.
- **Vault names** print in the same redacted form as the item's `Name` (`ExtractScan.cs` ~294,
  `vault.Matcher.RedactName`), and are redacted whenever that one is.

**Output streams.** With `-v --json`, stdout is exactly one JSON document. The existing `-v` diagnostics (hardware-key
progress from `CliHost`/`SdkYubiKeyService`, and `[TEST MODE]` lines) must not reach stdout during an extract `--json`
run. Whether they go to stderr or are suppressed is yours to decide; say which in the commit.

**Docs.** The `-v` help (`CommandRegistry.cs:164`, "detailed output about the hardware keys") and `docs/commands.md`
both describe what `-v` does for extract.

**Rows:**
- One row per hit type (K, V, entropy, Kubernetes, C, F from this run, F from the vault, Fallback, Chosen) and one per
  exclusion row, each asserting the `why` text and the `--json` `why` object.
- One `silenced` row per K-only silencer, and one for a value silenced by an exclusion row (built-in last word, operator
  `exclude_keys`). The exclusion's word is key text: it gets the same redaction as a key word.
- The key-word redaction row above, in text and `--json`, with `NoValue` on `passcode`.
- A vault row whose name is a sentinel the matcher redacts: the sentinel never appears.
- V and C rows whose value holds a distinctive substring (`zq-prefix-77`, `zq-host-77.example`): absent from all
  output. A V row through an operator value prefix (`zqv-`, set in the test's rules file): `zqv-` absent from all
  output, so the matched prefix itself is pinned.
- `-v extract --json` in test mode: stdout parses as one JSON document.
- Without `-v`: text and `--json` byte-for-byte as before on an existing fixture, checked in item 0's commit (item 1
  then changes outputs on purpose; keep the guard on a fixture item 1 leaves alone).
- `NoValue` on every row, with `-v`.
- Break-it-once: print the key word unredacted → the key-word row fails; print the C rule's host → the C row fails.

Item 1 uses `-v` to name the hits of its examples in its commit.

## Item 1: a short or numeric repeat is listed, never converted (the safety net)

**Decision (owner, 2026-12-15).** A value scalar is a **pure repeat** when:
- it would not be stored if its F hit were removed (its judgement without F is not a stored item; a K hit that a
  silencer or B5b's Setting rule silences on its own does not count as storing), **and**
- its own hits hold none of V, entropy, Kubernetes, CapabilityUrl or CapabilityWord (a value with a secret's shape is
  never un-converted, even where its own cell without F is only suspicious, as on an operator-excluded key).

A Fallback hit doesn't stop a scalar being a pure repeat; such a repeat is listed like any other. Order doesn't matter:
whichever occurrence comes first, each scalar is judged on its own hits. Mapping keys are unchanged: a key whose text
is a stored value is left in place as `key`, as today.

A pure repeat whose value is **all digits** (optionally a leading `-` and one `.`, any length) **or shorter than 8
characters** (as .NET's `string.Length` counts) is not converted:
- It becomes an `elsewhere` item, left in place. It is listed **always**, independent of B5f item A's secret-like filter,
  and it gives exit 3 like other `elsewhere` items.
- Its line says that the value equals one stored elsewhere and wasn't converted because it is short or numeric, so the
  user checks it by hand. (The wording is yours; fix B5f's sentence about moving a value "inside a comment, a key or a
  larger value" so it doesn't contradict this for a whole value.)
- The value stays in redaction S, as today, so no output prints it.

This applies **however the equal value came to be stored**: this run, the vault, or a `--convert` choice. Only an
occurrence that is stored on its own hits converts.

**Containment.** A Setting is not revived to converted (`DemoteSettings`, `HoldsKnownValue`) because its value, its key
path or its field name contains a stored value (this run's or the vault's, as `HoldsKnownValue` counts them today)
that is all digits or shorter than 8 characters; it stays a Setting. Containment of a longer value revives it as today.
The filter is applied at the revival decision (`DemoteSettings`), not inside the shared `HoldsKnownValue`, which
`NeverSuggest` also uses. The test is item 1's own predicate: a Setting is revived **if and only if** its value, key path or field name contains
at least one stored value that is not all digits and is 8 characters or longer. Only the revival changes: the Setting's suggestion keeps today's "may be a secret" note (`NeverSuggest`,
`SettingShapes.cs:324`) wherever it gets it now.

**Accepted cost (owner).** A short or all-digit secret used in several places has only its own-hit occurrences
converted; its other copies are listed for the user to handle. This includes an all-digit secret of any length.

**Rows** (each in text and `--json`, each with `NoValue` or a sentinel):
- The minimal probe above, with `apiToken: "30"` on line 1: line 1 converted;
  `initialDelaySeconds: 30` and `other: 30` are listed `elsewhere` items, not converted.
- `apiToken: "3600"` then `tokenExpiration: 3600`: the second is listed, not converted (its own count silencer would
  silence it).
- `apiToken: "30"` then `tokenPort: 30`: the second is listed, not converted.
- Order: `replicas: 1234567890` then `apiKey: 1234567890`: `apiKey` converted, `replicas` listed.
- A 7-letter value (`hunter2`) under `password:` and repeated under `other:`: the repeat is listed.
- Boundaries: 7 versus 8 non-digit characters; `-30`; `3.5`; a ten-digit number (listed).
- A vault value `admin` (short), repeated under `other:`: listed, not converted.
- A `--convert`-chosen short value, repeated: listed.
- Containment: `password: 30` then `tokenPort: 3000` → `tokenPort` stays a Setting. `passphrase: auth` then
  `auth:` / `tokenPort: 8080` → `tokenPort` stays a Setting (path containment); the key `auth` is also a `key` item,
  left in place, as today, so that file exits 3. `password: winterwolf` then
  `tokenUrl: https://auth.example.com/winterwolf` → revived to converted, as today (a longer value). The orchestrator
  probed this at ac0c02f: the `tokenUrl` line alone is a Setting, and after `password: winterwolf` both lines are
  converted, `reused: new`.
- Field-name containment (GLM's r5 probe): `tokenWinterwolfUrl: https://x.example.com/` is a Setting alone; after
  `password: winterwolf` it is revived to converted, as today, through its field name `token-winterwolf-url` only.
  `tokenWinterUrl: https://x.example.com/` is a Setting alone; after `password: winter` it converts today and must stay
  a Setting under this item. Check both are Settings alone first.
- **Still caught:**
  - `password: admin` then `passcode: admin`: both converted (each stores on its own K hit).
  - `Winter2025!` (11 characters) under `password:` and repeated under `other:` → both converted.
  - A random 32-character value repeated → both converted.
  - A vault value of 8+ non-digit characters, repeated → as today.
- Break-it-once: drop the length/digit test → the probe row fails; make it order-dependent (test only `reused: run`)
  → the `replicas`/`apiKey` row fails.

## Constraints

- **Rules:**
  - AGENTS.md: TDD, one commit per item, UK spelling.
  - No hardware suites, `ykman`, `sudo` or real vaults.
- **Every new test** checks that no value appears in stdout, stderr or `--json` (`NoValue`). Values too short to check
  (`30`, `32`) are covered by a sentinel value in the same file, as B5f's item D did.
- **"Still caught" rows** in every item. Silencing or un-converting a value with a V, entropy, Kubernetes or C hit is a
  stop and report.
- **Existing tests:** list every changed existing assertion in its commit (file:line, old → new, the rule that moved
  it). A changed outcome that this brief does not decide is a stop and report.
- **Docs:** update `docs/commands.md` (the `elsewhere` description and `-v`) and
  `docs/design/2026-12-171-bootstrap-design.md` where it states these rules.
- **Platform tests:** grep `[WindowsFact]`, `[MacFact]` and platform early-outs for tests asserting an outcome you
  changed.
- **Order:** item 0 (the explanation, so item 1 can be checked with it), then item 1 (the safety net).
- Never rebase. At the end, run the one full `./runtests.sh`, quote its summary line in an empty final commit, and
  report.

## Acceptance (the orchestrator's, after merge)

On the router VM, compared with ac0c02f, with `-v` so items can be grouped by cause:
- **Plain chart scan:** **no converted item that is a pure repeat (by its `why`) whose value is all digits or shorter
  than 8 characters**, whichever occurrence came first, and no Setting revived because its value, path or field name
  contains such a value. The item count is reported, not judged: held-back repeats stay items.
- **`-v --json` on the VM's hardware vault:** stdout parses as one JSON document (the YubiKey progress line can't be
  tested without hardware).
- **Seeded scan** and **lower-case seeded scan:** 385/385 each.
- **0 leaks:** every seeded value of 6+ characters, in text and `--json`, with and without `-v`.

## Out of scope

- **Metadata keys** (r2's item 2): quoted numbers under quantity words, setting words that are quantities
  (`totp.secret_size: 32`), and new quantity words. B6 decides them in the key × value table. Until then such a value
  may still convert once; item 1 stops it spreading.
- No new detection rule, silencer or word-list change of any kind. Item 1's pure-repeat diversion and its containment
  change are the safety net this brief decides, and are allowed. Anything beyond them: stop and report.

- Image `repository` values that convert through a C hit (`ghcr.io/external-secrets/external-secrets`), as in B5f.
- Usernames (`user: postgres`) and `secretType: kubernetes.io/tls`: earlier decisions.
- B5f's review minors (NoValue threshold, ID-converted suggestions, `IsDuration` width, the bare `secret` key, `.json`).
