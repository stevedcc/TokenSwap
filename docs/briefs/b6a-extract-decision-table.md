# Brief B6a: one decision table for extract's detection (#580)

Milestone 0.4.1, after `v0.4.0` (owner, 2026-12-16: moved from before 0.4.0, since B6a changes no outcome and would
only add risk to the release build). Branch `brief/b6a`, from `main` after `release/0.4.0` was cut (4ac1697). (Brief
B6, `docs/briefs/b6-check-plaintext.md`, is an older, unrelated brief.) Code citations were taken at 65fa941 (B5f
merged), before B5g (PR #579) changed some of these files: check each against main before relying on it. B6b's
decision list starts from #580.

**Orchestrator, 2026-12-15; revised 2026-12-17.** The owner's direction is settled (consolidate into one
key × value table; visibility first; combinatorial testing). Owner decisions (2026-12-15, agreed):
1. B6a changes **no** outcome; every rule change waits for B6b.
2. B6a lands in 0.4.1, after `v0.4.0` (moved by the owner, 2026-12-16).
3. The proof is a differential test against a frozen copy of today's detection, on generated whole runs
   (systematic plus seeded random). Folded in (owner, 2026-12-16): permanent properties from the owner's goals
   (including "every copy accounted for"), metamorphic checks, and an exhaustiveness check on the table.

This is a **lighter brief**. It gives the outcome, the owner's decisions, the constraints and the acceptance tests.
How to build it is yours to decide; read the code. If something here is ambiguous, or the code does not do what this
brief says it does, stop and report.

## Background: why this brief exists

Extract's detection started as one clean table (T72b D6: a row for the key's exclusion × a column for each rule hit →
a cell; `Detection.CellOf`, `Detection.cs:237`). Briefs B5a–B5g then added, one fix at a time:
- **Post-table overrides in `Detection.Judge`** (`Detection.cs:131-146`), each guarded by `hits == RuleHits.K`:
  - B5b's Setting rule (`SettingShapes.IsSetting`), itself switched off by PIN words and capability words on the path;
  - references to Secrets and key-in-a-Secret names (`IsSecretReference`, `IsKeyInASecretName`);
  - six K-only silencers: placeholder, configuration word, count, whole template action, duration, quoted boolean.
- **Exclusions with their own word lists**: built-in last words, operator exclude keys, quantity words, setting words,
  configuration words, placeholder words, reference "strong" and "weak" words.
- **Run-level passes in `ExtractScan`**: the F re-judge of equal values (`ExtractScan.cs:596-599`), Setting demotion by
  containment (`DemoteSettings`, `ExtractScan.cs:624`), `Chosen` (`Detection.Chosen`), the elsewhere scan, and B5g's
  short-repeat safety net.

Each rule was right on its own. The bugs now come from their **interactions**, which no one place shows. Found by
reviewers' probes in B5f–B5g:
- An F hit makes `hits != K`, so it silently switches off the repeat's own K-only silencer.
- `size`, `length`, `lifetime`, `ttl`, `timeout` and `expiry` are setting words *and* quantity words. `IsCount` skips
  setting words, and a PIN word on the path switches the Setting rule off, so `totp.secret_size: 32` falls through both.
- The order of the overrides decides outcomes that no brief decided.

The owner (2026-12-15): the rule set has the "start well, then bury itself under exceptions" problem. Fix the shape,
then decide rules as cells of one table. Visibility first: every outcome must be explainable from one table row.

## The owner's goals

- **Never burn a secret.** No value, or any part of one, is ever printed, logged or put in `--json`.
- **Never silently miss a real secret.**
- **Visibility.** `tswap -v extract` (B5g item 0) names, for every item and every silenced value, the one table row
  that decided it.
- **No outcome changes in this brief.** B6a changes the shape, not the behaviour. Rule changes come afterwards (B6b) as
  edits to table rows, each an owner decision with corpus evidence.

## Item 1: classify once

**Decision.** Each value scalar is classified once, before any decision, into:
- **Hits**: today's `RuleHits` (K, V, Kubernetes, C url/word, Fallback, entropy, F, Chosen), unchanged.
- **Key class**, from the last key's words and the path, computed by one function with one documented precedence.
  The classes are whatever today's rules distinguish, named; at least: secret slot (a K word), reference slot,
  setting slot, quantity slot, built-in-excluded, operator-excluded, label/annotation, Kubernetes data. A key may need
  more than one fact (for example "setting slot, with a PIN word on the path"); represent those facts explicitly, not
  as hidden early returns.
- **Value class**, from the value and its style, computed by one function: empty/null, value-excluded (today's
  `IsValueExclusion`), placeholder, configuration word, boolean (quoted or not), number (plain, JSON), duration,
  whole template action, reference-shaped, key-name/file-name-shaped, setting-shaped, other. Again: whatever today's
  rules distinguish, named.

Every word list stays where the owner can see it, and the operator's rules file (`DetectionRulesFile`) keeps feeding
the same lists with the same meaning.

## Item 2: one decision table

**Decision.** One table maps (hits, key class, value class, run facts) to today's outcome (cell, action, reason,
Setting/StoredOutcome). Requirements:
- **Rows are data with ids**, ordered, first match wins, each row commented with the brief and decision it comes from
  (T72b D6, B5b item 1, B5f item D.2, …). Code outside the table computes classes and outcomes' mechanics (positions,
  markers, `not-storable`), never a decision.
- **Today's interactions become explicit rows.** For example "K-only silencers apply only when the hits are exactly K"
  is a condition you can read in the rows that use it. Each such row is marked `quirk` in its comment when no brief
  decided the interaction on purpose (the three in the background, and any more you find). List every `quirk` row in
  the report: these are the B6b decision list.
- **Run-level passes stay passes**, but each one that changes an outcome (F re-judge, DemoteSettings, Chosen, B5g's
  net) does so by re-running the classification with the new run fact and looking up the table again, not by its own
  override logic. If one cannot be expressed that way without an outcome change, stop and report.
- **`-v` names the row.** B5g's `why` line gains the row id and the classes, e.g.
  `why: row D6.none.K (secret slot × other) → converted`, and `--json -v`'s `why` object gains `row`, `keyClass` and
  `valueClass`. Never a value: the classes and row ids are names only.

## Item 3: prove nothing changed, and keep the goals checked

**Why this shape.** The edge cases B5f–B5g found were not single-scalar cells. They were run-level interactions
(one stored `30` spreading; `--convert` applied after the F pass, so a chosen suggestion's repeats vanished), and
dimensions nobody had listed. A grid over one key × one value finds neither. So the generator produces **whole runs**
(files, vault, `--convert` choices), and the lasting protection is **properties taken from the owner's goals**, which
outlive `LegacyDetection`.

**Decision.** B6a changes no outcome. The proof and the lasting checks have five parts:

1. **Every existing test passes unchanged.** No existing assertion is edited, except those that name internals that
   moved (list each in its commit, file:line, and why it isn't an outcome).

2. **A run generator.** One seeded generator (shared by parts 3–5) produces whole runs:
   - **Files:** one to three files, YAML and JSON, each with several scalars, nested maps and lists, comments, and
     values that repeat across scalars, inside longer text, in comments and in keys.
   - **Scalars:** key templates (each word class: secret, pair, run-together, quantity, setting, reference, built-in
     last word, label/annotation, none; camel, snake, kebab and joined lower case; under parents such as `totp`, `pin`,
     `configMap`, `stringData`, `labels`, none) × value classes (one or more per class in item 1, plus a random
     value, a V-shaped value, a URL, a human password, short and all-digit values) × styles (plain, single, double,
     block, flow).
   - **Run facts:** a simulated vault holding none, some or all of the generated values (including short ones), and
     `--convert` choices (none, `all`, by ID, by location, on suggestions and non-suggestions).
   - It includes a **systematic part** (every key class × value class × style once, in single-scalar runs) and a
     **seeded random part** (a fixed seed, at least 100 000 runs in under a minute).
   - Every failure prints the seed and the **smallest failing run** (shrink by dropping files, scalars, vault entries
     and choices).
   - No new package is required; a hand-written generator is fine. A property-testing package (FsCheck, CsCheck) is
     allowed, test-only and pinned, with lock files updated (AGENTS.md, "Lock files").

3. **Differential test against the old code** (B6a only). Keep today's detection path, unchanged, as a test-only
   reference (`LegacyDetection` in the test project) and run old and new on every generated run. The comparison
   covers each scalar's hits, cell, action, reason and Setting/StoredOutcome, and the run's whole report (items,
   `elsewhere` items, suggestions, `reused`, exit code). `LegacyDetection` is deleted in B6b, once outcomes are meant
   to change.

4. **Properties from the owner's goals** (permanent; today's code must already hold them. If one doesn't, stop and
   report with the minimal run: that is a B6b decision, not a B6a fix):
   - **Never burn a secret:** no value, or a distinctive part of one, in any output, text or `--json`, stdout or
     stderr, with and without `-v`.
   - **Every copy accounted for:** every occurrence of a stored or converted value (whole scalar, whole token in a
     comment or key, and a long value inside longer text) is converted or listed, never silently left. Short values
     inside longer text are exempt (B5f: whole tokens only). This is the property that would have found B5g's C1.
   - **No silent shape:** a value with a V, entropy, Kubernetes or C hit is never silent.
   - **The vault only adds:** adding a vault entry never makes any scalar less caught (silent < suggested < listed <
     converted).
   - **Idempotent:** after a real run, extract over its own output stores nothing new and lists nothing new except the
     references it wrote.
   - **B5g's net:** no pure repeat whose value is all digits or shorter than 8 characters is converted.
   - **`-v` only explains:** without its `why`/`silenced` parts, the output is byte-for-byte the same.

5. **Metamorphic checks** (permanent): rewrites that must not change any scalar's outcome:
   - reordering keys, scalars and files;
   - the same document as YAML and as JSON;
   - changing a scalar's quoting style, where the value is unchanged (the quoted-number rule is the known exception:
     list each style-dependent rule as an expected difference, by table row id);
   - adding an unrelated key with an unrelated value;
   - splitting one file into two.

**Exhaustiveness check (part of item 2's table).** Key classes, value classes and hits are finite. A test enumerates
every reachable (hits × key class × value class) combination and asserts each is decided by a row whose comment names
the brief that decided it, or by a row marked `quirk`. A new class or hit with no row fails the test. The report lists
the `quirk` rows and the count of combinations each covers: that list is B6b's decision list.

Break-it-once:
- change one table row's cell → the differential test fails and prints a minimal run naming that row;
- swap the order of two overlapping rows → the differential test fails;
- revert B5g's `ChosenByConvert` listing (`ElsewhereScan.SecretLikeNames`) → "every copy accounted for" fails with a
  minimal run of one chosen suggestion and one repeat;
- make one silencer depend on the quoting style → the metamorphic check fails, naming the row;
- add a value class with no row → the exhaustiveness test fails.

## Constraints

- **Rules:**
  - AGENTS.md: TDD, one commit per item, UK spelling.
  - No hardware suites, `ykman`, `sudo` or real vaults.
- **No outcome change.** Any difference between old and new on any input is a bug in B6a, or a stop and report if you
  believe the old outcome came from a defect so severe it can't be preserved (for example a crash).
- **No new rule, word or silencer.** Moving a word list is fine; changing its contents is not.
- **Docs:** `docs/design/2026-12-171-bootstrap-design.md` gets one section that is the table, in the same order with the
  same ids, generated from the code or checked against it by a test. `docs/commands.md`'s "What exclusions do"
  paragraph points to it.
- **Order:** item 3 first, against today's code: the generator, the differential harness (it must pass trivially
  with old == old and fail on a planted change), the properties and the metamorphic checks. A property today's code
  fails is a stop and report before items 1 and 2. Then items 1 and 2; the exhaustiveness check lands with item 2.
- Never rebase. At the end, run the one full `./runtests.sh`, quote its summary line in an empty final commit, and
  report, with the list of `quirk` rows.

## Acceptance (the orchestrator's, after merge)

On the router VM, B6a's binary against B5g's binary:
- The plain chart scan, both seeded scans and the leak check: `items.jsonl`, `settings.jsonl` and exit codes are
  identical, ignoring only `--json -v`'s new `why` fields.
- With `-v`: every item and silenced value names a row; the orchestrator groups the plain scan's items by row and posts
  the table with counts on #580. That table is the input to B6b.

## After this brief (not part of it)

- **B6b, rule decisions as table edits.** The `quirk` rows, metadata keys (r2 of B5g's item 2: quoted numbers under
  quantity words, setting words that are quantities), and B5f's review minors. Each decided by the owner as a row
  change, with the per-row counts from the scan as evidence; `LegacyDetection` deleted.
- **Mutation testing** (Stryker.NET), run occasionally rather than in every build, to find table rows and rules no
  test can fail. It replaces the reviewers' hand mutation.
- **A hand-labelled corpus** of a few hundred chart-scan items, with precision and recall reported per brief: the only
  check that outcomes are *right* rather than unchanged. The tuning pass needs it too.
- **Tuning pass.** A search over row cells and word-list membership that proposes changes minimising plain-scan noise
  while the seeded scans stay 385/385, the invariants hold, and held-out repositories agree. Proposals only; the owner
  decides. Needs a few hundred hand-labelled items first, so it doesn't learn to silence chart defaults like
  `supersecret` that should stay flagged.

## Out of scope

- Any change to what is converted, suspicious, left in place, silent or suggested.
- Comments' and keys' own judgements (`JudgeComment`, `JudgeKey`) unless the table needs them to stay identical.
- The capability URL detector's internals (`CapabilityUrls`) and the value-shape detectors (`ValueShapes`): they produce
  hits, which the table consumes unchanged.
