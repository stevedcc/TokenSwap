# Brief B6a: a whole-run test harness for extract's detection (#580)

Milestone 0.4.1. Branch `brief/b6a`, from `main` after `release/0.4.0` was cut (4ac1697). (Brief B6,
`docs/briefs/b6-check-plaintext.md`, is an older, unrelated brief.)

**Orchestrator, 2026-12-17, after two brief reviews (GLM, MiMo) of a first draft that also held the table.** This is a
**lighter brief**: outcome, decisions, constraints and acceptance. How to build it is yours; read the code. If something
here is ambiguous, or the code doesn't do what this brief says, stop and report.

## Where this sits

The owner's plan (2026-12-15/16) for extract's detection, in three briefs:
- **B6a (this brief): the harness.** A generator of whole runs, a differential harness, properties taken from the
  owner's goals, metamorphic checks. Production code is unchanged. Everything lands green against today's code.
- **B6b: one decision table.** Today's rules re-expressed as one key-class × value-class table, judged by this harness
  (old == new on every generated run). No outcome change.
- **B6c: rule decisions.** The owner decides rows, using the exceptions this brief records and per-row scan counts.

Why the harness first: the bugs B5f–B5g found were run-level interactions (one stored `30` spreading; `--convert`
applied after the F pass, so a chosen suggestion's repeats vanished), not single scalars. Only whole generated runs find
those, and the lasting protection is properties from the owner's goals, which outlive any refactor.

The owner's goals: never burn a secret (no value, or any part of one, in any output); never silently miss a real
secret; visibility (every outcome explainable); no outcome change until the owner decides one.

## Item 1: a whole-run generator

One seeded generator, used by items 2–4. It produces whole runs:
- **Files:** one to three, YAML and JSON (and `.jsonc`), with nested maps and lists, comments, and values that repeat
  across scalars, inside longer text, in comments and in keys. Multi-document YAML, including `kind: Secret` documents
  with `data`/`stringData` (the Kubernetes hit needs the root `kind`), and Compose files with `environment` entries
  (list and map forms).
- **Keys:** templates for each word class today's rules distinguish: secret (K) words, pair and run-together words,
  quantity, setting, PIN, reference, configuration, placeholder, built-in last words (`existing` included), capability
  and fallback words (`CapabilityUrls`), label/annotation, and none; in camel, snake, kebab and joined lower case;
  under parents such as `totp`, `pin`, `webhook`, `configMap`, `stringData`, `labels`, or none.
- **Values:** at least one per value kind today's rules distinguish (empty, null, boolean quoted or not, numbers plain,
  quoted and JSON, leading-zero numbers, durations, placeholders, configuration words, whole template actions, Secret
  references, key/file names, setting shapes, URLs including capability URLs, V-shaped vendor tokens, high-entropy
  strings, human passwords, short and all-digit values) × styles (plain, single, double, block, flow).
- **Run facts:** a vault holding none, some or all of the generated values as current, previous, burned or set-aside
  values (short ones included); an operator rules file and a repository `.tswap/detection.json` (none, key words,
  exclude keys); and `--convert` choices (none, `all`, by ID from a first dry run, by location, on suggestions and on
  other items).

Generated values are inert and marked (a sentinel, as B5g's leak check used), so a value can be told apart from a line
number, a count or an action word. Failure output may print generated values (they are inert); that is the one
exception to the suite's "a failure never prints a value" convention (`ExtractRealRunInvariantTests.cs:19`).

**Simulated vault.** The fast path drives `ExtractScan.Run` (or its equivalent) with an `IExtractVault`
(`TswapCore/Extract/ExtractVault.cs`) that must behave as the real view (`TswapCli/ExtractVaultView.cs`) does for every
member the scan uses: check it against the real view on a sample of runs, as a test. Properties that need a real run
(written files, records, exit codes) use the existing simulated-hardware machine fixture, on fewer runs.

**Coverage assertion.** A test asserts that the seeded corpus produces, at least once: every `RuleHits` flag, every
exclusion row (`TableRow`), every K-only silencer, the Setting rule, Secret references, the F re-judge, setting
demotion and revival, `Chosen`, B5g's short-repeat net, the D3.2 set-aside path, `elsewhere` listings, the
undecodable-JSON path, embedded configuration blocks, and the env-name check. Name anything you can't reach and why.

**Shrinking.** Every failure prints the seed and a shrunk run: greedily drop files, documents, scalars, vault entries,
rules and choices, and try reordering, while it still fails. "Shrunk" means nothing smaller by those moves, not the
smallest possible.

**Budget.** Measure first (GLM's numbers on the review: about 0.7–0.9 ms for a one-file, four-scalar scan and 14–18 ms
for a three-file, 45-scalar scan, Debug, one side). The default suite (single-threaded, about 13–15 minutes today) gets
the systematic part (every key kind × value kind × style once, single-scalar runs) plus a seeded random part, together
at most **90 seconds** on CI's Linux leg. A larger count runs when `TSWAP_GEN_RUNS=<n>` is set, outside CI. Report the
measured times and the counts you chose. No wall-clock assertion in the default suite.

No new package is required. A property-testing package (FsCheck, CsCheck) is allowed: test-only, pinned, lock files
updated (AGENTS.md, "Lock files").

## Item 2: the differential harness

A harness that runs **two pipelines** on every generated run and compares a defined **projection** of their results.
B6a ships it comparing today's pipeline with itself; B6b plugs in the table.

- **Projection:** for every location (file, path, document), the judgement's cell, action, reason, Setting and stored
  outcome; the run's items, `elsewhere` items, suggestions (by location) and attachments; `reused`; and the exit code,
  computed by the command's own exit rule (move that rule into a function the harness can call, with no behaviour
  change). Not in the projection: names, suggestion IDs, `why`/`silenced` text, ordering of output lines. On a mismatch,
  print both sides' projection for the shrunk run.
- **Seam:** a pipeline is "the decision path" behind one interface, so B6b can freeze today's whole decision path as a
  test-only copy and run it beside the new one. Document in the test project which files make up the decision path
  today (at least `Detection`, `Exclusions`, `SettingShapes`, `ExtractScan`'s passes, `ExtractConversion`,
  `EnvEntries`, `ElsewhereScan`, `EmbeddedConfig`, and the plan's style trial) and which parts are shared mechanics
  (parsing, naming, writing). B6a does not make the copy: B6b makes it from its own base, so other fixes landing in
  between don't make it stale.
- **Proof:** with old == old the harness passes; with a planted change (a test-only pipeline that flips one cell, and
  one that swaps two overlapping rules) it fails, prints a shrunk run and names the differing location.

## Item 3: properties from the owner's goals

Permanent tests on generated runs. Each property is stated with its scope; each **decided exception** is written in the
test by name, with the brief and decision that made it. If today's code breaks a property outside its scope and no brief
decided it, **don't stop and don't fix it**: add it to an `Undecided` list in the test, with its shrunk run, mark it
`quirk`, and report it. Those, with the decided exceptions, are B6c's decision list. Any violation not on either list
fails the test.

1. **Never burn a secret:** no generated value (by sentinel; short values as whole tokens), or a distinctive part of one,
   in any output: stdout and stderr, text and `--json`, with and without `-v`, dry and real runs.
2. **Every copy accounted for:** every occurrence of a stored **secret-like** value (a V, entropy, Kubernetes or C hit,
   chosen with `--convert`, or in the vault before the run: B5f item A, `ElsewhereScan.SecretLikeNames`) is converted
   or listed, never silently left: whole scalars, whole tokens in comments and keys, and values of 8 or more characters
   inside longer text. Shorter values match whole tokens only (T30, `SecretMatcher`). Other stored values' copies are
   out of scope (B5f item A's accepted cost).
3. **No silent shape:** a value with a V hit is never silent. A value with an entropy, Kubernetes or C hit is never
   silent, except where D6's table decides it: the value-exclusion row (empty, null, boolean, template action:
   T72b D6) and the operator-exclusion row (`DetectionTests.cs:346`, `:351`). Name each by its row.
4. **The vault only adds:** adding a current or previous vault entry never makes a scalar less caught (silent <
   suggested < listed < converted). Decided exceptions: a set-aside value (D3.2, `ExtractScan.cs:326-331`) and the
   env-name check (`EnvEntries`).
5. **Idempotent:** a second real run over the first run's output stores nothing new and changes no byte (as
   `ExtractRealRunTests.Rerun_IsIdempotent` does for one file). Exit codes and listings may differ: a vault value's
   repeats are listed once it is in the vault (`ElsewhereSecretLikeTests.cs:74-82`).
6. **B5g's net:** no pure repeat whose value is all digits or shorter than 8 characters is converted, unless `--convert`
   chose that occurrence (`ExtractScan.cs:674-676`).
7. **`-v` only explains:** with the `why:`/`silenced:` lines removed, `-v`'s stdout is byte-for-byte the same as without
   `-v`; in `--json`, removing `why` and `silenced` gives the same document. (Test mode's stderr banner is not output.)

The existing generated suites (`ExtractInvariantTests`, `ExtractRealRunInvariantTests`,
`ExtractJsonRealRunInvariantTests`, `ReaderInvariantTests`) stay as they are; you may reuse their generators.

## Item 4: metamorphic checks

Rewrites that must not change any location's projected outcome (item 2's tuple; names, IDs and `reused` may change;
`--convert` by ID or location is remapped to the rewritten run, or omitted). Each rewrite has a stated domain and its
decided differences, named in the test by the rule that makes them:
- **Reordering** keys, documents and files (not comments).
- **YAML ↔ JSON**, only on documents both can express the same way: block-style mappings of one-line `key: value`
  pairs, string and number scalars, one document, no comments, lists, flow or block scalars, tags or anchors.
  (Position outcomes `left:position`, `left:flow`, `left:block` are YAML-only by decision: `Detection.cs:297-302`.)
- **Quoting style**, plain ↔ single ↔ double, the value unchanged. Decided differences: the quoted-number rule, the
  leading-zero `ambiguous-number` rule (`Detection.cs:295`), and the C fallback's string-scalar rule
  (`CapabilityUrls.cs:74-77`).
- **Adding an unrelated key**: no listed word in it, a value equal to no other value and no shape, not `kind` or `name`.
- **Splitting a file** into two at document boundaries, keeping each Kubernetes Secret document whole.

A difference found outside these is handled as in item 3: `Undecided`, `quirk`, reported, not fixed.

## Break-it-once

- Plant a cell flip in a test-only pipeline → the differential fails with a shrunk run naming the location (item 2).
- Revert B5g's `ChosenByConvert` listing in `ElsewhereScan.SecretLikeNames` → property 2 fails with a shrunk run of one
  chosen suggestion and one repeat.
- Make one K-only silencer depend on the quoting style → the quoting metamorphic check fails.
- Remove the sentinel filter from property 1's check of a line number → it reports, proving the sentinel is needed.
- Drop capability words from the generator → the coverage assertion fails.
Revert each.

## Constraints

- AGENTS.md: tests first, one commit per item, UK spelling. No hardware suites, `ykman`, `sudo` or real vaults.
- **No production behaviour change.** The only production edit allowed is moving the exit rule into a callable
  function (item 2), and any other pure extraction the harness needs; say each in its commit. No existing assertion is
  edited.
- Never rebase. At the end, run the one full `./runtests.sh`, quote its summary line in an empty final commit.
- **Report:** the measured times and chosen counts; the coverage list (and anything unreachable); every decided
  exception (property, rule, source); every `Undecided`/`quirk` entry with its shrunk run.

## Acceptance (the orchestrator's)

- The full suite passes on all CI legs, with the default generated part within its budget.
- On the router VM, one `TSWAP_GEN_RUNS=100000` run passes (or its new `Undecided` entries are reported).
- The `Undecided` list is posted on #580 as B6c's first input.

## Out of scope

- Any change to what is converted, suspicious, left in place, silent or suggested.
- The decision table (B6b) and the frozen copy of the decision path (B6b).
- Fixing anything a property or check finds: it is recorded, not fixed.
