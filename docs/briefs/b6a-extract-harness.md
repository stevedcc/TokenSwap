# Brief B6a: a whole-run test harness for extract's detection (#580)

Milestone 0.4.1. Branch `brief/b6a`, from `main` after `release/0.4.0` was cut (4ac1697). (Brief B6,
`docs/briefs/b6-check-plaintext.md`, is an older, unrelated brief.)

**Orchestrator, 2026-12-17, after two brief reviews (GLM, MiMo) of a first draft that also held the table.** This is a
**lighter brief**: outcome, decisions, constraints and acceptance. How to build it is yours; read the code. If something
here is ambiguous, or the code doesn't do what this brief says, stop and report.

## Where this sits

The owner's plan (2026-12-15/16) for extract's detection, in three briefs:
- **B6a (this brief): the harness.** A generator of whole runs, a differential harness, properties taken from the
  owner's goals, metamorphic checks. No production change is expected. Everything lands green against today's code.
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
- **Files:** one to three, YAML and JSON (and `.jsonc`), with nested maps and lists, comments, JSON strings with invalid
  escapes (the undecodable path), block scalars holding embedded configuration (`EmbeddedConfig`), and values that
  repeat across scalars, inside longer text, in comments and in keys. Multi-document YAML, including `kind: Secret`
  documents with `data`/`stringData` (the Kubernetes hit needs the root `kind`), and Compose files with `environment`
  entries (list and map forms).
- **Keys:** templates for each word class today's rules distinguish: secret (K) words, pair and run-together words,
  quantity, setting, PIN, reference, built-in last words (`existing` included), capability
  and fallback words (`CapabilityUrls`), label/annotation, and none; in camel, snake, kebab and joined lower case;
  under parents such as `totp`, `pin`, `webhook`, `configMap`, `stringData`, `labels`, or none.
- **Values:** at least one per value kind today's rules distinguish (empty, null, boolean quoted or not, numbers plain,
  quoted and JSON, leading-zero numbers, durations, placeholders, configuration words, whole template actions, Secret
  references, key/file names, setting shapes, URLs including capability URLs, V-shaped vendor tokens, high-entropy
  strings, human passwords, short and all-digit values) × scalar styles (plain, single, double, block) and collection
  styles (block, flow).
- **Run facts:** a vault holding none, some or all of the generated values as current, previous, burned or set-aside
  values (short ones included); an operator rules file (none, key words, exclude keys, exclude paths, value prefixes)
  and a repository `.tswap/detection.json` (none, or key words only: it may hold nothing else,
  `DetectionRulesFile.cs:123-124`, `:449-450`); and `--convert` choices (none, `all`, by ID from a first dry run, by
  location, on suggestions and on other items).

Generated values are inert and marked (a sentinel, as the invariant suites do: `ExtractRealRunInvariantTests.cs:44-64`),
so a value can be told apart from a line number, a count or an action word. Failure output may print generated values
(they are inert); that is the one exception to the suite's "a failure never prints a value" convention
(`ExtractRealRunInvariantTests.cs:19`).

**Simulated vault.** The fast path drives `ExtractScan.Run` (or its equivalent) with an `IExtractVault`
(`TswapCore/Extract/ExtractVault.cs`) that must behave as the real view (`TswapCli/ExtractVaultView.cs`) does for every
member the scan uses: check it against the real view on a sample of runs, as a test. Properties that need a real run
(written files, records, exit codes) use the existing simulated-hardware machine fixture, on fewer runs.

**Coverage assertion.** A test asserts that the seeded corpus produces, at least once: every `RuleHits` flag, every
exclusion row (`TableRow`), every K-only silencer, the Setting rule, Secret references, the F re-judge, setting
demotion and revival, `Chosen`, B5g's short-repeat net, the D3.2 set-aside path, `elsewhere` listings, the
undecodable-JSON path, embedded configuration blocks, and the env-name check. Name anything you can't reach and why.
Some need generator features of their own: undecodable JSON strings (a lone surrogate such as `\ud800`), environment
entry names that hold a stored value (the env-name check), and stored values inside setting values or key paths
(revival).

**Shrinking.** Every failure prints the seed and a shrunk run: greedily drop files, documents, scalars, vault entries,
rules and choices, and try reordering, while it still fails. "Shrunk" means nothing smaller by those moves, not the
smallest possible.

**Budget.** Measure first (GLM's numbers on the review: about 0.7–0.95 ms for a one-file, four-scalar scan and 14–18 ms
for a three-file, 45-scalar scan, Debug, one side). The default suite (single-threaded, about 13–15 minutes today) gets
the systematic part (every key kind × value kind × style once, single-scalar runs) plus a seeded random part, together
at most **90 seconds** on CI's Linux leg. Count scans, not runs: a run checked by the differential, the properties and
the rewrites costs many scans (GLM estimated 110–240 ms a run with every check), so the rewrites may run on a sampled
subset of runs; say which. The harness prints its own counts and seconds; CI's minimal logger hides passed tests' output
(`ci.yml:126`), so the budget is measured by the orchestrator's timed run with `--logger "console;verbosity=detailed"`.
A larger count runs when `TSWAP_GEN_RUNS=<n>` is set, outside CI: `<n>` counts generated runs checked by the
differential and the properties, with the rewrites on the same sample rate. Report the measured times and the counts you
chose. No wall-clock assertion in the default suite.

No new package is required. A property-testing package (FsCheck, CsCheck) is allowed: test-only, pinned, lock files
updated (AGENTS.md, "Lock files").

## Item 2: the differential harness

A harness that runs **two pipelines** on every generated run and compares a defined **projection** of their results.
B6a ships it comparing today's pipeline with itself; B6b plugs in the table.

- **Projection:** for every location, including comments and keys that are judged (file, path, document, and the
  duplicate ordinal or line, since duplicate keys and Compose entries can share a path): the hits, exclusion row,
  silencer, capability-URL cause, cell, action, reason, Setting flag and stored outcome, compared field by field; the
  silenced values (location, hits, row, silencer); which values the output redacts (redaction membership); the run's
  items with their fields (source, ordinal, previous, burned, held, chosen, decoded), `elsewhere` items and suggestions
  (by location); `reused`; and the exit code, computed by the command's own exit rule (`ExtractCommand.ExitCode`,
  `ExtractCommand.cs:402-411`, already internal and visible to the tests). Not in the projection: names, suggestion
  IDs, `why`/`silenced` text, ordering of output lines. On a sample of runs, also compare the rendered `--json` with
  `why` and `silenced` removed. Embedded-block members (synthetic scalars that share the block's location,
  `ExtractScan.cs:767-772`) are keyed by their member index. On a mismatch, print both sides' projection for the
  shrunk run.
- **Seam:** a pipeline is "the decision path" behind one interface, so B6b can freeze today's whole decision path as a
  test-only copy and run it beside the new one. Document in the test project which files make up the decision path today
  (at least `Detection`, `KeyWords`, `Exclusions`, `SettingShapes`, `CapabilityUrls.Judge`, `ShortValues`,
  `PlainScalarTypes`, `ExtractScan`'s passes, `ExtractConversion`, `EnvEntries`, `ElsewhereScan`, `EmbeddedConfig`, and
  the plan's style trial) and which parts are shared mechanics (parsing, naming, writing). B6a does not make the copy:
  B6b makes it from its own base, so other fixes landing in between don't make it stale.
- **Proof:** with old == old the harness passes; with a planted change it fails (test-only pipelines that wrap today's
  and alter its result: one flips one scalar's cell, one swaps the outcomes of two overlapping cases), prints a shrunk
  run and names the differing location.

## Item 3: properties from the owner's goals

Permanent tests on generated runs. Each property is stated with its scope; each **decided exception** is written in the
test by name, with the brief and decision that made it. If today's code breaks a property outside its scope and no brief
decided it, **don't stop and don't fix it**: add it to an `Undecided` list in the test as a named **predicate** that
recognises that violation (so a larger corpus doesn't fail again on the same known quirk), with its shrunk run as the
example, mark it `quirk`, and report it. Those, with the decided exceptions, are B6c's decision list. Any violation not
on either list fails the test.

1. **Never burn a secret:** no checkable value, and no substring of 8 or more characters of one, in any output: stdout
   and stderr, text and `--json`, with and without `-v`, dry and real runs. A value is checkable when it carries the
   sentinel and the run treats it as secret (a redaction member: stored, left in place, flagged, or a vault value); a
   value the run judges not secret may print, as a key path does today. Short and all-digit values are not checkable
   (they meet line numbers and counts) and are covered by a sentinel-bearing companion value. Printing a key word that
   is also part of a value is intended (B5g). It runs on rendered output: the machine fixture, or the command's render
   function called from the test (making it reachable is an allowed seam).
2. **Every copy accounted for:** every occurrence of a stored **secret-like** value (a V, entropy, Kubernetes or C hit,
   chosen with `--convert`, or in the vault before the run: B5f item A, `ElsewhereScan.SecretLikeNames`) is converted
   or listed, never silently left: whole scalars, whole tokens in comments and keys, and values of 8 or more characters
   inside longer text. Shorter values match whole tokens only (T30, `SecretMatcher`). Other stored values' copies are
   out of scope (B5f item A's accepted cost).
3. **No silent shape:** a value with a V hit is never silent. A value with an entropy, Kubernetes or C hit is never
   silent, except where D6's table decides it (T72b D6, `docs/briefs/t72b-extract-detect.md:324-334`): the
   value-exclusion row's entropy and Kubernetes cells (its C cells convert), over `Exclusions.IsValueExclusion`'s whole
   domain (empty, null and boolean in YAML plain, tagged or JSON form, `${var}`, `{{ … }}`, `vault:`, `ref+…://`, JSON
   markers), and the operator-exclusion row's C trigger-3 (capability
   word) cell (`Detection.cs:268-270`; pinned by `CapabilityUrlTests.cs:103`). Name each by its row. Embedded-block
   members (synthetic scalars with a V hit and no item of their own, `ExtractScan.cs:767-772`) are judged through their
   block, not on their own (B5c D5, `b5c-extract-structural.md:452`; B5e item 1).
4. **The vault only adds:** adding a current or previous vault entry never makes a scalar less caught (silent <
   suggested, i.e. "Possibly settings" < listed < converted). Decided exceptions: a set-aside value (D3.2,
   `ExtractScan.cs:326-331`) and the env-name check (`EnvEntries.CheckNames`, `EnvEntries.cs:113-129`: brief B5c D3, GLM
   r2 I1).
5. **Idempotent:** a second real run over the first run's output, with no `--convert` (a first run's suggestion IDs
   don't exist any more), changes no file byte and no vault record (as
   `ExtractRealRunTests.Rerun_IsIdempotent`, `ExtractRealRunTests.cs:90`, and its JSON twin
   `ExtractJsonRealRunTests.cs:110` do for one file). Exit codes and listings may differ: a vault value's
   repeats are listed once it is in the vault (`ElsewhereSecretLikeTests.cs:74-82`).
6. **B5g's net:** no pure repeat whose value is all digits or shorter than 8 characters is converted, unless `--convert`
   chose that occurrence (`ExtractScan.cs:674-676`).
7. **`-v` only explains:** with the `why:`/`silenced:` lines removed, `-v`'s stdout is byte-for-byte the same as without
   `-v`; in `--json`, removing `why` and `silenced` gives the same document. Stderr is compared too, except test mode's
   `[TEST MODE]` banner line (`ExplainTests.cs:395-397`).

The existing generated suites (`ExtractInvariantTests`, `ExtractRealRunInvariantTests`,
`ExtractJsonRealRunInvariantTests`, `ReaderInvariantTests`) stay as they are; you may reuse their generators.

## Item 4: metamorphic checks

Rewrites that must not change any scalar's projected outcome (item 2's tuple, the scalar paired across the rewrite
by the generator's own model, since rewrites change locations; names, IDs and `reused` may change;
`--convert` by ID or location is remapped to the rewritten run, or omitted). Each rewrite has a stated domain and its
decided differences, named in the test by the rule that makes them. A decided difference can cascade (quoting
`tokenExpiration: 3600` changes which occurrence stores first, so a repeat's F hit changes): the checker attributes such
knock-on differences to the decided difference that caused them.
For a comment location, the projection is its suspicious flag and match spans, never its text.
- **Reordering** keys, documents and files (not comments).
- **YAML ↔ JSON**, only on documents both can express the same way: block-style mappings of one-line `key: value`
  pairs, one document, no comments, lists, flow or block scalars, tags or anchors; every scalar either an untyped string
  or a number whose text is a valid JSON number. Not in the domain: plain null and boolean words (`null`, `~`, `y`,
  `n`, …), marker-shaped strings (`# tswap: …`, YAML's `marker-text`), numbers YAML reads that JSON can't write
  (`0123`, `1_000`, `0x10`), and strings holding a control character or U+FEFF (the style trial, below).
  (Position outcomes `left:position`, `left:flow`, `left:block` are YAML-only by decision: `Detection.cs:297-302`.)
- **Quoting style** (YAML only), plain ↔ single ↔ double, the value unchanged; a `--convert` target that would be a
  value exclusion when written plain is left out of that run's choices. Decided differences: the quoted-number rule, the
  leading-zero `ambiguous-number` rule (`Detection.cs:295`), the plain-only null and boolean value exclusion
  (`Exclusions.cs:52-53`: `password: null`, `~`, `y`, `n` are silent plain and convert quoted), the C fallback's
  string-scalar rule (B5b item 3, `CapabilityUrls.cs:71-77`), and the plan's style trial: a plain or single-quoted
  value holding a control character (a tab included) or U+FEFF is left in place `style-not-exact`, double-quoted it
  converts (`MarkerFill.SingleSafe`, `MarkerFill.cs:45-46`).
- **Adding an unrelated key**: no listed word in it, a value equal to no other value and no shape, and not `kind`,
  `name`, `key`, `value`, `data` or `stringData` (each changes how its neighbours are read).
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

- Tests first, one commit per item; AGENTS.md's UK spelling. No hardware suites, `ykman`, `sudo` or real vaults.
- **No production change is expected.** If one proves necessary (a seam the harness can't do without), it changes no
  behaviour, and its commit says why. No existing assertion is edited.
- Never rebase. At the end, run the one full `./runtests.sh`, quote its summary line in an empty final commit.
- **Report:** the measured times and chosen counts; the coverage list (and anything unreachable); every decided
  exception (property, rule, source); every `Undecided`/`quirk` entry with its shrunk run.

## Acceptance (the orchestrator's)

- The full suite passes on all CI legs, with the default generated part within its budget.
- On the router VM, one `TSWAP_GEN_RUNS=100000` run of the differential and the properties passes (or its new
  `Undecided` entries are reported).
- The `Undecided` list is posted on #580 as B6c's first input.

## Out of scope

- Any change to what is converted, suspicious, left in place, silent or suggested.
- The decision table (B6b) and the frozen copy of the decision path (B6b).
- Fixing anything a property or check finds: it is recorded, not fixed.
- Attach entries (`rule add`): the generator writes none, so attachments are not compared.
