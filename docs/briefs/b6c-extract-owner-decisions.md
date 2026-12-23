# Brief B6c: the owner's decisions on extract's quirks; the frozen copy goes (#580)

Detail: full

Milestone 0.4.1. Branch `brief/b6c`, from `develop` at 871769fa (B6b-3 merged, PR #626). Citations hold there; check
each before relying on it.

**Orchestrator, 2026-12-23.** The owner decided every row below on 2026-12-23. The rules and their texts are the ones
to build; the representation (types, where a helper lives) is yours. Where this brief names a cause it has not
proved, it says so: confirm the cause with a failing test before fixing. If the code doesn't do what this brief says,
stop and report.

## Where this sits

- **B6a (#583):** the harness: generator, properties, metamorphic checks, the `Undecided` quirks.
- **B6b-1 to B6b-3 (#617, #625, #626):** the frozen test-only copy, the decision table, the passes as re-lookups, `-v`
  naming the rows. None changed an outcome; the frozen copy proved it.
- **B6c (this brief):** each `Undecided` entry and each `quirk` row becomes either fixed or a decided exception; the
  frozen copy is deleted. **This brief changes outcomes**, only where an item says so.
- After it: SecretLocator stage B (`docs/design/2026-12-secretlocator-plan.md`). A later brief, not this one, moves
  embedded-configuration blocks onto the table's facts.

The oracle changes with this brief. Until now "frozen equals live" was the proof. From item 1 on, the proof is B6a's
properties and metamorphic checks: a quirk that is fixed loses its `Undecided` entry, so the property must hold
without it on every generated run.

## The decisions

`Undecided.cs` (`TswapTests/Extract/Harness/Undecided.cs`) has 11 `Quirks` and 3 `RewriteQuirks`;
`DecisionTable.cs` has eight override rows whose source holds `quirk`. Each, with the owner's decision:

| Row | Entry (its line in `Undecided.cs`, or the table row) | Decision | Item |
|---|---|---|---|
| 1 | `:72` a key judged not secret prints its text (property 1) | fix: redaction only | 2 |
| 2 | `:29` a value stored only as a suspicious key has no matcher (property 2) | decided exception | 7 |
| 3 | `:38` and rewrite quirk `:155`: a value stored twice, once secret-like and once not | fix | 3 |
| 4 | `:50` a short secret inside a longer stored value that isn't secret-like | decided exception | 7 |
| 5 | `:21` a revived setting's short or numeric value is held back as a repeat | decided exception (B5g item 1 stands) | 7 |
| 6 | `:63` a suggestion chosen by ID is held back as a repeat | fix | 4 |
| 7 | `:85` a `--convert` choice's repeat, listed first, converted by the next run | decided exception | 7 |
| 8 | `:102` a Kubernetes Secret's `kind` chosen with `--convert` | fix: refused | 5 |
| 9 | `:131` a revived setting's suspicious copy is converted by the next run | decided exception | 7 |
| 10 | `:117` a second consumers line for a path the first run redacted | fix | 6 |
| 11 | `:13` `-v` prints a header for a file with only silenced lines | decided exception | 7 |
| 12 | rewrite quirks `:163` and `:173` (quoting) | decided exceptions | 7 |
| 13 | `override.reference` and the six silencers ignore the exclusion row | decided: stays | 7 |
| 14 | the silencers' order, and reference before them | decided: stays | 7 |
| 15 | `override.keep`'s note: `totp.secret_size: 32` is converted | fix | 8 |
| 16 | `EmbeddedConfig.ValueCounts`' own copy of four checks | a later brief | none |

Row 7's reason, for the reviewers to challenge: the run where the user chooses one location converts that location
only and lists its copies; the next run converts them by the standing rule that a value the vault holds is converted
(D4). Short or numeric copies stay held (row 5). Nothing is converted that a rule doesn't already convert.

## Item 1: the frozen copy goes

What exists: `TswapTests/Extract/Harness/Frozen/` (eight `.cs` files and `FROZEN.md`), `FrozenCopy.cs`,
`FrozenCopyTests.cs`, `FrozenPipeline` (`HarnessRunner.cs:74-97`), `DifferentialTests`' two frozen-against-today
tests (`:66`, `:70`, private `FrozenAgainstToday` `:72-75`), `RelookupExamplesTests` (`:37` compares with
`FrozenPipeline`), and four `DecisionTableTests` that call `Harness.Frozen.Detection` (`:80`, `:117`, `:410`, `:436`).

Do:

1. Delete the `Frozen/` folder, `FrozenCopy.cs`, `FrozenCopyTests.cs`, `FrozenPipeline` and the two
   frozen-against-today tests. Keep `IDecisionPipeline`, `TodayPipeline`, `PlantedPipeline`, `Differential` and the
   planted tests (`DifferentialTests.cs:82`, `:86`, `:115`, `:143`): they prove the projection sees a planted change.
2. `RelookupExamplesTests`' four tests keep their inputs and their own assertions on the judgement (`:64-65`,
   `:80-82`, `:101-104`, `:119-123`); only the comparison with the frozen side goes. Rename them without `AsFrozen`.
3. The four `DecisionTableTests`: where one compares with the frozen copy's result, write that result as a literal
   (run the test once before deleting the copy and take the value it compared against). `CellOf_OutsideThe36…`
   keeps its counts (`[1, 1, 504, 503]`, 1009) only if it can without the old switch; otherwise it becomes: every
   input outside the 36 cells is silent (2048 inputs, 2012 outside). Say which in the report.
   `TheOverrideLookup_AllocatesNothing…` keeps its zero-allocation assertion for the lookup; its comparison with the
   frozen `Judge`'s allocation becomes a recorded number in the output, not an assertion.
4. `Explanation.DecidedBy` is always set: remove the empty case in `Deciders.Rendered` (`Deciders.cs:94-99`) and in
   `Explanation.Text` (`Explanation.cs:201-203`). An explanation rendered without a decider throws
   `InvalidOperationException`.
5. The run facts move onto `ExtractScan.ScalarJudgement` as a property; delete `RunFactsCarried` and its
   `ConditionalWeakTable` (`Detection.cs:184-193`, written at `:205`). `Detection.RunFactsOf` reads the property.
6. Remove the default-deny rule's remains: comments that cite `FROZEN.md` or "the frozen copy" in production code and
   tests are reworded or removed. `ci.yml`'s `fetch-depth: 0` stays (not this brief's).
7. The design doc (`docs/design/2026-12-171-bootstrap-design.md`, amendment history): one entry saying the frozen
   copy was deleted by B6c and what replaced it as the proof.

Tests: the whole suite passes; `grep -rn "Frozen" TswapTests/Extract TswapCore/Extract` finds nothing (quote it;
`PlaintextRedactOracle.cs` and `Legacy033MarkerTests.cs` are other oracles and are outside those folders).
Break-it-once: none (a deletion).

**Before deleting anything**, run B6a's properties and metamorphic checks at `TSWAP_GEN_RUNS=100000` on the base and
keep the printed counts: every later item quotes its counts against these.

## Item 2 (row 1): a secret's text is not printed as a key

What is wrong: property 1 ("no substring of 8 or more characters of a secret value is printed") is broken through
key paths and through names made from them, 159 times in 100,000 runs (seeds 19393631, 44259291). The redaction is
already applied to key segments (`OutputRedaction.KeyPath`, `OutputRedaction.cs:367-424`; `MatchesSegment` `:248`;
`NameParts`/`NameUnits` `:471-523`); what fails is which texts it knows and how it matches.

**Guessed causes; confirm each with a failing test first:**

- (a) `Find` (`OutputRedaction.cs:294-316`) matches a member inside a segment, never a segment inside a member. A key
  whose text is 8 or more characters of a longer secret is printed.
- (b) An embedded block that is itself stored adds only its whole value to the members (`ExtractScan.cs:933-941`);
  its inner secret values join only when the block's own judgement is `None` (`:789-801`). A key equal to an inner
  password of a stored block is printed whole.

The rule (the owner's, 2026-12-23): **redaction only.** No key becomes an item, no judgement changes, `JudgeKey` is
untouched.

1. A key segment is replaced as a matched segment is today (`[key]`, and `key` in a name) when its text is 8 or more
   characters long and is contained in a secret member (ordinal). Ordinary keys are checked too. The whole rendered
   path's re-check (`Finish`, `:445-454`) and the name's (`Assemble`, `:526-548`; `Shorten`,
   `ExtractNaming.cs:114`) get the same test.
2. The inner values of an embedded configuration block that `EmbeddedConfig` counts as secret-like join the secret
   members for redaction whether or not the block itself is stored. They join nothing else: not the matchers, not F.

If the failing tests show a third cause, report it before fixing.

Tests (each creates its own files and vault):
- A file with `apiToken: <32 random characters>` and a map key equal to characters 5 to 20 of that value: the item
  under the map prints `[key]` in text and `--json`, and its suggested name holds `key`, not the text.
- A stored embedded block with an inner `password: <value>` and elsewhere a key equal to `<value>`: `[key]`.
- A 7-character key that is part of a secret prints as today (below the 8).
- An ordinary key (`replicaCount`, `password`) with no secret holding it prints as today.
- Remove the `Undecided` entry at `:72` and its example in `UndecidedExamplesTests`; property 1 passes at the default
  size and at 100,000 runs. If runs still fail it, report the seeds; do not put the entry back.

Break-it-once: revert rule 1's containment test; the first test and property 1 fail.

## Item 3 (row 3): copies are listed when any record of the value is secret-like

What is wrong: two records hold values equal but for a final line break (a block scalar and a plain one); one is
secret-like, one is not. `ElsewhereScan.cs:133-135` lists a hit only when the hit's own name is in the vault or
secret-like, and the hit carries one name, the record the matcher resolved to. Which one depends on order
(`ExtractScan.cs:630-631`), so reordering files changes the listing (rewrite quirk `:155`).

Do: before the scan, close `secretLike` over the planned records: records whose values are equal after
`TrimEnd('\n')` are one group, and if any name in a group is secret-like, every name in it is. Nothing else changes
(vault names, attached settings, `:168`'s choice).

Tests: a file storing `key: |` block `<value>\n` under a non-secret-like key and `token: <value>` under a secret-like
one, with a third copy in a comment: the copy is listed in both file orders. Remove the entries at `:38` and `:155`
with their examples; property 2 and the reorder check pass at the default size and at 100,000 runs.
Break-it-once: drop the closure; the test fails in one of the two orders.

## Item 4 (row 6): an explicit choice by ID is not held back

What is wrong: `IsHeldRepeat` (`ExtractScan.cs:703-705`) exempts only a `Chosen` hit. A suggestion chosen by ID gets
`RunFacts.ChosenSuggestion`, which adds no `Chosen` hit (`DecisionTable.cs:276-279`), so a short or numeric one the
vault holds is listed, not converted (16 in 100,000; seed 12646643).

Do: `IsHeldRepeat` also exempts a value chosen with `--convert` (`ChosenByConvert`, `ExtractScan.cs:726`). The hits
don't change.

Tests: a suggestion with value `30`, the vault holding `30`, `--convert <id>`: converted, and the same by full
location. Without `--convert` it is a suggestion as today. Remove the entry at `:63` and its example; property 4
passes at both sizes.
Break-it-once: remove the exemption; the first test fails.

## Item 5 (row 8): `--convert` refuses a manifest's `kind` and `apiVersion`

What is wrong: `AtLocation` (`ExtractConversion.cs:142-178`) refuses five kinds of location (`:165-176`); a
Kubernetes Secret's `kind` is none of them. Chosen, `kind: Secret` becomes `kind: ""` with a marker, and the next run
no longer reads a Secret (`Detection.SecretDocuments`, `Detection.cs:475-477`), so it converts the data values again
under new names.

Do: `AtLocation` refuses a value scalar at depth 1 whose key is `kind` or `apiVersion`, in a document that has both
keys at depth 1. The refusal is a `TswapException` built in `ConvertRequest` beside the existing ones, with the text:
`<position> is a Kubernetes manifest's kind or apiVersion, not a value to store`, in the form the neighbouring
refusals use (read them; match their punctuation and exit code).

Tests: `--convert` at a Secret's `kind`, and at its `apiVersion`: refused, nothing written, the message. A document
with `kind` but no `apiVersion`: chosen as today. A nested `spec.kind`: chosen as today. Remove the entry at `:102`
and its example; property 5 passes at both sizes. The generator may choose such a location: where it does, the run
now ends in the refusal; make the harness treat that refusal as the expected outcome of the run (as it treats the
other refusals; read how), not as a failure.
Break-it-once: remove the refusal; the first test fails.

## Item 6 (row 10): one consumers line per consumer

What is wrong: `ConsumerLine` (`ExtractFields.cs:246-256`) writes the key path as rendered, so a path with a redacted
segment is written `…#[key][0]`. On the next run that member is no longer this run's, the path renders whole
(`…#secretkeys[0]`), the line differs (`:162`) and a second line is added.

Do: at `:162`, an existing line also counts as this item's when the part before `#` is equal and its key path matches
the new one with each `[key]`, `[alias]` or `[complex]` in the existing line standing for one or more characters.
The existing line stays as it is; no line is added. A new line that itself holds a placeholder is compared as today.

Tests: a record whose consumers field holds `file:<f>#[key][0]`, a run whose item renders `secretkeys[0]`: the field
is unchanged. A different path (`other[0]` against `[key].name`) is added. The two-run sequence from the quirk's
seed (780187799) as a hand-written case: run twice, one line. Remove the entry at `:117` and its example; property 5
passes at both sizes.
Break-it-once: restore the plain comparison; the two-run test has two lines.

## Item 7: the decided exceptions and the decided rows

1. `Undecided.cs` entries for rows 2, 4, 5, 7, 9, 11 and 12 (`:29`, `:50`, `:21`, `:85`, `:131`, `:13`, and rewrite
   quirks `:163`, `:173`) move to the decided lists (`Properties.Decided` and its rewrite counterpart; if there is no
   rewrite counterpart, add one beside it). Each keeps its predicate and its seeds, gets `Tag = KnownTags.Decided`,
   and its citation gains `; decided by the owner 2026-12-23 (B6c row <n>): <reason>`, with these reasons:
   - row 2: a value stored only through a suspicious key is a generator's shape; no new matcher for it.
   - row 4: the matcher takes the longest value; a short secret inside it is covered by that span.
   - row 5: B5g item 1: a short or numeric repeat never spreads.
   - row 7: the run that chooses one location converts only it; the next converts its copies by D4.
   - row 9: a demoted value feeds no F pass; the next run converts the copy by D4.
   - row 11: under `-v` a file with silenced lines is shown.
   - row 12: quoting changes a scalar's type, and with it the rule.
2. `Undecided.cs` then holds nothing. Delete it, `KnownTags.Quirk`, and the tests' handling of the quirk tag
   (`PropertyTests.cs:381`, `:383`, `UndecidedExamplesTests.cs:233`); the examples of the decided entries move to
   the decided examples and assert `KnownTags.Decided`.
3. Table rows 13 and 14: in `DecisionTable.cs` the sources of `override.reference` (`:290-291`) and the six
   silencers (`SilencerQuirk`, `:237-238`) lose the word `quirk` and say instead: `decided B6c row 13: the exclusion
   row isn't read, both routes are silent` and `decided B6c row 14: the order only chooses the name -v records`.
   `override.silence.configuration-word`'s note (`:297-298`) becomes `decided B6c: under a PIN word a configuration
   word is silenced here`. `IsQuirk` and the tests that count quirk rows (`DecisionTableTests.cs:338-341` and the
   exhaustiveness test's quirk marks) go once no source holds the word (after item 8).
4. The design doc's decision-table section: the quirk notes become the decisions, and the "A quirk outside the
   table" paragraph on `EmbeddedConfig.ValueCounts` stays, saying a later brief decides it.
   `DesignDocTableTests` keeps passing (it compares the source column with the code).

Tests: the properties and metamorphic checks print the same counts for these entries as on the base (quote both).
Break-it-once: remove one decided entry (row 5's); property 4 fails at the default size.

## Item 8 (row 15): a count is a count under a PIN word too

What is wrong: for `totp.secret_size: 32` the last word `size` is a setting word, so `Exclusions.IsCount`
(`Exclusions.cs:271-279`) returns false ("those are item 1's"). But `totp` is a PIN word, which switches the setting
rule off (`SettingShapes.IsSetting`, `SettingShapes.cs:64-66`; `HasPinWord` `:68-69`). Neither rule takes it,
`override.keep` applies and `32` is converted as a secret.

Do: in `IsCount`, the setting-key exit applies only when no segment of the scalar's path has a PIN word
(`SettingShapes.HasPinWord`). So under a PIN word, a number under a last key with a quantity word is a count, and
`override.silence.count` silences it. `EmbeddedConfig.ValueCounts` calls `IsCount` (`EmbeddedConfig.cs:131-132`) and
gets the same rule. No word list changes. `override.keep`'s source (`DecisionTable.cs:303-304`) loses its quirk note.

Tests (through `Detection.Judge` and one through the command with `-v`):
- `totp.secret_size: 32`: silenced, `silencedBy` count, `decidedBy` `override.silence.count`.
- `otp.code: 123456` and `pin: 4821`: converted as today (no quantity word).
- `cache.secret_size: 32` (no PIN word): a suggestion as today (`override.setting`).
- `totp.secret_size: "32"` (quoted): as today (not a typed number).
- The exhaustiveness test still decides every combination with no fall-through; quote its row counts.
Break-it-once: restore the unconditional exit; the first test fails.

The metamorphic checks or properties may print different counts after this item: explain each difference by this
rule in the report.

## Proof

- Every test passes at the default size. B6a's properties and metamorphic checks pass at `TSWAP_GEN_RUNS=100000`
  with no `Undecided` list; run the classes one at a time in the background from the start (together they pass two
  hours). Quote each class's summary line and the counts of each decided entry, base against end.
- A property violation that no decided entry covers, at either size: report it with its seed and stop. Do not add an
  entry; that is the owner's.
- Existing assertions may change only where an item names them, plus line numbers quoted in message texts. List
  every edited assertion in the report, by item.
- At the end, run the one full `./runtests.sh` and quote its summary line in an empty final commit.

## Constraints

- AGENTS.md. Tests first, one commit per item, in item order, UK spelling. No hardware suites, `ykman`, `sudo` or
  real vaults.
- **State lives in temporary folders:** every run, tests and manual checks alike, uses the test fixtures' vaults
  (`HOME` and the vault folder set by the fixture). Never the real `~/.config/tswap`.
- **Outcome changes only as items 2 to 6 and 8 say.** Anything else that changes what a run lists, converts or
  prints is a bug in B6c.
- **No new detection rule, word or silencer**; no word list's contents change. `EmbeddedConfig.ValueCounts` keeps
  its own checks.
- Entry points keep their signatures: `Judge`, `Decide`, `HitsOf`, `CellOf`, `Chosen`, `JudgeKey`, `JudgeComments`,
  `EnvEntries.Judge`, `EnvEntries.CheckNames`, `EmbeddedConfig.Judge`, every predicate in `Exclusions` and
  `SettingShapes`.
- `docs/commands.md`: `--convert`'s section gains the new refusal (item 5); nothing else there changes.
- Never rebase.

## Report

Per item: the confirmed cause (item 2 above all), what changed, the tests, the break-it-once result, the edited
assertions. The base and end counts of every property and metamorphic class at both sizes. What `Undecided.cs`'s
entries became, as a table of the 14. Timings.

## Acceptance (the orchestrator's)

- GLM and MiMo final reviews; sandboxed verify; CI green on all legs.
- On the router VM, B6c's binary against B6b-3's (`ce42053`) over the five corpora: every item or setting that
  differs is explained by item 2 (a key path or name now redacted), item 3 (a copy now listed) or item 8 (a count
  under a PIN word now silent); exit codes identical. The differences, counted by item, go on #580.

## Out of scope

- Embedded-configuration blocks on the table's facts (row 16): a later brief.
- Moving detection to `SecretLocator` (stage B).
- Any word list, any new silencer, `JudgeKey`, `JudgeComments`.
- `--convert` spreading a choice to its copies in the same run (row 7 stays as decided).
- `ci.yml`.
