# Brief B6c: the owner's decisions on extract's quirks; the frozen copy is re-frozen (#580)

Detail: full

Milestone 0.4.1. Branch `brief/b6c`, from `develop` at 871769fa (B6b-3 merged, PR #626). Citations hold there; check
each before relying on it.

**Orchestrator, 2026-12-23.** The owner decided every row below on 2026-12-23, and then cut this brief down: three
small fixes, one redaction fix, everything else a decided exception. The rules and their texts are the ones to
build; the representation (types, where a helper lives) is yours. If the code doesn't do what this brief says, stop
and report.

## Where this sits

- **B6a (#583):** the harness: generator, properties, metamorphic checks, the `Undecided` quirks.
- **B6b-1 to B6b-3 (#617, #625, #626):** the frozen test-only copy, the decision table, the passes as re-lookups, `-v`
  naming the rows. None changed an outcome; the frozen copy proved it.
- **B6c (this brief):** each `Undecided` entry and each `quirk` row becomes either fixed or a decided exception; the
  frozen copy is made again from this brief's end. **This brief changes outcomes**, only where items 1 to 4 say so.
- After it: SecretLocator stage B (`docs/design/2026-12-secretlocator-plan.md`). A later brief, not this one, moves
  embedded-configuration blocks onto the table's facts.

**A change of plan, the orchestrator's:** the SecretLocator plan has B6c delete the frozen copy and stage B open by
making it again. This brief re-freezes instead (item 6), by `FROZEN.md`'s re-copy procedure, so the harness stays and
stage B's opening step is done. Until item 6, the differential shows each fix: after each of items 1 to 4 it is run
and every differing run is accounted for by that item.

## The decisions

`Undecided.cs` (`TswapTests/Extract/Harness/Undecided.cs`) has 11 `Quirks` and 3 `RewriteQuirks`;
`DecisionTable.cs` has eight override rows whose source holds `quirk`. Each, with the owner's decision:

| Row | Entry (its line in `Undecided.cs`, or the table row) | Decision | Item |
|---|---|---|---|
| 1 | `:72` a key judged not secret prints its text (property 1) | fix the embedded-block cause; the rest a decided exception | 4 |
| 2 | `:29` a value stored only as a suspicious key has no matcher | decided exception | 5 |
| 3 | `:38` and rewrite quirk `:155`: a value stored twice, once secret-like and once not | decided exception | 5 |
| 4 | `:50` a short secret inside a longer stored value that isn't secret-like | decided exception | 5 |
| 5 | `:21` a revived setting's short or numeric value is held back as a repeat | decided exception | 5 |
| 6 | `:63` a suggestion chosen by ID is held back as a repeat | fix | 2 |
| 7 | `:85` a `--convert` choice's repeat, listed first, converted by the next run | decided exception | 5 |
| 8 | `:102` a Kubernetes Secret's `kind` chosen with `--convert` | fix: refused | 3 |
| 9 | `:131` a revived setting's suspicious copy is converted by the next run | decided exception | 5 |
| 10 | `:117` a second consumers line for a path the first run redacted | decided exception | 5 |
| 11 | `:13` `-v` prints a header for a file with only silenced lines | decided exception | 5 |
| 12 | rewrite quirks `:163` and `:173` (quoting) | decided exceptions | 5 |
| 13 | `override.reference` and the six silencers ignore the exclusion row | decided: stays | 5 |
| 14 | the silencers' order, and reference before them | decided: stays | 5 |
| 15 | `override.keep`'s note: `totp.secret_size: 32` is converted | fix | 1 |
| 16 | `EmbeddedConfig.ValueCounts`' own copy of four checks | a later brief | none |

## Before item 1: the base counts

Run B6a's properties and metamorphic checks and both frozen-against-today differentials at `TSWAP_GEN_RUNS=100000`
on the base and keep the printed counts. Run them yourself, one class at a time, as long-running shell commands with
their output in files under `/tmp` (together they pass two hours); never through a subagent.

**The differential between items.** A test that asserts equality with the frozen copy on something an item changes
may fail from that item until item 6 re-freezes: `FrozenAgainstToday_ProjectsTheSameOnEveryRun` and its off-Unix
twin (`DifferentialTests.cs:66`, `:70`), `DecideYaml`'s frozen assertion (`DecisionTableTests.cs:157`, for item 1's
probe) and the like. No other test may; list each red test and why in the item's commit message. After each of
items 1 to 4, run both differentials at the default size and at 20,000 runs and report every differing run,
classified by the item that explains it (this one or an earlier one). `Differential.Corpus` reports only the first
differing run: give the harness a test-only way to list them all (in item 1's commit). A run no item explains is a bug: stop and report.
(GLM's trial at the default size: item 1: 0 runs; item 2: 0; item 3: 2 on the Unix corpus, live refusing where
frozen reports; item 4: 11 on each corpus, each one added member line.)

## Item 1 (row 15): a count is a count under a PIN word too

What is wrong: for `totp.secret_size: 32` the last word `size` is a setting word, so `Exclusions.IsCount`
(`Exclusions.cs:271-279`) returns false ("those are item 1's"). But `totp` is a PIN word, which switches the setting
rule off (`SettingShapes.IsSetting`, `SettingShapes.cs:64-66`; `HasPinWord` `:68-69`). Neither rule takes it,
`override.keep` applies and `32` is converted as a secret.

Do: in `IsCount`, the setting-key exit applies only where the setting rule can apply to the path: no segment has a
PIN word (`SettingShapes.HasPinWord`) and none a capability word (`CapabilityUrls.HasCapabilityWord`), the two
conditions that switch `IsSetting` off (`SettingShapes.cs:66`; `HasPinWord` becomes `internal`). So where the setting rule is off, a number under a
last key with a quantity word is a count, and `override.silence.count` silences it. `EmbeddedConfig.ValueCounts` calls `IsCount` (`EmbeddedConfig.cs:131-132`) and
gets the same rule. No word list changes. `override.keep`'s source (`DecisionTable.cs:303-304`) becomes
`T72b D6 (no override applies: the cell's judgement stands)`; the design doc's table follows
(`DesignDocTableTests` compares the source column).

Tests (through `Detection.Judge`, and the first also through the command with `-v`):
- `totp.secret_size: 32`: silenced, `silencedBy` count, `decidedBy` `override.silence.count`. The existing probe row
  at `DecisionTableTests.cs:169` changes to this; name it in the report.
- `webhook.secret_size: 32` (a capability word): silenced the same way. `pin_length: 6`: silenced as a count; the
  existing row `SettingNotStoredTests.StoredAsToday("pin_length: 6")` pinned the opposite and changes (name it).
- `otp.code: 123456` and `pin: 4821`: converted as today (no quantity word).
- `cache.secret_size: 32` (no PIN word): a suggestion as today (`override.setting`).
- `totp.secret_size: "32"` (quoted): as today (not a typed number).
- The exhaustiveness test still decides every combination with no fall-through; quote its row counts.
- The differential: no differing run expected (the generator makes no key whose last word is both a setting word and
  a quantity word under a PIN word or a capability word). Both differentials pass untouched.
Break-it-once: restore the unconditional exit; the first test fails.

## Item 2 (row 6): an explicit choice by ID is not held back

What is wrong: `IsHeldRepeat` (`ExtractScan.cs:703-705`) exempts only a `Chosen` hit. A suggestion chosen by ID gets
`RunFacts.ChosenSuggestion`, which adds no `Chosen` hit (`DecisionTable.cs:276-279`), so a short or numeric one the
vault holds is listed, not converted (seed 12646643).

Do: `IsHeldRepeat` also exempts a value chosen with `--convert` (`ChosenByConvert`, `ExtractScan.cs:726`). The hits
don't change. `docs/commands.md:1494` ("one equal to a short or all-digit value is an `elsewhere` item instead")
follows: a chosen suggestion is stored whatever its length.

Tests: a suggestion with value `30`, the vault holding `30`, `--convert <id>`: converted; the same by full location
and by `all`. Without `--convert` it is a suggestion as today. Remove the `Undecided` entry at `:63` and its example;
property 4 passes at the default size and at 100,000 runs.
Break-it-once: remove the exemption; the first test fails.

## Item 3 (row 8): `--convert` refuses a manifest's `kind` and `apiVersion`

What is wrong: `AtLocation` (`ExtractConversion.cs:142-178`) has four refusals at `:165-176`; a Kubernetes Secret's
`kind` meets none. Chosen, `kind: Secret` becomes `kind: ""` with a marker, and the next run no longer reads a Secret
(`Detection.SecretDocuments`, `Detection.cs:475-477`: `kind` equal to `Secret` at depth 1, no `apiVersion` needed),
so it converts the data values again under new names.

Do: `AtLocation` refuses a value scalar at depth 1 that is
- the `kind` of a document `SecretDocuments` reads as a Secret, or
- the `kind` or `apiVersion` of a document that has both keys at depth 1.

The refusal is a `TswapException` whose message is a new `ConvertRequest` member beside `HoldsMarker`
(`ConvertRequest.cs:49-50`), verbatim:

`{At(position)} names a Kubernetes manifest's kind or apiVersion, not a value to store. Nothing was changed.`

Same exception type and exit code as `HoldsMarker`; checked after `HoldsMarker` and before `NeverStores`. Add it to `BuildExceptions()`
(`ExtractReportTemplates.cs:468-472`). `docs/commands.md`: `--convert`'s section gains the refusal.

Tests: `--convert` at `kind` of a Secret with `apiVersion`, of a Secret without it (the shape of `ChosenKind()`,
`UndecidedExamplesTests.cs:516-527`), and at an `apiVersion`: refused, the exact message, no file and no vault
change. `kind: ConfigMap` with no `apiVersion`: chosen as today. A nested `spec.kind`: chosen as today. Remove the
entry at `:102` and its example; property 5 passes at both sizes. Where the generator chooses such a location the
run now ends in the refusal: the harness treats it as it treats the other `--convert` refusals (read how, and say).
Break-it-once: remove the refusal; the first test fails.

## Item 4 (row 1): a stored block's inner secrets are redacted as a flagged block's are

What the harness reports: property 1 is broken through key paths, names, the advice line and a suggestion's rule
location. GLM's brief review measured the base: at 20,000 runs 68 violations, 60 of them a key that is part of a
stored value's text and 8 a key inside a value the run hits but lists no item for (seed 103612196). For
both seeds the entry names (19393631, 44259291) the key is part of a stored block's value. GLM then applied this
item's rule in a scratch copy: 52 of the 68 go. The 16 that stay (more shapes show at 100,000 runs) are a key inside a hit value with no item, inside a
stored single-line value (seed 231915834), or inside a double-quoted multi-line value chosen with `--convert`
(seed 89270887), which `EmbeddedConfig` never reads.

Today (`ExtractScan.cs:785-801`): only a block whose own judgement is `None` is read by `EmbeddedConfig.Judge`; its
inner values then join S through member-only key judgements, so they are redacted wherever they appear
(`docs/commands.md:1357-1360`). A block a value rule already matches is left in place, `block`, and its inner values
join nothing.

Step 1: a failing test: a stored block (`application.yml: |` with `db_password=<value>` inside) and in another file
a map key equal to `<value>`; today the key prints in text, in `--json`, in the suggested name, and in the advice's
edit line (`Advice`, `ExtractScan.cs:1007-1026`). A second with a setting under that key: today its rule location
prints the key (`SettingShapes.cs:244-246`).

Step 2: a literal or folded YAML block whose judgement's action is not `None` (today's gate is
`judgement.Action is ItemAction.None`, `:789`) is read by `EmbeddedConfig.Judge` too, and
the inner values it returns join S exactly as a flagged block's do (the same member-only judgements, `:797-801`).
The block's own judgement, action and reason don't change. Consequences, all as for a key holding a whole secret
today: the key is `[key]` and `key`; the advice falls back to "move it out"; a setting under such a key is still
listed as a suggestion, with its location redacted and its rule line withheld (`SettingShapes.cs:244`, `:309`). `docs/commands.md:1357-1360` follows.

No other redaction rule is wanted: not a substring rule, not a change to how a segment is matched. What still
breaks property 1 afterwards (the three shapes above; a key inside a value only the vault holds) stays under the
`:72` entry, which item 5 makes a decided exception.

Tests: step 1's two pass with the key redacted, the second asserting the setting is still listed as a suggestion
with its rule line replaced by the note; a block whose inner values are not secret-like changes nothing; an
ordinary key equal to no inner value prints as today. Quote the `:72` entry's count at 20,000 runs before and after
(52 of 68 are expected to go; say what the rest are).
The `:72` entry's two examples (`UndecidedExamplesTests.cs:378`, `:400`) are this fixed shape: replace them with
a shape that remains (a key that is part of a hit value with no item; seed 103612196's `existingsecret` run,
shrunk), and reword the entry's `Source` to say which shape item 4 fixed.
Break-it-once: remove the join for a stored block; step 1's tests fail.

## Item 5: the decided exceptions and the decided rows

1. Every `Undecided.cs` entry still there (rows 1's remainder, 2, 3, 4, 5, 7, 9, 10, 11 and 12) moves to the decided
   lists (`Properties.Decided` and a rewrite counterpart beside it). Each keeps its predicate and its `Source` text
   (row 1's as item 4 reworded it, its `Example` too),
   gets `Tag = KnownTags.Decided`, and its source gains `; decided by the owner 2026-12-23 (B6c row <n>): <reason>`:
   - row 1: a key that is part of a value extract doesn't read as an embedded block, or of a value only the vault
     holds, is a generator's shape; a key path prints.
   - row 2: a value stored only through a suspicious key is a generator's shape; no new matcher for it.
   - row 3: two records that differ by a final line break; the listing follows the record the matcher resolves to.
   - row 4: the matcher takes the longest value; a short secret inside it is covered by that span.
   - row 5: B5g item 1: a short or numeric repeat never spreads.
   - row 7: the run that chooses one location converts only it; the next converts its copies by D4.
   - row 9: a demoted value feeds no F pass; the next run converts the copy by D4.
   - row 10: cosmetic: the consumers field gains one line.
   - row 11: under `-v` a file with silenced lines is shown.
   - row 12: quoting changes a scalar's type, and with it the rule.
2. `Undecided.cs` then holds nothing. Delete it and `KnownTags.Quirk`; fix every use the compiler finds
   (`PropertyTests.cs:45`, `:89`, `:381-384`, `Metamorphic.cs:424`, `UndecidedExamplesTests.cs:233` among them). The
   examples move with their entries and assert `KnownTags.Decided`.
3. Table rows 13 and 14, in `DecisionTable.cs`:
   - `override.reference` (`:290-291`): `B5b item 2; B5f item C.2; decided B6c row 13: the exclusion row isn't read
     (both routes are silent); row 14: it comes before the silencers, so token_key: bearer is recorded as reference`.
   - `SilencerQuirk` (`:237-238`) becomes: `decided B6c row 13: the exclusion row isn't read (both routes are
     silent); row 14: the silencers' order only chooses the name -v records`.
   - `override.silence.configuration-word`'s own note (`:297-298`): `decided B6c: under a PIN word a configuration
     word that is also a setting shape is silenced here`.
   No source then holds `quirk`: remove `IsQuirk` and the tests' quirk handling (`DecisionTableTests.cs:338-341`,
   the exhaustiveness test's quirk marks). Each source still names a brief.
4. The design doc's decision-table section follows the sources word for word (`DesignDocTableTests`); the "A quirk
   outside the table" paragraph on `EmbeddedConfig.ValueCounts` stays and says a later brief decides it.

Tests: the properties and metamorphic checks pass at both sizes with only decided entries. Quote each decided
entry's count, base against end; a count may move because of items 1 to 4: explain each difference by its item.
Break-it-once: remove one decided entry (row 5's); property 4 fails at the default size.

## Item 6: re-freeze

By `FROZEN.md`'s re-copy procedure, with the base the commit of item 5:

1. Copy the eight files again from that commit and make the same kinds of edits; `TswapCore/Extract/DecisionTable.cs`
   becomes the ninth frozen file (the decision path now runs through it; a copy that called the live table couldn't
   see a change to a row). Its types the harness compares or shared code consumes (`ScalarFacts`, `RunFacts`,
   `ScalarDecision`, and the row records if `Deciders` or the tests need the live ones) are shared declarations: add
   them to `FrozenCopy.Shared`; say which and why. `TheSharedList_IsTheBriefsTwentyTwo_AndFrozenMdsTable`
   (`FrozenCopyTests.cs:89`) follows: its fixed list, its count and its name. GLM's trial re-freeze found the
   existing edit kinds suffice (27 shared declarations), and that `EachSharedRange_IsExactlyItsDeclaration_AtTheBase`
   rejects two of the new ones: `ScalarDecision` (a `readonly record struct`; the test's pattern knows `class`,
   `record` and `enum`) and `DecisionTable.CellRow` (no blank line before its doc comment). Widen the pattern for
   the first; add the blank line for the second in item 5's commit, before it becomes the base.
2. Set `FrozenCopy.Base` and `FROZEN.md`'s base; update `FrozenCopy.Shared`, `FrozenCopy.Files`, `FROZEN.md`'s
   tables, its line citations and its blind-spot table. A replay operation the copy now needs is added to
   `FrozenCopy.Replay` and named in `FROZEN.md`.
3. `FROZEN.md`'s default-deny section: B6b-2 and B6b-3's allowances go; it says instead that the nine files outside
   their shared declarations change only as a stage B brief says, and every other existing production file as
   before.
4. Tests that assert a difference from the old copy change: `CellOf_OutsideThe36…`
   (`DecisionTableTests.cs:80`) becomes "every input outside the 36 cells is silent (2048 inputs, 2012 outside)",
   and the comments that quote the old switch or its counts go (`DecisionTable.cs:113-119`, `Detection.cs:279-281`).
   Tests that assert equality with the copy stay as they are.
5. `docs/design/2026-12-secretlocator-plan.md`: every sentence that says B6c deletes the copy (lines 15 and 66
   among them) says it re-froze; stage B's "It opens by re-freezing" becomes: B6c re-froze at its end
   (the base's SHA); stage B's first brief checks the copy is at `develop`'s tip and re-freezes only if an extract
   change landed since. The design doc's amendment history gets one entry.

A fix to any of the nine files after this item (a review finding) is one commit, and the re-freeze on that commit as the new base is the next.

Tests: `FrozenCopyTests` (all four) and both differentials pass at the default size and at 100,000 runs; the whole
suite passes.
Break-it-once: change one cell in the copy's `DecisionTable.cs`; the differential fails with a shrunk run and the
fidelity test names the line.

## Proof

- At the end every test passes at the default size, and B6a's properties, metamorphic checks and both differentials
  pass at `TSWAP_GEN_RUNS=100000` (run as "Before item 1" says). Quote each class's summary line.
- A property violation that no decided entry covers, at either size: report it with its seed and stop. Do not add an
  entry; that is the owner's.
- Existing assertions change only where an item names them, plus line numbers quoted in message texts. List every
  edited assertion in the report, by item.
- At the end, run the one full `./runtests.sh` and put its summary line in the message of a final commit made with
  `git commit --allow-empty`.

## Constraints

- AGENTS.md. Tests first, one commit per item, in item order, UK spelling. No hardware suites, `ykman`, `sudo` or
  real vaults.
- **State lives in temporary folders:** every run, tests and manual checks alike, uses the test fixtures' vaults
  (`HOME` and the vault folder set by the fixture). Never the real `~/.config/tswap`.
- **Outcome changes only as items 1 to 4 say.** Anything else that changes what a run lists, converts or prints is a
  bug in B6c.
- **Files:** production changes only in the eight frozen files outside their shared declarations, `DecisionTable.cs`
  (source texts, `IsQuirk`, and the blank line item 6 asks for), `ConvertRequest.cs` and `ExtractReportTemplates.cs` (item 3). Quote
  `git diff --name-only 871769fa...HEAD` in the report.
- **No new detection rule, word or silencer**; no word list's contents change. `EmbeddedConfig.ValueCounts` keeps
  its own checks.
- Entry points keep their signatures: `Judge`, `Decide`, `HitsOf`, `CellOf`, `Chosen`, `JudgeKey`, `JudgeComments`,
  `EnvEntries.Judge`, `EnvEntries.CheckNames`, `EmbeddedConfig.Judge`, every predicate in `Exclusions` and
  `SettingShapes`.
- Never rebase.

## Report

Per item: what changed, the tests, the break-it-once result, the edited assertions, and for items 1 to 4 the
differential's differing runs, classified. For item 4: the `:72` entry's counts before and after and what remains. The base and end counts of every property and metamorphic class at both
sizes. What the 14 `Undecided` entries became, as a table. Timings.

## Acceptance (the orchestrator's)

- GLM and MiMo final reviews; sandboxed verify; CI green on all legs.
- On the router VM, dry-run scans only (no `--convert`, no second run), B6c's binary against B6b-3's (`ce42053`)
  over the five corpora: exit codes identical; every item or setting that differs is explained by item 1 (a count
  where the setting rule is off, now silent) or item 4 (a stored block's inner value now redacted in a key path, a
  name, an advice line or a suggestion's location, and that suggestion's rule line withheld; the suggestion itself
  stays listed). Items 2 and 3 can't show in a dry run
  without `--convert`. The differences, counted by item, go on #580.

## Out of scope

- Embedded-configuration blocks on the table's facts (row 16): a later brief.
- Moving detection to `SecretLocator` (stage B).
- Any word list, any new silencer, `JudgeKey`, `JudgeComments`, any other redaction rule.
- Rows 3 and 10 as fixes; `--convert` spreading a choice to its copies in the same run.
- Deleting the frozen copy and its harness plumbing (stage B's last brief).
- `ci.yml`.
