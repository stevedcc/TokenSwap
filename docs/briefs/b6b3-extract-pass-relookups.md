# Brief B6b-3: extract's run-level passes as table re-lookups; `-v` names the row (#580)

Detail: full

Milestone 0.4.1. Branch `brief/b6b3`, from `develop` at 78f62ef7 (B6b-2 merged, PR #625). Citations hold there; check each
before relying on it.

**Orchestrator, 2026-12-22.** The design is decided: the rows, their order, the ids and the output formats below are
the ones to build. The representation (types, where a helper lives) is yours; read the code. If something here is
ambiguous, or the code doesn't do what this brief says, stop and report.

## Where this sits

The owner's plan for extract's detection (#580):
- **B6a (merged, #583):** the harness: generator, differential, properties, metamorphic checks, `Undecided` quirks.
- **B6b-1 (merged, #617):** the frozen test-only copy of the decision path (`TswapTests/Extract/Harness/Frozen/`; read
  its `FROZEN.md` first, the default-deny rule above all).
- **B6b-2 (merged, #625):** a value scalar's judgement as facts, a cell table and an ordered override table
  (`TswapCore/Extract/DecisionTable.cs`; `Detection.Decide`, `Detection.cs:140-165`).
- **B6b-3 (this brief):** the run-level passes that re-make a judgement do it by looking the table up again; `-v` names
  the deciding rows; the design doc gains the table. **No outcome changes.**
- **B6c:** the owner decides rows, and deletes the frozen copy. After it, the detection layer moves to `SecretLocator`
  (`docs/design/2026-12-secretlocator-plan.md`, stage B), "in the form B6b-3 left" the passes.

Why: after B6b-2 one scalar's first judgement is decided by named rows, but the passes that run afterwards still
re-make it with their own statements. `Detection.Chosen` (`Detection.cs:174-183`) copies `Decide`'s exclusion-row chain
and forces a converted cell without the table; demotion's revival assigns `StoredOutcome` (`ExtractScan.cs:880`); the
env-name check rewrites action and reason (`EnvEntries.cs:127`). So a final outcome can't yet be explained from rows.

## What exists today

Order in `ExtractScan.Run` (`ExtractScan.cs:223-500`): `JudgeFile` per file (263; includes `EnvEntries.Judge` at 769
and the embedded-configuration substitution at 772-787), `RuleF` (266), `DemoteSettings` (267), `--convert`'s
`Resolve` and `Apply` (276-284) with a second `DemoteSettings` (283), `EnvEntries.CheckNames` (285),
`JudgedForTests` (286), then collection (288-296), held repeat and naming (303-392), attach (399-428), `ExtractPlan.Build`
(430), `ElsewhereScan.Run` (432), two removals (434-447), `Explain` (452-453) and `Silenced` (466).

Every site outside `Detection.cs` and `DecisionTable.cs` that makes or changes a value scalar's `Judgement`:

| # | Pass | Site | Today |
|---|---|---|---|
| 1 | F re-judge | `ExtractScan.RuleF`, `ExtractScan.cs:843-845` | `Detection.Judge(…, f: true)`: already a table lookup; sets `PureRepeat` |
| 2 | Revival of a demoted setting | `ExtractScan.DemoteSettings`, `:880` | `j.Judgement = j.Judgement.StoredOutcome!` |
| 3 | A suggestion chosen with `--convert` | `ExtractConversion.Apply`, `ExtractConversion.cs:198-199` | `StoredOutcome!` (`ChosenByConvert = true` at `:202`) |
| 4 | A value chosen with `--convert` | `ExtractConversion.Apply`, `:200`; the trial at `:79` | `Detection.Chosen`: no table |
| 5 | Env-name check (B5c D3) | `EnvEntries.CheckNames`, `EnvEntries.cs:121-127` | `with { Action = LeftInPlace, Reason = Position, CapabilityUrlCause = false }` |
| 6 | Env entry: whole or split | `EnvEntries.Judge`, `EnvEntries.cs:16-35` | up to two `Judge` calls and one `JudgeKey`; statements choose which to keep |
| 7 | Embedded configuration | `ExtractScan.cs:772-787`; `EmbeddedConfig.Judge`, `EmbeddedConfig.cs:27-40` | a new Suspicious judgement; member-only judgements for inner values |
| 8 | Held repeat (B5g item 1) | `ExtractScan.cs:326-333`; `IsHeldRepeat`, `:685-691` | `with { Cell = ExcludedShape, Action = LeftInPlace, Reason = Elsewhere, … }` |
| 9 | Set-aside (B3a D3.2) | `NameItem`, `ExtractScan.cs:340-346` | `with { Action = LeftInPlace, Reason = NotStorable, … }` |
| 10 | Attach (real runs) | `AttachTentatively`, `ExtractScan.cs:672-680`; `AttachFields.Revert`, `AttachFields.cs:180-189` | `Action = Attached`; the revert restores the provisional judgement |
| 11 | Plain-type checks | `ExtractFields.Plan`, `ExtractFields.cs:133-143`, `:194-199`, `:233-234` | `LeftInPlace` with `StyleNotExact` or `TypeConflict` |
| 12 | Style trial | `ExtractPlan.Build`, `ExtractPlan.cs:151-172`, `:188-189` | `LeftInPlace` with `StyleNotExact` |
| 13 | Elsewhere scan | `ElsewhereScan.cs:175-184`, `:196`, `:221-226`, `:239` | removes Suspicious and Setting items on a token; adds `Elsewhere` and undecodable items |
| 14 | Env-split removal; attachment withdrawal | `ExtractScan.cs:434-437`; `:439-447` | list surgery after the elsewhere scan |
| 15 | After the write | `TswapCli/Commands/ExtractCommand.cs:290-291` | `LeftInPlace` with `Changed` or `WriteFailed` |

`Silencer` is set only by the table. Keys (`JudgeKey`, the keys' F re-judge at `ExtractScan.cs:837`) and comments
(`:948`) are out of scope.

`-v` today (`ExtractScan.Explain`, `:502-526`; `Describe`, `:528-569`; `Silenced`, `:571-596`; the record
`TswapCore/Extract/Explanation.cs`; text templates `TswapCli/ExtractReportTemplates.cs:61-68`; JSON
`ExtractWhyJson`, `TswapCli/CliJson.cs:69-100`; `ExtractCommand.cs:610-640`) prints hits, K words, the exclusion row
(`row`), F's equal-to, revival, the silencer and a basis. It names no cell row, no override row and no pass.

## Item 1: passes 1 to 5 decide through the table

**Decisions:**

1. **One entry decides every judgement these passes make:** `Detection.Decide` with the scalar, its context, the rules
   and the **run facts** the passes have established. A pass never assigns `StoredOutcome`, never builds a `Judgement`
   and never uses `with` on one: it adds a run fact and looks up again. `Decide` stays pure.
2. **Run facts** (a closed type a test can enumerate; your representation), four: chosen (`--convert` of a value);
   chosen suggestion (`--convert` of a Setting: it keeps hits of exactly K and gets no `Chosen` hit, so it is a fact
   of its own); revived (demotion found a known value); env name known (the env-name check's condition,
   `EnvEntries.cs:121-126`). **F is a hit, not a run fact:** it stays `Decide`'s `f`, enters the hits before the cell
   lookup, and no override row reads it. What makes each true stays where it is and as it is
   (`IsF`, `SettingShapes.RevivingValue`, `ExtractConversion.Resolve`, `CheckNames`' condition): those read the run and
   the vault, which is not the table's business. Only the *judgement that follows* moves.
3. **The override table gains four rows.** The order: `override.nothing`, `override.env-name`, `override.chosen`,
   `override.chosen-suggestion`, `override.revived`, `override.setting`, `override.reference`, the six silencers,
   `override.keep`, `override.fall-through`. It is worked out from today's statements, and the differential is its
   judge: if it shows this order gives a different outcome anywhere, stop and report with the shrunk run. What each
   row must reproduce:
   - **Revived and chosen suggestion give the cell's judgement, before any silencer** (B6b-2 decision 5).
     `password_ttl: 30s`, once revived, converts; it is not duration-silenced. So these rows sit above
     `override.reference` and the silencers, and their conditions include `override.setting`'s.
   - **Chosen gives `CapabilityUrlCause = false`** (`Detection.cs:182`), where `Decide` computes a cause (`:156-160`).
   - **Chosen adds to the hits the judgement already has**, F included (`:176`), and reaches no override: with a
     `Chosen` hit the hits are never exactly K.
   - **The env-name row** applies only to a converted, split env value, keeps hits, row and cell, and clears the cause.
4. **`Chosen` becomes a cell lookup.** The four `cell.*.chosen` rows are marked `quirk` today because nothing looks them
   up (their values are Silent, Silent, Suspicious, Converted). They become **Converted** for all four `TableRow`
   values, sourced `B5d decision 4` and no longer `quirk`, and `Detection.Chosen` looks the table up. `Detection.Chosen` keeps its signature;
   its copied exclusion-row chain (`:177-180`) goes. When a `Chosen` hit is present, the recorded cell row is the
   `chosen` one (it is what decided), not the first hit to reach the maximum.
   No caller reads those cells today (`CellOf(row, Chosen)` is read only by the golden test; the frozen copy has its
   own switch), so no outcome moves. **The existing assertions this changes, and no others:**
   - `DecisionTableTests.CellOf_EqualsTheGolden`: three golden symbols (`cell.none.chosen` is already converted).
   - `DecisionTableTests.CellOf_OutsideThe36_IsSilent_WhereTheOldSwitchsWildcardsWereNot`: its pinned counts of inputs
     that differ from the old switch (`[0, 0, 503, 503]`, sum 1006) grow by the three changed cells. Work the new
     numbers out and show the arithmetic in the commit message.
   - `DecisionTableTests.TheCellTable_HasExactlyOneEntryPerRowAndSingleHit` (`:305-306`): it asserts the `Chosen`
     cells are exactly the quirk cells; they are no longer quirks.
   - `DecisionTableTests.EachOverrideRowsOutput_SaysWhatItReturns` (`:341`): its `OutputShape` helper learns the new
     rows' output shapes.
   - `DecisionRowTests.Disagreement`'s cell-row rule (`:41-47` and the header) becomes: the `chosen` row when a
     `Chosen` hit is present, else the first cell row in hit order to reach the maximum.
5. **The new rows carry id, source and output shape as B6b-2's do.** Sources: `B5b item 1` (revived),
   `B5d decision 4` (chosen, chosen suggestion), `B5c D3` (env name). A condition or order no brief decided is
   marked `quirk` with a one-line note; when in doubt, mark it.
6. **Shared declarations stay unchanged** (`FROZEN.md`: `Judgement`, `ScalarJudgement`, `JudgedFile` and the rest;
   `TheSharedDeclarations_AreUnchanged`). A run fact that a later lookup needs is derived from what `ScalarJudgement`
   already carries (`Judgement.Hits` holds F and Chosen; `RevivedBy`, `RevivedByVault`, `ChosenByConvert`), or carried
   beside it in a new type. `PureRepeat`'s bookkeeping (`ExtractScan.cs:845`) stays as it is.
7. **`DecidedForTests` sees every lookup that is applied** (today `Chosen` and the revival bypass it), with the run
   facts in the record. A lookup made as a trial and not applied is not recorded: `Resolve` calls `Chosen` for a value
   it may then not choose (`ExtractConversion.cs:79-80`).
8. **Pass 6 (`EnvEntries.Judge`) stays as it is**: it is a transform that chooses which scalar is judged, before
   classification. Each judgement it keeps is already a table lookup.

**Exhaustiveness** (B6b-2's test, extended): every combination of the 13 scalar facts and the 4 run facts (2^17 =
131,072) is decided by a row whose source names a brief or by a `quirk` row, never by the fall-through; every run fact
is read by some row; the 36 cells exist exactly once. Print the count and each `quirk` row's combination count.

No test can show that a pass never builds a `Judgement`; the final review checks decision 1 by reading the diff.

**The property** (B6b-2's, extended): on every generated run, for **every** recorded decision of a value scalar (not
only the first), an independent walk of the rows over the recorded facts names the same row and gives the same
judgement; and the last recorded decision's judgement equals the judgement `JudgedForTests` hands out for that scalar.

Break-it-once, each reverted. Where the default corpus doesn't reach a case, use a hand-built frozen-against-live
example; **don't change the generator** (a new run shifts every random run's seed):
1. Move the revived row below the duration silencer: frozen and live differ on a revived setting whose value is a
   duration. A short duration can't hold a reviving value (8 characters or longer), so build the revival through
   the key path (`SettingShapes.KnownValueTexts`, `SettingShapes.cs:341-349`): a duration-valued setting under a
   parent key that is a vault value.
2. Set `cell.built-in-exclusion.chosen` back to Suspicious: they differ on a chosen value under a built-in exclusion.
3. Drop the cause-clearing from the chosen row: they differ on a chosen value whose only other hit is a capability hit.
4. Remove the env-name row: they differ on a split env value whose name the vault holds.
5. Add a run fact no row reads: exhaustiveness fails.

## Item 2: `-v` names what decided

**Decisions:**

1. **Every item and every silenced value names what decided its final outcome**: the cell row (when a cell was looked
   up) and one decider: an override row id, a **pass id**, or `judge.key` or `judge.comment` for a key item or a
   comment item that no pass decided (`JudgeKey` and `JudgeComments` are out of scope, and `-v` explains those items today). When several
   passes re-made an item (chosen, then set aside), the decider is the last one.
2. **Pass ids** for the passes that stay outside the table (7 to 15). They stay outside because they are mechanics
   (writing, quoting, the MAC), listings, or depend on naming order; their files are shared code (`ExtractPlan.cs`,
   `ExtractFields.cs`, `AttachFields.cs`, `ExtractCommand.cs`) or their statements are unchanged here. Ids, stable and
   lower-case: `pass.embedded-config`, `pass.held-repeat`, `pass.set-aside`, `pass.attached`, `pass.type-conflict`,
   `pass.style-not-exact`, `pass.elsewhere`, `pass.undecodable`, `pass.changed`, `pass.write-failed`. If the code shows a
   pass this list misses, stop and report. An item a pass decided names the pass as its decider and, where it had a
   table judgement before that pass (held repeat, set-aside, attached, type conflict, style not exact, changed,
   write-failed), the cell row of that judgement.
   `pass.style-not-exact` covers both the plain-type checks' and the style trial's `style-not-exact` (passes 11 and
   12): they leave identical items, in shared files that may not change, so no mark on the item tells them apart.
   `pass.type-conflict` is the plain-type checks' `TypeConflict`.
   **One function maps an item to its decider id, in production code**, and it is the only place the pass ids are
   chosen. A reason alone does not decide it: `not-storable` is the table's or the set-aside's (`SetAsideOn`), and
   `elsewhere` is the elsewhere scan's or the held repeat's (`HeldRepeat`). `pass.changed` and `pass.write-failed` exist
   only after the write (`ExtractCommand.cs:290-291`, which may not change), so they are applied where the item is
   rendered (`WhyLines`, `WhyJson`, `WhyOf`), through the same function.
3. **Names only, never a value.** Ids and fact names are fixed strings, generated parts as `(K)` and `"row": "none"`
   are today: a stored value that happens to equal a word of an id (`keep`, `count`) is not redacted inside the id.
4. **JSON** (`--json -v`): the `why` object gains exactly three fields: `cellRow` (string, absent with no cell),
   `decidedBy` (string, always present) and `facts` (array of the scalar facts and run facts that held; absent unless
   the decider is an override row other than `override.nothing`, or `cellRow` is present). A fact's name is its enum
   member's name in lower case with hyphens between words (`hits-exactly-k`, `row-is-none`, `chosen-suggestion`), in
   the enum's order, scalar facts first. Today's fields keep their names and meaning; `row` stays the
   exclusion row.
5. **Text** (`-v`): the `why:` line, the `why, line <n>:` line and the silenced line gain a suffix on the same line:
   `; rows: <cellRow> > <decidedBy>`, or `; rows: <decidedBy>` with no cell. No new line (property 7 strips `why`
   lines; a new line would break it, `Properties.cs:428-430`).
6. **The row named is the row that decided.** `Explain` gets the rows by looking up again with the item's run facts
   (the lookup is pure), not by a second copy of the logic. A property checks, on every generated run with `-v`:
   - for an item whose decider is an override row: that row's output over the named facts, unwrapped as `Explain`
     unwraps (`ExtractScan.cs:502-526`: a Setting's `StoredOutcome`), equals the judgement `Explain` explains;
   - for any other item (a pass, a key, a comment; an attached item is `pass.attached`): the id equals what the
     test's own table expects for that kind of item. The test's table is written by hand, pins one expected id per
     kind, and is total: it fails for an `ItemReasons` constant, a basis or an item source it has no row for.
7. **The display files** this brief may change under the default-deny rule (`FROZEN.md`, point 3):
   `TswapCore/Extract/Explanation.cs`, `TswapCli/CliJson.cs`, `TswapCli/ExtractReportTemplates.cs`, and in
   `TswapCli/Commands/ExtractCommand.cs` only `WhyLines`, `WhyJson`, `WhyOf` and the silenced lines (`:541`, `:559-560`,
   `:576-577`, `:610-640`, `:782-787`). Nothing else in `ExtractCommand.cs`. The suffix belongs inside
   `Explanation.Text()`: a template hole holds one component.
8. **Without `-v`, output is byte-identical**, text and JSON.

Tests: `ExplainTests`' goldens (its comment and key rows at `:231-235` too) and `ShortRepeatTests.cs:73` change for the
suffix and the new fields; list every edited assertion in the commit. Each is the same line or object plus the new part: nothing else in an assertion changes.
Add rows for: a first judgement kept (`override.keep`), a Setting, each silencer, a revived setting, a chosen value, a
chosen suggestion, an env-name hold, a key item, a comment item, and one item for each pass id a dry run can reach
(`pass.type-conflict` and `pass.style-not-exact` among them: `ExtractFields.Plan` runs in dry runs,
`ExtractScan.cs:406`); `pass.attached`,
`pass.changed` and `pass.write-failed` need a real run on the test vault fixture.

Break-it-once: make `Explain` name `override.keep` for every item: the property fails. Swap two pass ids in the
production function: the test's table disagrees and fails.

## Item 3: the design doc

`docs/design/2026-12-171-bootstrap-design.md`, under `## Detection` (line 454), gains one section holding: the cell
table (36 rows), the override table in order, the scalar facts, the run facts, and the pass ids with one line each on
why the pass is outside the table. Same ids and order as the code. Fixed columns, so that a test parses the section
and compares it with `DecisionTable` and the decider function: cells `id | row | hit | cell | source`; override rows
`id | facts read | output | source`; facts `name | meaning`; passes and the two `judge.*` ids `id | why it is outside
the table`. The doc is written by hand, not generated; the test compares ids, order, and the cell, facts-read and
source columns with the code. Add an entry to `## Amendment history` (line 2565).

`docs/commands.md`: the `-v` section documents the suffix and the three JSON fields; the "What exclusions do" paragraph
points to the design-doc section.

Break-it-once: change one id in the doc: the doc test fails. Remove one row from the doc: it fails.

## Proof

- B6a's differential, frozen against live, passes on both corpora at the default size and at `TSWAP_GEN_RUNS=100000`.
- B6a's properties and metamorphic checks pass with the same decided exceptions and `Undecided` entries; their printed
  counts are identical before and after; quote both.
- A new property violation at 100k: run the same seed at this brief's base. If it shows there too, add it to
  `Undecided` by B6a's rule and report it; if only the end shows it, it is a bug in B6b-3.
- Every existing test passes. **No existing assertion edited**, except: the five named under item 1, decision 4;
  the extension of B6b-2's exhaustiveness and decision-row tests (item 1; `DecisionTableTests.cs:253`'s count,
  `DecisionRowTests.cs:74-81`), with the comments that quote the old counts (`DecisionTable.cs:93-95`,
  `DecisionTableTests.cs:72-73`);
  the `-v` goldens (item 2); a `Detection.cs` or `ExtractScan.cs` line number quoted in an assertion's message text or
  in `FROZEN.md`. List each in the report.

## Constraints

- AGENTS.md. Tests first, one commit per item, UK spelling. No hardware suites, `ykman`, `sudo` or real vaults.
- **State lives in temporary folders:** every run, tests and manual checks alike, uses the test fixtures' vaults
  (`HOME` and the vault folder set by the fixture). Never the real `~/.config/tswap`.
- **The default-deny rule (`FROZEN.md`):** change only the eight frozen files outside their shared declarations, new
  files, `DecisionTable.cs`, and the display files of item 2. Record both additions in `FROZEN.md`'s default-deny
  section (`DecisionTable.cs`: the frozen copy doesn't call it; the display files by name). Tests, `FROZEN.md` and the
  two docs may change as this brief says. Quote `git diff --name-only 78f62ef7...HEAD` in the report.
- **No outcome change.** Any difference between frozen and live on any input is a bug in B6b-3.
- **No new rule, word or silencer**; no word list's contents change. `EmbeddedConfig.ValueCounts`
  (`EmbeddedConfig.cs:112-138`) keeps its own hand-written copy of four checks: don't route it through the facts (its
  set differs from the override table's); name it as a `quirk` in the design doc.
- Entry points keep their signatures and meaning: `Judge`, `HitsOf`, `CellOf`, `Chosen`, `JudgeKey`, `JudgeComments`,
  `EnvEntries.Judge`, `EnvEntries.CheckNames`, `EmbeddedConfig.Judge`, every predicate in `Exclusions` and
  `SettingShapes`.
- Never rebase. At the end, run the one full `./runtests.sh` and quote its summary line in an empty final commit.

## Report

The run facts and where each is established; the override table in its new order with sources and `quirk` notes; the
exhaustiveness count and each `quirk` row's count; the decider function's table of ids; every edited assertion; the before and after
property counts; the break-it-once results; timings (harness namespace at default size, the 100k differential).

## Acceptance (the orchestrator's)

- GLM and MiMo final reviews; sandboxed verify; CI green on all legs.
- On the router VM, B6b-3's binary against B6b-2's: without `-v`, the plain chart scan and both seeded scans give
  identical `items.jsonl`, `settings.jsonl` and per-file exit codes; with `-v`, identical once `cellRow`, `decidedBy`
  and `facts` are removed.
- The plain scan's items grouped by `decidedBy` and `cellRow`, with counts, posted on #580: B6c's input.

## Out of scope

- Any change to what is converted, suspicious, left in place, silent or suggested.
- Passes 7 to 15 as code: they are named in `-v`, not moved or rewritten.
- Keys' and comments' judgements; the keys' F re-judge.
- The detectors' internals (`KeyWords`, `ValueShapes`, `CapabilityUrls`).
- Lazy facts: the owner decided (2026-12-22) that facts stay computed up front.
- Deleting the frozen copy: B6c.
