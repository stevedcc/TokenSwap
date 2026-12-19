# Brief B6b-2: a value scalar's judgement as a cell table and an override table (#580)

Milestone 0.4.1. Branch `brief/b6b2`, from `develop` at e3e7e719 (SecretLocator stage A merged). Citations hold there; check each before
relying on it.

**Orchestrator, 2026-12-19.** A **lighter brief**: outcome, decisions, constraints and acceptance. How to build it is
yours; read the code. If something here is ambiguous, or the code doesn't do what this brief says, stop and report.

## Where this sits

The owner's plan for extract's detection (#580):
- **B6a (merged, PR #583):** the harness: generator, differential behind `IDecisionPipeline`
  (`TswapTests/Extract/Harness/HarnessRunner.cs`), properties, metamorphic checks, `Undecided` quirks.
- **B6b-1 (merged, PR #617):** a frozen test-only copy of today's decision path (`TswapTests/Extract/Harness/Frozen/`,
  read its `FROZEN.md` first). The differential runs live against frozen on two corpora.
- **B6b-2 (this brief):** the per-scalar judgement re-expressed as facts, a cell table and an ordered override table of rows. **No outcome
  changes.** The run-level passes stay exactly as they are.
- **B6b-3:** the passes as table re-lookups, `-v` names the row, the design-doc section.
- **B6c:** the owner decides rows.

Why: `Detection.Judge` (`TswapCore/Extract/Detection.cs:125-162`) started as D6's table (`CellOf`, `:263-278`) and
gained overrides one brief at a time (B5b items 1, 2, 5; B5f C.2, D.1, D.3, E; B5g item 0). Their interactions are
decided by statement order, which no brief chose. After B6b-2 each outcome is decided by one named row.

## What exists today (the decision to re-express)

For a value scalar (`Judge`, `:125-162`; keys go to `JudgeKey`, comments to `JudgeComments`, both out of scope):
1. **Hits** (`HitsOf`, `:200`), plus F when the caller passes `f`. No hits: `Judgement.Nothing`.
2. **Exclusion row**: value exclusion, else operator key exclusion, else built-in key exclusion, else none (`:134-137`).
3. **Cell**: the highest `CellOf(row, hit)` over the hits (`:138-141`).
4. **Capability cause** (`:142-144`) and **action and reason** from the cell plus position, style, format, marker text,
   length and Kubernetes facts (`Outcome`, `:281-304`).
5. **Overrides, in statement order**, each only when the hits are exactly K:
   - Setting (B5b item 1, `:149-151`): row none, the action/reason is a setting outcome (`IsSettingOutcome`, `:194`), and
     `SettingShapes.IsSetting`. The result is `ItemAction.Setting` with hits None, and `StoredOutcome` = the judgement
     from step 4.
   - Reference (B5b item 2, B5f C.2, `:154-156`): `Exclusions.IsSecretReference` or `IsKeyInASecretName`. Silent, hits
     None, silencer `reference`. **Ignores the row.**
   - K-only silencers (B5b item 5, B5f D.1/D.3/E, B5g item 0; `KOnlySilencer`, `:166-173`): placeholder, configuration
     word, count, whole template action, duration, quoted boolean, the first that holds. **Ignore the row.**
6. Otherwise the judgement from step 4.

Probes from the B6b review (GLM, 2026-12-18), all to be preserved:

| Input | Today |
|---|---|
| `totp.secret_size: 32` | K, Converted (a PIN word on the path switches the Setting rule off, and count skips setting words) |
| `secret_size: 32` | Setting |
| `password_ttl: 30s` | Setting, stored outcome Converted (the Setting row wins before the duration silencer) |
| `password_delay: 30s` | silenced: duration |
| `password_type: none` | Setting (11 words are both configuration words and identifier shapes) |
| `db_password: none` | silenced: configuration-word |
| `password_key: false` | silenced: reference |
| `existing_password_token: none` | silenced: configuration-word |
| `password_enabled: true` | K, value exclusion, Silent |

## Item 1: facts and two tables

**Decisions (the owner's goals: every outcome explainable from one row; no outcome change):**

1. **Two lookups, both tables of data rows with ids.**
   - **The cell table** is D6's `CellOf` as data: one row per (exclusion row, single hit), for **every member** of
     `TableRow` and every single-flag member of `RuleHits` (`None` excluded, `Chosen` included). No wildcard rows: 4 × 9
     = 36 rows. `CellOf(row, hit)` stays, as a lookup into it, with the same signature; an input outside the 36 keeps
     returning `Silent` (today's `_ =>`, `:277`). When several hits reach the winning cell, the recorded cell row is the
     **first** to reach the maximum in hit order, as today's loop keeps it (`:139-141`).
   - **The override table** decides the final judgement from the classes below and the step-4 judgement: ordered rows,
     first match wins, ending in a fall-through row.
2. **`Outcome()` stays mechanics**, outside both tables, unchanged: it turns a cell into an action and reason. Its
   result enters the override table as one class (setting outcome or not), not as its inputs.
3. **Classes are computed once per scalar, before the override lookup, as facts, not one exclusive class.** A scalar may hold
   several facts at once (a value can be a configuration word and setting-shaped; `30s` is a duration and a number
   shape under a time-word key). The facts the override table reads:
   - hits are none (today's early return at `:132-133`: `Judgement.Nothing`, row none, before any exclusion row is
     computed);
   - hits are exactly K (a bool; the K-only condition every override shares);
   - the exclusion row is none (a bool: the only thing any override reads about the row, `:149`);
   - the step-4 outcome is a setting outcome;
   - is a setting (`SettingShapes.IsSetting` on the value, path and last key words);
   - is a Secret reference; is a key-in-a-Secret name;
   - placeholder; configuration word; count; whole template action; duration; quoted boolean.

   Computing every fact up front, or only the exclusion row lazily, are both fine: the predicates are pure.
   A fact about the value is false when the value is null (today's `s.Value is { }` gates at `:149`, `:154`, `:160`).
   Each fact is computed by today's predicate, unchanged (the predicates live in `Exclusions` and `SettingShapes`; call
   them, don't rewrite them). Represent the set as a closed type (an enum of facts, a flags enum or a record of bools:
   yours) so a test can enumerate it.
4. **Precedence is the row order, and it is today's statement order:** an explicit **nothing** row first (hits none:
   `Judgement.Nothing` exactly as today, with no exclusion row computed), then setting, then reference, then the six silencers in
   `KOnlySilencer`'s order, then an explicit **keep** row (no override applies: the step-4 judgement stands), then the
   **fall-through**, which must be unreachable. Each row's condition names every fact it needs explicitly, including
   "hits exactly K" and, for the setting row, "row is none". **Each row declares, as data, the set of facts its condition
   reads** as an explicit list (the keep row's too, never derived from the other rows), and a test ties the declaration
   to the condition (or the condition is built from the declared set), so "every fact is read by some row" can be checked. The keep row's condition is written from today's rules (hits
   present and not exactly K, or exactly K with no override's condition holding), not as "anything else". Nothing is decided by an
   early return outside the table.
5. **The setting row's stored outcome is the step-4 judgement, before any silencer** (as `:151` does today). So
   `password_ttl: 30s` stays a Setting whose stored outcome converts; B6b-3's demotion relies on this.
6. **Rows carry an id, a source and their output shape** (for example `Judgement.Nothing with { Silencer = duration }`),
   so the table is the one place an override's outcome is read from. Ids are stable lower-case names that #580 and B6c will cite (for example
   `cell.none.k`, `override.setting`, `override.silence.duration`). Each row's source names the brief and decision that
   made it (`T72b D6`, `B3a D4` for F in V's column, `B5b item 1`, ...). A row or condition no brief decided on purpose
   is marked `quirk` in its source, with a one-line note; when in doubt, mark it. Candidates: silencers and the reference
   row ignoring the exclusion row while the setting row requires none; the silencer order itself (B5g item 0 decided
   that the first one is *recorded*, not which comes first); the reference row before the silencers (`token_key: bearer`
   holds both and is recorded as `reference`); the systematic setting/configuration-word cases under PIN parents, where a
   PIN word switches the setting rule off; `totp.secret_size: 32`. The four `Chosen` cells describe nothing that happens
   (`Chosen()` forces Converted without the table, `:189-190`): their note says so.
7. **No new type named `TableRow`** (that name is D6's exclusion row). Put the tables in a new file
   (`TswapCore/Extract/DecisionTable.cs`, or your name). Word lists stay where they are, with the same contents, fed by
   the same rules file and `detection.json`.
8. **Entry points keep their signatures and meaning:** `Detection.Judge`, `HitsOf`, `CellOf`, `Chosen`, `JudgeKey`,
   `JudgeComments`, and every predicate in `Exclusions` and `SettingShapes`. Callers outside `Detection` (the passes in
   `ExtractScan`, `EmbeddedConfig`, `EnvEntries`, `ExtractConversion`, and the tests) keep calling them unchanged.
   `Chosen` (`:182`) stays as it is: it is a pass, B6b-3's.

**Naming the deciding rows.** The lookup also returns which rows decided (the cell-table rows that gave the winning cell,
and the override row). B6b-2 does not show them to users (B6b-3 does, in `-v`). It uses them in two places:
- **The differential's failure report** names, for each differing location, the live side's deciding rows. Carry them
  by a side channel (a test seam, like `ExtractScan.JudgedForTests`), on a line of its own, never in the compared
  projection or in the lines the failure report's own parser reads (`DifferentialTests.cs:95-104`: `judged ` lines, the
  regex, the `--- ` markers): the projection
  format is pinned (`MetamorphicTests.cs:341`) and parsed (`Undecided.cs:296-300`, `Metamorphic.cs:309,480-487`), and
  the frozen side has no rows.
- **A property:** on every generated run, for each value scalar's **first** recorded decision (`ExtractScan`'s F re-judge
  calls `Judge` again, `ExtractScan.cs:844`; that second record is B6b-3's), a checker that walks the rows **independently**
  (the first row whose declared condition matches the recorded facts) names the same row id and gives the same
  judgement. It must not reuse the production walk; it may evaluate each row's production condition over the recorded
  facts (that proves lookup = first match in table order and judgement = the row's output; the differential proves the
  conditions). Building the record on every `Judge` call is one allocation per scalar: make it lazy or only on when a
  test seam is set (say which in the report).

`Judgement` is a shared declaration (`FROZEN.md`): don't add the rows to it. A new record in a new file, returned by a
new internal method that `Judge` wraps, is the expected shape.

## Item 2: exhaustiveness

A test enumerates **every combination of every member** of the facts the override table reads (over-approximate: no
filtering by what the classifiers can return together; print the count, which you can check by hand from the fact
type) and asserts that each is decided by a row whose source names a
brief or by a `quirk` row, and **never by the fall-through**.

It also asserts:
- every member of every fact type is read by at least one row's condition (a new fact with no row fails);
- every cell-table entry exists exactly once for every (`TableRow`, single `RuleHits`) pair (a new hit or row with no
  entry fails);
- **the 36 values equal a golden** written from today's `CellOf` before the table exists, in a test-only commit first:
  12 of the 36 never decide a judgement on either default corpus (GLM's probe), so only this catches a transcription
  error there;
- the combinations each `quirk` row decides are counted, and the counts printed (the report quotes them).

Break-it-once, each reverted:
1. Change one **corpus-reachable** cell-table entry (the `Chosen` column is never looked up by `Judge`: its four values
   come from today's wildcards, so mark them `quirk`): the differential fails with a shrunk run naming the location and the cell row.
2. Swap the setting row and the configuration-word silencer row: the differential fails. The default corpus reaches
   this case (GLM's probe): expect the first failure at run 817, `systematic setting/setting-identifier/Single`, shrunk
   to `configMap: tokenType: 'bearer'` (live: no action, silencer configuration-word; frozen: Setting). **Don't change
   the generator**: a new run would shift every random run's seed.
3. Add a fact member that no row reads: exhaustiveness fails.
4. Route one combination to the fall-through (narrow the keep row): exhaustiveness fails.

## Proof

- B6a's differential, frozen against live, passes on both corpora at the default size and at `TSWAP_GEN_RUNS=100000`.
- B6a's properties and metamorphic checks pass with the same decided exceptions and `Undecided` entries. Their printed
  counts (`PropertyTests`' per-quirk tallies, `MetamorphicTests`' applied/paired and explained counts) are identical
  before and after; quote both.
- If a new property violation appears at 100k: run the same seed at this brief's base commit. If it shows there too, it
  is a pre-existing quirk: add it to `Undecided` by B6a's rule and report it; if only the end shows it, it is a bug in
  B6b-2.
- `FROZEN.md` cites live `Detection.cs` lines (`:215`): update the citation if `Judge`'s lines move (a citation, not a
  frozen file).
- Every existing test passes. **No existing assertion edited.** One exception: a `Detection.cs` line number quoted inside an assertion's
  message text (`MetamorphicTests.cs:326`, `Properties.cs:130`, ...) may be updated to the new line; nothing else in the
  assertion changes. List each in the report.

## Constraints

- AGENTS.md. Tests first, one commit per item, UK spelling. No hardware suites, `ykman`, `sudo` or real vaults.
- **The default-deny rule (`FROZEN.md`):** change only the eight frozen files outside their shared declarations, and new
  files. Expected: `Detection.cs` and new files only. Tests and `Frozen/FROZEN.md` may change as this brief says.
  `git diff --name-only e3e7e719...HEAD` in the report.
- **No outcome change.** Any difference between frozen and live on any input is a bug in B6b-2.
- **No new rule, word or silencer**, and no word list's contents change.
- Never rebase. At the end, run the one full `./runtests.sh` and quote its summary line in an empty final commit.
- SecretLocator stage A (#620, #621) is merged: the YAML/JSON readers and YAML typing now live in `SecretLocator/`
  (unchanged files, still `TswapCore` namespaces). `Detection.cs`, `Exclusions.cs` and `ExtractScan.cs` stay in
  `TswapCore/Extract/`. The decision table is tswap's policy and belongs in TswapCore, not SecretLocator.

## Report

The facts and how each is computed; both tables (ids, sources, `quirk` marks with notes); the exhaustiveness count, the
keep row's condition, and each `quirk` row's combination count; the before/after property counts; the
break-it-once results; timings (harness namespace at default size, the 100k differential).

## Acceptance (the orchestrator's)

- GLM and MiMo final reviews; sandboxed verify; CI green on all legs.
- On the router VM, B6b-2's binary against `develop`'s: the plain chart scan and both seeded scans give identical
  `items.jsonl`, `settings.jsonl` and per-file exit codes.

## Out of scope

- The run-level passes (F re-judge, setting demotion and revival, `Chosen`, the env-name check, held repeat, D3.2's
  set-aside, embedded configuration, the elsewhere scan, the style trial, `AttachTentatively`): B6b-3.
- `-v` output, `--json`'s `why`, and the design doc: B6b-3.
- Keys' and comments' judgements (`JudgeKey`, `JudgeComments`).
- The detectors' internals (`HitsOf`'s inputs: `KeyWords`, `ValueShapes`, `CapabilityUrls`): they produce hits.
- Any change to what is converted, suspicious, left in place, silent or suggested.
