# Brief B6b-1: freeze extract's decision path as a test-only copy (#580)

Milestone 0.4.1. Branch `brief/b6b1`, from `main` at 3d96b6a (B6a merged, PR #583) or later. Citations are at 3d96b6a.

**Orchestrator, 2026-12-18.** A **lighter brief**: outcome, decisions, constraints and acceptance. How to build it is
yours; read the code. If something here is ambiguous, or the code doesn't do what this brief says, stop and report.

## Where this sits

B6 re-expresses extract's detection as one decision table with no outcome change (#580). After two brief reviews (GLM,
MiMo, 2026-12-18) it is split:
- **B6b-1 (this brief): the frozen copy.** Today's decision path, copied into the test project, run beside the live
  one by B6a's differential harness. Production code unchanged.
- **B6b-2: classes and the per-scalar table**, judged frozen vs live.
- **B6b-3: the run-level passes as table re-lookups, `-v` naming the row, the design doc.**
- **B6c: the owner's rule decisions**, from B6a's `Undecided` list (#580) and per-row counts.

Why first and alone: the copy's fidelity can be checked by a plain textual diff against today's files only while the
live files are still today's. Once B6b-2 changes them, it can't.

## What is frozen, and what stays shared

**Frozen (copied):** the files B6b-2 and B6b-3 will restructure:
`TswapCore/Extract/Detection.cs`, `Exclusions.cs`, `SettingShapes.cs`, `ExtractScan.cs`, `ExtractConversion.cs`,
`EnvEntries.cs`, `ElsewhereScan.cs`, `EmbeddedConfig.cs`.

**Shared (not copied):** everything else the decision path uses, including the detectors and helpers that
`HarnessRunner.cs:13-18` lists as part of the path but that B6b-2/-3 will not change: `KeyWords`, `CapabilityUrls`,
`ValueShapes`, `ShortValues`, `PlainScalarTypes`, and the plan with its style trial (`ExtractPlan`, `MarkerFill`,
`JsonMarkerFill`, which `apply` and `check` also use). Plus the shared mechanics that list names (parsing, rules files,
naming, redaction, the vault's view, fields, rendering, writing) and every record and enum type the harness compares
(`ExtractScanResult`, `ExtractItem`, `Judgement`, `RuleHits`, `TableRow`, `ScannedScalar`, `KeyPath`, …).

Because a shared file is identical on both sides, the differential can't see a change to it. So: **B6b-2 and B6b-3 must
not change any shared file listed above.** Say in `FROZEN.md` (below) that a later change to one needs either a frozen
copy of it first or the owner's agreement.

If a frozen file can't be copied without also copying something on the shared list (or the reverse), stop and report
with the dependency.

## Item 1: the copy

- Copy the frozen files into the test project under one new namespace (MiMo's suggestion: e.g.
  `TswapTests.Extract.Harness.Frozen`), so the type names compile beside the originals without renaming and calls
  between frozen files bind to the copies. Internals are visible to the tests (`TswapCore.csproj:18`).
- The copy must hand the harness the **shared** types it compares (`ExtractScanResult`, the shared `Judgement`, and
  `ExtractScan.JudgedFile` or an equivalent the harness reads the same way), so `Projection` compares the two sides with no
  change to its format.
- Only these edits to the copied text are allowed: the namespace and `using` lines; references re-pointed from a
  frozen type to its copy or from a private nested type to a shared one; removal of members the copy doesn't need (test
  seams such as `ExtractScan.JudgedForTests` may be kept or replaced by a return value); and nothing else. **No logic
  edit**, however small.
- `TswapTests/Extract/Harness/Frozen/FROZEN.md`: the base commit the copy was taken from, the file list, the shared list
  and the rule above, the allowed-edits list, and the exact command that shows the copy's diff against the originals
  at that commit (e.g. a script that strips the allowed edits and diffs).
- A test, **`TheFrozenCopy_DiffersFromItsBaseOnlyByTheAllowedEdits`**, that reads each frozen file and its original
  as of the recorded base and asserts the difference is only allowed edits. It reads the originals from git (`git show
  <base>:<path>`) when git is available, and skips with a stated reason when it isn't (CI checkouts may be shallow:
  say which applies on CI, and fetch depth if needed).
- Today's test seams the frozen code relies on keep working on the live side: `SettingShapes.cs:19,22`,
  `ExtractPlan.cs:69-78`, `ElsewhereScan.cs:22`. If a frozen copy's own seam is needed by a harness test, say which.

## Item 2: frozen against live

- A `FrozenPipeline : IDecisionPipeline` beside `TodayPipeline`.
- `DifferentialTests`: **`FrozenAgainstToday_ProjectsTheSameOnEveryRun`** replaces `TodayAgainstToday_…` (same corpus,
  same budget). The planted pipelines' tests stay and still fail as before.
- B6a's 90-second budget for the default generated part still holds; report the new times.
- Run `TSWAP_GEN_RUNS=100000` for `DifferentialTests` once and report it. A difference is a fidelity bug in the copy:
  fix the copy, never the live code.
- **Blind spots.** The differential runs dry scans of generated runs, and the generator writes no attach entries
  (B6a brief; `SimVault.cs:86`), so `AttachTentatively` (`ExtractScan.cs:399-400`), verdicts under an existing entry,
  `ExtractConversion.NamedVerdicts` and `LocationVerdict` are not compared. List each blind spot in `FROZEN.md` with the
  existing tests that cover it today, so B6b-2/-3's reviewers know where the differential is silent.

## Break-it-once

- Change one line of logic in the frozen copy (e.g. one `CellOf` cell) → the fidelity test fails naming the file and
  line, and the differential fails with a shrunk run.
- Change one shared file's behaviour in a throwaway (not committed) edit → the differential stays green; record this in
  `FROZEN.md` as the reason for the shared-file rule.
Revert each.

## Constraints

- AGENTS.md (UK spelling, lock files). Tests first, one commit per item. No hardware suites, `ykman`, `sudo` or real
  vaults.
- **No production change at all.**
- No existing assertion edited. Replacing `TodayAgainstToday_…` is the one test change; say so in its commit.
- Never rebase. At the end, run the one full `./runtests.sh` (signals at their defaults, not under `nohup`) and quote its
  summary line in an empty final commit.
- **Report:** the copy's size per file; every allowed edit made, by kind; the fidelity check's command and result; the
  differential's default and 100k times; the blind-spot list.

## Acceptance (the orchestrator's)

- The full suite passes on all CI legs, the fidelity test included (or skipped with the stated reason where git history
  is unavailable).
- `FrozenAgainstToday` passes at `TSWAP_GEN_RUNS=100000`.

## Out of scope

- Any change to production code, to what extract does, or to B6a's properties, metamorphic checks, decided exceptions
  or `Undecided` list.
- Classes, the table, `-v`, docs: B6b-2 and B6b-3.
