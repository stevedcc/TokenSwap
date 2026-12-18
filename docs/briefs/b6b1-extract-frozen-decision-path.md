# Brief B6b-1: freeze extract's decision path as a test-only copy (#580)

Milestone 0.4.1. Branch `brief/b6b1`. Record the branch point's full SHA as the base (below). Citations are at 3d96b6a;
every file cited is unchanged at the branch point.

**Orchestrator, 2026-12-18, revised after GLM's and MiMo's reviews of the first draft.** A **lighter brief**: outcome,
decisions, constraints and acceptance. How to build it is yours; read the code. If something here is ambiguous, or the
code doesn't do what this brief says, stop and report.

## Where this sits

B6 re-expresses extract's detection as one decision table with no outcome change (#580). After two brief reviews it is
split:
- **B6b-1 (this brief): the frozen copy.** Today's decision path, copied into the test project and run beside the live
  one by B6a's differential harness. Production code unchanged.
- **B6b-2: classes and the per-scalar table**, judged frozen vs live.
- **B6b-3: the run-level passes as table re-lookups, `-v` naming the row, the design doc.**
- **B6c: the owner's rule decisions**, from B6a's `Undecided` list (#580) and per-row counts.

Why the copy goes first: it is made by copying the live files, and that is only a copy of today's decisions while the
live files still hold them. GLM's probe of this design (2026-12-18) compiled with mechanical edits only, and frozen vs
today matched on both default corpora.

## The boundary, at declaration level

**Frozen logic.** The eight files B6b-2/-3 will restructure: `TswapCore/Extract/Detection.cs`, `Exclusions.cs`,
`SettingShapes.cs`, `ExtractScan.cs`, `ExtractConversion.cs`, `EnvEntries.cs`, `ElsewhereScan.cs`, `EmbeddedConfig.cs`.
Everything in them that is not a shared declaration (below) is copied: methods, fields, and nested types of any visibility
(e.g. `SettingShapes.Settings`, `SettingShapes.Reviver`, `ExtractConversion.Resolved`, `FileScalars`).

**Shared declarations inside frozen files.** These are not copied; the copy binds to the live ones, because the harness
compares them and shared code consumes them:
- `Detection.cs:5-117`: every top-level declaration there, records, enums and constant classes (`Judgement`, `RuleHits`,
  `TableRow`, `TableCell`, `ItemAction`, `Silencers`, `ItemReasons`, `ScalarContext`, `CommentJudgement`, …);
- `ExtractScan.cs:5-197`: the top-level records (`ExtractRequest`, `ScannedFile`, `ItemSource`, `ExtractItem`,
  `ExtractNote`, `ExtractSuggestion`, `WouldAttach`, `ExtractScanResult`, …), and the nested `ExtractScan.JudgedFile`
  (`:217`) and `ExtractScan.ScalarJudgement` (`:716`);
- `SettingShapes.Target` and `SettingShapes.AttachVerdict` (`SettingShapes.cs:185,200`), which `AttachFields` consumes.
List every shared declaration, with its range, in `FROZEN.md`. If you find one this list misses, add it and say so in
the report.

**Shared surface.** Members of the frozen files that code outside them calls. Write the list in `FROZEN.md`, found
mechanically (every reference from a non-frozen production file into the eight). At least: `AttachFields.cs:44,50,65`
(`Target`, `AttachVerdict`, `AttachFieldName`); `TswapCli/AttachLocationRead.cs:126,185-196` (`Target`, `ScalarAt`,
`HoldsMarker`, `LocationVerdict`, `AttachTargets`); `TswapCli/ExtractReportTemplates.cs:99,227` (`NoTargetNote`,
`ConvertOption`); `TswapCli/Commands/ExtractCommand.cs:710,723,819` (`Detection.IsKubernetesDataPath`,
`EmbeddedConfig.Reason`); `ExtractScan.Run` itself (`ExtractCommand.cs:141,152`, `AttachLocationRead.cs:179`). Also list, separately, the existing tests that call frozen members (e.g. `DetectionTests`,
`ConvertTests`, `ElsewhereTests`, `EnvEntriesTests`), since they constrain renames in B6b-2/-3 too. B6b-2/-3 keep each one's signature and behaviour (they may move it, keeping its fully qualified
name, or forward it).

**Shared files.** Every other existing production file (`TswapCore/`, `TswapCli/`, workflows); tests and docs may change
as each brief says. Default-deny, so it can be checked with `git diff --name-only`: B6b-2/-3 may change
only (a) the eight frozen files outside the shared declarations, (b) new files, and (c) a set of display files for `-v`
that B6b-3's brief will name. Any other existing file stays unchanged unless its brief says otherwise. Moving a
declaration verbatim, keeping its fully qualified name, counts as unchanged. Write this rule in `FROZEN.md`.

**Shared declarations are checked too.** `--name-only` can't see an edit to a shared declaration inside a frozen file
(e.g. `Judgement`'s members, `Detection.cs:81,83`), and that edit would move both sides together. So a second test,
**`TheSharedDeclarations_AreUnchanged`**, reads each shared declaration's text at the base and asserts it is still
present verbatim somewhere under `TswapCore/`: a move passes, an edit fails. A later brief may change one, saying so.

This means the detectors and helpers (`KeyWords`, `CapabilityUrls`, `ValueShapes`, `ShortValues`, `PlainScalarTypes`,
`FieldSecretCheck`, `SecretMatcher`, `YamlTypes`, `KeyPathText`, `DetectionRules`, `Explanation`, `ScannedModel`,
`AttachEntry`, `ConvertRequest`), the plan and its style trial (`ExtractPlan`, `MarkerFill`, `JsonMarkerFill`), and the
harness's comparison (`Projection`'s format) are all shared. One consequence to record in `FROZEN.md`: sharing
`ExtractPlan` decides that the style trial stays a pass outside the table ((b) in B6b's terms) unless a later brief
freezes it first.

## Item 1: the copy

- One new namespace in the test project (e.g. `TswapTests.Extract.Harness.Frozen`), so type names compile beside the
  originals and calls between frozen files bind to the copies. Internals are visible to the tests
  (`TswapCore/TswapCore.csproj:18`).
- **Allowed edits to the copied text**, and nothing else:
  1. the namespace and `using` lines, including `using` aliases to shared nested types (e.g. `JudgedFile`,
     `ScalarJudgement`, `Target`, `AttachVerdict`);
  2. removal of the shared declarations listed above;
  3. qualifying a reference so it names the shared declaration (e.g. `global::TswapCore.Extract.ExtractScan.JudgedFile`);
  4. removal of members the copy doesn't use;
  5. the copy's test seams (`JudgedForTests`, `VaultForTests`, `MatchesForTests`, …): kept, removed, or replaced by a
     return value.
  No logic edit, however small.
- The copy hands the harness the live shared types, so `HarnessRunner`'s `PipelineOutcome` and `Projection` are
  unchanged. Comment-only edits to stale comments in the harness (`HarnessRunner.cs:10-11`, `DifferentialTests.cs:47`)
  are allowed.
- **`TswapTests/Extract/Harness/Frozen/FROZEN.md`**: the base (full SHA of the branch point), the frozen files, the shared
  declarations and surface, the default-deny rule, the allowed edits, the blind spots (item 2), the re-copy procedure
  (below), and how to run the fidelity check by hand. It is a markdown file under the docs guards: UK spelling, valid
  relative links.
- **Fidelity test, `TheFrozenCopy_DiffersFromItsBaseOnlyByTheAllowedEdits`.** For each frozen file, read the original at
  the base and check the copy is that original with only the allowed edits. Replaying the recorded edits on the base
  text and requiring equality is the strongest form; choose it if you can. Read originals with `git show <base>:<path>`
  (forward slashes; decode as UTF-8, since `SettingShapes.cs:416` has a non-ASCII character; normalise CRLF as
  `MarkdownLinks.ReadText` does). Find the repo with `MarkdownLinks.RepoRoot()`. `release.yml`'s test job stays at
  depth 1, so the test skips there with its reason; that's fine.
- **CI must run it.** Every checkout today is depth 1 (`.github/workflows/ci.yml:29`), so the base isn't there. Add
  `fetch-depth: 0` to the checkout of `ci.yml`'s test jobs (a workflow edit, not production code: it is allowed here and
  is the only one). The test skips, with its reason, only when the base commit is not in the clone (`git cat-file -e
  <base>`), never because git is missing, and never fetches. Your own run must pass, not skip, and so must CI's.

**Re-copy procedure** (write it in `FROZEN.md`). If an extract fix lands on main after B6b-1 and before B6b-2 changes the
live files, the differential will show it. Don't hand-edit the copy: re-copy mechanically from a commit where the eight
files hold the fix, in its own commit, with the base in `FROZEN.md` and the fidelity test updated. The re-copy must come before B6b-2's
first change to any of the eight files.

## Item 2: frozen against live

- A `FrozenPipeline : IDecisionPipeline` beside `TodayPipeline`.
- `DifferentialTests`: **`FrozenAgainstToday_ProjectsTheSameOnEveryRun`** replaces `TodayAgainstToday_…`, with the same
  corpus and budget. The two planted tests stay and still fail as before. Also run it on the off-Unix corpus
  (`Corpus(unix: false)`), in the same test or a second one; off Unix, where `Corpus()` already is that corpus, the second
pass may be skipped.
- B6a's 90-second budget for the default generated part still holds; report the new times.
- Run `TSWAP_GEN_RUNS=100000` for the `FrozenAgainstToday` tests (filter by method name) and report it. A difference is a
  fidelity bug in the copy: fix the copy, never the live code.
- **Blind spots.** List in `FROZEN.md` every part of the frozen code the differential can't see, each with the existing
  tests that cover it today, so B6b-2/-3's reviewers know where it is silent. At least:
  - real-run-only code: the settle block (`ExtractScan.cs:399-428`: `AttachTentatively`, `AttachFields.Plan`, revert),
    `AttachFields.Withdraw` (`:446`; `Attached` items never occur in a dry run) and the real-run refusal (`:226-227`);
  - attach entries and operator attach rules (the generator writes neither; `SimVault.cs:86` throws), so verdicts under
    an entry, `ExtractConversion.NamedVerdicts` and `SettingShapes.LocationVerdict` are not compared;
  - the `-v` explanation (`ExtractScan.cs:502-596`): the projection reads only a silenced value's hits, row and
    silencer, and strips `why`/`silenced`;
  - markers: the generator writes no `# tswap:`, so the `marker-text` reason (`Detection.cs:293-294`),
    `SettingShapes.Markers`/`MarkerOf`, the elsewhere scan's marker spans and the JSON-marker exclusion are not compared;
  - what the projection excludes or samples: names, IDs, `why`/`silenced` text, line order, `Records`/`Rewrites`/
    `Planned`/`Attached`, `Notes`/`WouldAttach` (every 10th run, `--json`), and `PipelineOutcome.Warnings` (never);
  - off-Unix: `--convert` by location is POSIX-only (#593), so Windows legs don't compare `AtLocation`, `IsEntry`,
    `ScalarAt`;
  - the copy's own seams at non-default values;
  - callers outside any pipeline (the shared surface);
  - shared files, by construction.

## Break-it-once

- Change one line of logic the default corpus reaches in the copy (e.g. one `CellOf` cell) → the fidelity test fails
  naming the file and line, and the differential fails with a shrunk run.
- Change one shared file's behaviour (throwaway, not committed; GLM's probe used `PlainScalarTypes.IsLeadingZeroInteger`)
  → the differential stays green. Record this in `FROZEN.md` as the reason for the default-deny rule.
- On a depth-1 clone, the fidelity test skips with its reason; with full history it runs. For this check you may make a
  local clone of your own clone into `/tmp` (`git clone --depth 1 file://<your clone> /tmp/…`); that is allowed here,
  and is the only fetch from something other than `origin`.
- Edit one shared declaration's member in place (throwaway) → `TheSharedDeclarations_AreUnchanged` fails naming it.
Revert each.

## Constraints

- AGENTS.md (UK spelling, lock files). Tests first, one commit per item. No hardware suites, `ykman`, `sudo` or real
  vaults.
- **No production change.** The one non-test edit allowed is `fetch-depth: 0` in `ci.yml` (item 1).
- No existing assertion edited. Replacing `TodayAgainstToday_…` is the one test change; say so in its commit.
- Never rebase. At the end, run the one full `./runtests.sh` (signals at their defaults, not under `nohup`) and quote its
  summary line in an empty final commit.
- **Report:** the copy's size per file; every allowed edit made, by kind and count; the shared declarations and surface
  found; the fidelity check's result; the differential's default and 100k times on both corpora; the blind-spot list.

## Acceptance (the orchestrator's)

- The full suite passes on all CI legs, with the fidelity test **run, not skipped**, on the Linux legs.
- `FrozenAgainstToday` passes at `TSWAP_GEN_RUNS=100000` on both corpora.

## Out of scope

- Any change to production code, to what extract does, or to B6a's properties, metamorphic checks, decided exceptions or
  `Undecided` list.
- Classes, the table, `-v`, docs: B6b-2 and B6b-3.
