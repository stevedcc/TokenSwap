# The frozen copy of extract's decision path

Brief B6b-1 (#580): today's decision path, copied into the test project so the differential harness can run it beside
the live one (`FrozenPipeline` against `TodayPipeline`, [DifferentialTests.cs](../DifferentialTests.cs)) while briefs
B6b-2 and B6b-3 restructure the live files. The copy is test code only; nothing in production calls it. The brief:
[docs/briefs/b6b1-extract-frozen-decision-path.md](../../../../docs/briefs/b6b1-extract-frozen-decision-path.md).
Brief B6c (#580), item 6, re-froze it at B6c's end, with the table B6b-2 made (`DecisionTable.cs`) as a ninth file, so
that stage B's briefs compare against the decided behaviour:
[docs/briefs/b6c-extract-owner-decisions.md](../../../../docs/briefs/b6c-extract-owner-decisions.md).

**Never edit the files in this folder by hand.** They are the live files at the base with a fixed list of mechanical
edits, and [FrozenCopyTests](../FrozenCopyTests.cs) proves it on every run that has the base commit.

## The base

`1059f4200c97ddfb34febe70d2e5aa043c648154` (brief B6d's item 1, which changed `ExtractScan.cs`: an embedded block's short inner value is a plain member;
`FrozenCopy.Base` in [FrozenCopy.cs](../FrozenCopy.cs)). Brief B6d's item 3 re-froze from it:
[docs/briefs/b6d-short-inner-values.md](../../../../docs/briefs/b6d-short-inner-values.md). Before it, B6c re-froze from
its final-review fix commit (`7aef586a3631e701d47c63c5c57371874d601ac7`), and B6c's item 6 first from its item 5
(`490cedb0ae895354a1ba3f971264cffc6a03766d`); B6b-1's copy was made from `e3b454c2b3e0503a6e07c7ef1d8f106d100d197b`,
the branch point of B6b-1.

## The frozen files

The eight files B6b-2 and B6b-3 restructured, and the table B6b-2 made from them (`DecisionTable.cs`: the decision path
runs through it, so a copy that called the live table couldn't see a change to a row), all in `TswapCore/Extract/` at
the base (stage B of the [SecretLocator plan](../../../../docs/design/2026-12-secretlocator-plan.md) has since moved
`Detection`, `Exclusions`, `EnvEntries`, `EmbeddedConfig` and `DecisionTable` to `SecretLocator/Extract/`), each copied here under the same name into the namespace `TswapTests.Extract.Harness.Frozen` (the links are
the copies):

| Copy | File at the base | Lines at the base | Lines in the copy |
|------|-----------|------------------:|------------------:|
| [Detection.cs](Detection.cs) | `TswapCore/Extract/Detection.cs` | 478 | 367 |
| [Exclusions.cs](Exclusions.cs) | `TswapCore/Extract/Exclusions.cs` | 329 | 331 |
| [SettingShapes.cs](SettingShapes.cs) | `TswapCore/Extract/SettingShapes.cs` | 675 | 658 |
| [ExtractScan.cs](ExtractScan.cs) | `TswapCore/Extract/ExtractScan.cs` | 1077 | 841 |
| [ExtractConversion.cs](ExtractConversion.cs) | `TswapCore/Extract/ExtractConversion.cs` | 233 | 236 |
| [EnvEntries.cs](EnvEntries.cs) | `TswapCore/Extract/EnvEntries.cs` | 130 | 132 |
| [ElsewhereScan.cs](ElsewhereScan.cs) | `TswapCore/Extract/ElsewhereScan.cs` | 242 | 245 |
| [EmbeddedConfig.cs](EmbeddedConfig.cs) | `TswapCore/Extract/EmbeddedConfig.cs` | 139 | 141 |
| [DecisionTable.cs](DecisionTable.cs) | `TswapCore/Extract/DecisionTable.cs` | 327 | 248 |

Everything in them that is not a shared declaration (below) is copied: methods, fields, and nested types of any
visibility (`SettingShapes.Settings`, `SettingShapes.Reviver`, `ExtractConversion.Resolved`, `ExtractConversion.FileScalars`,
`ExtractScan`'s private records, the table's `Cells` and `Overrides`, …). Calls between frozen files bind to the copies: a type of the copy's own namespace
wins over one its `using` lines import.

## Shared declarations

Declarations inside the frozen files that are not copied: the copy binds to the live ones, because the harness compares
them and shared code consumes them. Lines at the base, doc comment included (`FrozenCopy.Shared`):

| File | Declaration | Lines |
|------|-------------|------:|
| Detection.cs | `RuleHits` | 6-25 |
| Detection.cs | `TableRow` | 27-28 |
| Detection.cs | `TableCell` | 30-31 |
| Detection.cs | `ItemAction` | 33-39 |
| Detection.cs | `Silencers` | 41-51 |
| Detection.cs | `ItemReasons` | 53-72 |
| Detection.cs | `Judgement` | 74-100 |
| Detection.cs | `ScalarContext` | 102-106 |
| Detection.cs | `CommentJudgement` | 108-118 |
| ExtractScan.cs | `ExtractRequest` | 5-40 |
| ExtractScan.cs | `ScannedFile` | 42-51 |
| ExtractScan.cs | `ItemSource` | 53-54 |
| ExtractScan.cs | `ExtractItem` | 56-130 |
| ExtractScan.cs | `ProvisionalItem` | 132-136 |
| ExtractScan.cs | `ExtractNote` | 138-155 |
| ExtractScan.cs | `ExtractSuggestion` | 157-168 |
| ExtractScan.cs | `WouldAttach` | 170-174 |
| ExtractScan.cs | `ExtractScanResult` | 176-197 |
| ExtractScan.cs | `ExtractScan.JudgedFile` (nested) | 216-221 |
| ExtractScan.cs | `ExtractScan.ScalarJudgement` (nested) | 730-768 |
| SettingShapes.cs | `SettingShapes.Target` (nested) | 184-194 |
| SettingShapes.cs | `SettingShapes.AttachVerdict` (nested) | 196-204 |
| DecisionTable.cs | `ScalarFacts` | 3-38 |
| DecisionTable.cs | `RunFacts` | 40-58 |
| DecisionTable.cs | `ScalarDecision` | 60-70 |
| DecisionTable.cs | `DecisionTable.CellRow` (nested) | 81-82 |
| DecisionTable.cs | `DecisionTable.OverrideRow` (nested) | 84-93 |

**The list is pinned.** `FrozenCopy.Shared` is the one source of both fidelity tests, so a range widened or narrowed
there could pass them silently (two adjacent ranges widened into each other remove the same lines). So
`FrozenCopyTests.TheSharedList_IsTheTwentySeven_AndFrozenMdsTable` requires exactly these 27 names, in this order
(a fixed list in the test), and this table's files, names and lines to equal `FrozenCopy.Shared` (it reads the table);
and `EachSharedRange_IsExactlyItsDeclaration_AtTheBase` requires each range at the base to be one declaration: a doc
comment first after a blank line, a blank line after it, and one declaration line, of its name (a `class`, `record`,
`enum` or `record struct`).

The first 22 are exactly B6b-1's brief's list (`Detection.cs:5-117` and `ExtractScan.cs:5-197` at B6b-1's base, split
into their declarations). B6c's re-freeze added five from `DecisionTable.cs`, because shared code consumes them and the
harness compares them:

- `ScalarFacts` and `RunFacts`: `Deciders.FactNames` (`TswapCore/Extract/Deciders.cs:106-108`, shared) names them for
  `-v`, and `ScalarDecision` and `DecisionTable.OverrideRow` hold them;
- `ScalarDecision`: what `Detection.Decide` returns and `Deciders.Named` (`Deciders.cs:75,83,86`) reads, so the copy's
  decisions must be the live type to reach the shared deciders; the harness's tests (`DecisionTableTests`,
  `DeciderPropertyTests`, `CountUnderPinWordTests`) read it from the live side;
- `DecisionTable.CellRow` and `DecisionTable.OverrideRow`: the types of `ScalarDecision`'s `Cell` and `Override`, so they
  follow it; `DecisionRowTests`, `DesignDocTableTests` and `DifferentialTests` name them.

The table's data (`Cells`, `Overrides`, `Override`, `CellRowOf`) and its seam (`DecidedForTests`) are copied, not shared:
a change to a row must move the live side alone. No further one was found: no other nested type of the frozen files is
named by a non-frozen production file or by the harness's pipeline seam.

**They are checked too.** `--name-only` can't see an edit to a shared declaration inside a frozen file, and such an edit
would move both sides together. `FrozenCopyTests.TheSharedDeclarations_AreUnchanged` reads each one's text at the base
and asserts it is still present verbatim in a file of the product (`ProductSource.Folders`; stage B moved some to
`SecretLocator/`): a move passes, an edit fails naming it. A later
brief may change one, saying so (and updating `FrozenCopy.Shared` with the new base).

## The shared surface

Members of the frozen files that non-frozen production code calls, found mechanically (every reference from a
production file outside the nine into them: `grep -rnE '\b(Detection|Exclusions|SettingShapes|ExtractScan|ExtractConversion|EnvEntries|ElsewhereScan|EmbeddedConfig|DecisionTable|ScalarFacts|RunFacts|ScalarDecision)\b' SecretLocator TswapCore TswapCli .github`,
doc comments and unrelated words (`Deciders.EmbeddedConfig`, `Explanation.Bases.EmbeddedConfig`) left out):

| Member | Called from (lines at the base) |
|--------|-------------------------------|
| `ExtractScan.Run` | `TswapCli/Commands/ExtractCommand.cs:141,152`, `TswapCli/AttachLocationRead.cs:179` |
| `SettingShapes.Target` (shared declaration) | `TswapCore/Extract/AttachFields.cs:44`, `TswapCli/AttachLocationRead.cs:126` |
| `SettingShapes.AttachVerdict` (shared declaration) | `TswapCore/Extract/AttachFields.cs:50` |
| `SettingShapes.AttachFieldName` | `TswapCore/Extract/AttachFields.cs:65` |
| `SettingShapes.ScalarAt(ScannedFile, …)` | `TswapCli/AttachLocationRead.cs:185` |
| `SettingShapes.HoldsMarker(ScannedFile, …)` | `TswapCli/AttachLocationRead.cs:187` |
| `SettingShapes.LocationVerdict` | `TswapCli/AttachLocationRead.cs:190` |
| `SettingShapes.AttachTargets` | `TswapCli/AttachLocationRead.cs:196` |
| `SettingShapes.NoTargetNote` | `TswapCli/ExtractReportTemplates.cs:99` |
| `SettingShapes.ConvertOption` | `TswapCli/ExtractReportTemplates.cs:227` |
| `Detection.IsKubernetesDataPath` | `TswapCli/Commands/ExtractCommand.cs:713` |
| `EmbeddedConfig.Reason` | `TswapCli/Commands/ExtractCommand.cs:726,822`, `TswapCore/Extract/Deciders.cs:63` |
| `ScalarDecision` (shared declaration) | `TswapCore/Extract/Deciders.cs:75,83,86` |
| `ScalarFacts`, `RunFacts` (shared declarations) | `TswapCore/Extract/Deciders.cs:106-108` |

No workflow names them; no production file has a `using static` of one. B6b-2 and B6b-3 kept each one's signature and
behaviour (moving one, keeping its fully qualified name, or forwarding it, was allowed); a stage B brief that changes one
says so.

**Tests that call frozen members** (outside this folder; they constrain renames too):

| Member | Tests |
|--------|-------|
| `Detection.Judge` | `DetectionTests`, `EnvEntriesTests` |
| `Detection.JudgeKey`, `Detection.SecretDocuments` | `DetectionTests` |
| `Detection.JudgeComment` | `DetectionTests`, `CapabilityUrlTests`, `KubeconfigKeyTests` |
| `Detection.HitsOf`, `Detection.CellOf` | the harness's `Properties`, `DecisionTableTests` (`CellOf`) |
| `Detection.Decide` | `DecisionTableTests`, `DeciderPropertyTests`, `CountUnderPinWordTests` |
| `Detection.Chosen` | `DecisionTableTests` |
| `DecisionTable.Cells`, `DecisionTable.Overrides` | `DecisionTableTests`, `DecisionRowTests`, `DesignDocTableTests`, `DifferentialTests`; `DeciderPropertyTests` (`Overrides`) |
| `DecisionTable.Override` | `DecisionTableTests` |
| `DecisionTable.DecidedForTests` | `DecisionRowTests`, the harness's `Projection` (`Differential.Located`) |
| `Exclusions.IsReferenceShaped` | `ReferenceTests` |
| `Exclusions.IsCount` | the harness's `Metamorphic`, `MetamorphicTests` |
| `TswapMarkers.MarkerText` (`Exclusions.MarkerText` in the copy) | the harness's `Metamorphic` |
| `Exclusions.IsValueExclusion` | the harness's `Properties` |
| `SettingShapes.AttachFieldName`, `SettingShapes.RedactedSegmentCauseForTests` | `SettingShapesTests` |
| `SettingShapes.Verdicts`, `SettingShapes.AttachVerdict` | `AttachFieldsTests` |
| `SettingShapes.LocationVerdict`, `SettingShapes.ConvertOption` | `ConvertTests` |
| `SettingShapes.NeverSuggest` | `ExtractRealRunInvariantTests`, `ExtractJsonRealRunInvariantTests`, the harness's `OwnerDecided` |
| `SettingShapes.ScalarAt` | `EnvEntriesTests` |
| `SettingShapes.NoTargetNote` | the harness's `Metamorphic`, `MetamorphicTests` |
| `SettingShapes.DemoteForTests` | `SettingNotStoredTests` |
| `ExtractScan.Run` | `AttachFieldsTests`, `ElsewhereCascadeTests`, the harness's `TodayPipeline` |
| `ExtractScan.AttachTentatively` | `AttachFieldsTests` |
| `ExtractScan.StoredValueOf` | the harness's `Properties` |
| `ExtractScan.VaultForTests` | `AttachMacTests`, `AttachRunTests`, `ExtractRealRunInvariantTests`, `ExtractJsonRealRunInvariantTests`, the harness's `HarnessMachine` |
| `ExtractScan.JudgedForTests`, `ExtractScan.JudgedFile` | the harness's `TodayPipeline` |
| `ExtractScan.ScalarJudgement` | `ConvertTests`, the harness's `Properties`, `DifferentialTests` |
| `ExtractConversion.Resolve`, `ExtractConversion.FileScalars`, `ExtractConversion.IsNotASettingKey` | `ConvertTests` |
| `EnvEntries.Judge` | `EnvEntriesTests` |
| `ExtractScan.CheckEnvNames` (`EnvEntries.CheckNames` in the copy) | the harness's `Properties` |
| `ElsewhereScan.MatchesForTests` | `ElsewhereTests` |
| `ElsewhereScan.SecretLikeNames` | the harness's `OwnerDecided` |
| `EmbeddedConfig.Judge` | `EmbeddedConfigTests` |
| `EmbeddedConfig.Reason` | `EmbeddedConfigTests`, the harness's `Coverage` |

The harness's `OwnerDecided` (B6c's item 5 renamed `Undecided`) and `MetamorphicTests` also name
`ExtractScan.IsHeldRepeat`, `ExtractScan.DemoteSettings` and `ExtractScan.RuleF` in text (a reason or a comment), with
line numbers of the commit each text was written at.

## The default-deny rule

Every existing production file outside the nine (`SecretLocator/`, `TswapCore/`, `TswapCli/`, the workflows) is shared: the copy calls
the live one, so a change there moves both sides of the differential together, and it can't see the change. So, from
B6c's re-freeze on:

1. the nine frozen files, outside their shared declarations, change only as a stage B brief says;
2. new files may be added;
3. every other existing production file stays unchanged unless its brief says otherwise, as before.

Tests and docs may change as each brief says. B6b-2 and B6b-3's allowances (the table file, and the display files for
`-v`) were theirs and ended with them: the table is now a frozen file, and the display files are shared like every other
file outside the nine. Moving a declaration verbatim, keeping its fully qualified name, counts as unchanged. This can be
checked with `git diff --name-only <base>...HEAD`, and the shared declarations inside the frozen files with
`TheSharedDeclarations_AreUnchanged`.

**The style trial is shared.** The plan's style trial (`ExtractPlan` over `MarkerFill.FillInserted` and
`JsonMarkerFill.FillInserted`; `TswapCore/Extract/ExtractPlan.cs`, `TswapCore/Markers/MarkerFill.cs`,
`TswapCore/Markers/JsonMarkerFill.cs`) is shared code: both sides call the live one, so the differential cannot see a
change to it. That decides it for B6b-2 and B6b-3: the style trial stays a pass outside the table ((b) in B6b's terms)
unless a later brief freezes it first.

## The allowed edits

The copy is each live file at the base with these edits only, and no logic edit, however small:

1. the namespace line and inserted `using` lines (a TswapCore namespace, or an alias of a shared nested declaration
   under its own name);
2. the removal of the shared declarations, each with the one blank line after it;
3. qualifying a reference so it names a shared nested declaration (`global::TswapCore.Extract.ExtractScan.ScalarJudgement`);
4. the removal of members the copy doesn't use;
5. the copy's test seams (`JudgedForTests`, `VaultForTests`, `MatchesForTests`, `DemoteForTests`,
   `RedactedSegmentCauseForTests`): kept, removed, or replaced by a return value.

Made, by kind (`FrozenCopy.Files`):

| Kind | Count | Where |
|------|------:|-------|
| 1. namespace line | 9 | every file |
| 1. `using TswapCore.Extract;` | 9 | every file |
| 1. `using TswapCore;` | 5 | Detection, SettingShapes, ExtractScan, ExtractConversion, ElsewhereScan |
| 1. alias of a shared nested declaration | 6 | `Target`, `AttachVerdict` (SettingShapes); `JudgedFile`, `ScalarJudgement` (ExtractScan); `CellRow`, `OverrideRow` (DecisionTable) |
| 2. shared declaration removed | 27 | Detection 9, ExtractScan 11, SettingShapes 2, DecisionTable 5 |
| 3. line qualified | 15 | ExtractConversion 8 (7 `ExtractScan.ScalarJudgement`, 1 `SettingShapes.AttachVerdict`), Detection 4 (1 `DecisionTable.CellRow`, 3 `ExtractScan.ScalarJudgement`), ExtractScan 2 (`SettingShapes.AttachVerdict`, 3 references), EnvEntries 1 |
| 4. unused member removed | 0 | |
| 5. seam changed | 0 | every seam kept, at its default |

The replay has no operation for kinds 4 and 5, since none was made (B6c's re-freeze needed no new one either): a
re-copy that needs one adds the operation to `FrozenCopy.Replay` and says so. The usings go after the namespace line, so they are searched before the enclosing
`TswapTests` namespaces.

## Why default-deny: a shared file's change is invisible

Brief B6b-1's break-it-once, recorded here as the reason for the rule above: `PlainScalarTypes.IsLeadingZeroInteger`
(a shared file) made to return false, a throwaway edit, changes what extract does (no `ambiguous-number` reason any
more), yet `FrozenAgainstToday_ProjectsTheSameOnEveryRun` and its off-Unix twin stayed green (2410 runs each), because
the copy calls the same live helper. Only `git diff --name-only` sees such a change. By contrast, one `CellOf` cell
changed in the copy failed the differential with a shrunk run (`systematic quantity/entropy/Plain`, one file, one
scalar, no vault, no choice: suspicious on one side, converted on the other) and failed the fidelity test naming
`Frozen/Detection.cs:164` (B6b-1's copy).

B6c's re-freeze, the same check on the table: the copy's `cell.none.entropy` changed from suspicious to converted
failed both differentials with a shrunk run (`systematic quantity/entropy/Plain`, seed 1000675: one file,
`db: <an entropy value>`, no vault, no choice: suspicious today, converted in the copy; today's deciding rows
`cell.none.entropy override.keep`) and failed the fidelity test naming `Frozen/DecisionTable.cs:72` (the copy from the final base; 75 in item 6's).

## Blind spots

What the differential (`FrozenAgainstToday`) can't see, with the existing tests that cover it today (lines at the base).
Reviewers of a change there (B6b-2 and B6b-3's, and stage B's) should read it against these tests, not against the
differential.

| Blind spot | Why the differential is silent | Covered today by |
|------------|--------------------------------|------------------|
| The real run's settle block (`ExtractScan.cs:400-429`: `AttachTentatively`, `AttachFields.Plan`, the revert) | the harness scans dry runs only | `AttachRunTests` (`Attaches`, `ValueChanged`, `OtherVaultKey`, `NeverSuggest_BlocksEvenWithTheRightMac`), `AttachFieldsTests`, `AttachMacTests`, `ExtractRealRunTests`, `ExtractRealRunInvariantTests`, `ExtractJsonRealRunInvariantTests` |
| `AttachFields.Withdraw` (`:447`) | `Attached` items never occur in a dry run | `AttachRunTests.ElsewhereInAttachedSpan_Drops`, `AttachRunTests.AWeakPlannedValue_InAttachedSpan_StillDrops` |
| The real-run refusal without a vault (`:226-227`) | dry runs only | none found by name: the command always passes the vault |
| Attach entries and operator attach rules: verdicts under an entry, `ExtractConversion.NamedVerdicts`, `SettingShapes.LocationVerdict` | the generator writes no attach entry (`SimVault.cs:86` throws) | `ConvertTests` (`AnAttachEntry_AtAConvertedSuggestion_ConvertOption`, `AnExcludedShapeUnderAnEntry_IsConverted_TheEntrysNoteStays`, `ANonSuggestionUnderAnEntry_ConvertedByLocation_KeepsTodaysNote`, `AMarkerTextValue_NamedUnderAnotherVerdict_KeepsTheNote_NoField`), `AttachLocationReadTests`, `AttachReportTests`, `AttachPolicyTests` |
| The `-v` explanation (`ExtractScan.cs:503-611`), with the rows it names (`Deciders`, the rows' ids and sources) | the projection reads only a silenced value's hits, row and silencer, and strips `why` and `silenced` | `ExplainTests`, `DeciderPropertyTests`, `DecisionRowTests`, the `-v` goldens |
| Markers: the `marker-text` reason (`Detection.cs:298-299`), `SettingShapes.Markers` and `MarkerOf`, the elsewhere scan's marker spans, the JSON-marker exclusion | the generator writes no `# tswap:` | `DetectionTests.MarkerStrings_AreDetected_WhereNotJsonMarkers`, `DetectionTests.Outcomes_InD6sOrder`, `SettingShapesTests.Targets`, `SettingShapesTests.TheStem_PicksItsTargets`, `ElsewhereTests.MarkerSpanSkipped`, `ElsewhereJsonTests.MarkerSpanSkipped`, `ElsewhereJsonTests.MarkerSpanSkipped_OnlyJsonWord`, `ExtractJsonPlanTests` (`ExistingMarkerUntouched`, `MalformedExistingMarker`, `StrayMarkerText`), `RuleFTests`, `SettingNotStoredTests` |
| What the projection excludes or samples: names, IDs, `why` and `silenced` text, line order, `Records`, `Rewrites`, `Planned`, `Attached`; `Notes` and `WouldAttach` only through `--json` on every 10th run; `PipelineOutcome.Warnings` never | the projection's format ([Projection.cs](../Projection.cs)) | `ExtractNamingTests`, `ExtractPlanTests`, `ExtractJsonPlanTests`, `ExtractCommandTests`, `AttachReportTests`, `ExplainTests`, `DetectionRulesFileTests` (warnings) |
| Off Unix: `--convert` by location is POSIX-only (#593), so Windows legs don't compare `AtLocation`, `IsEntry`, `ScalarAt` | the off-Unix corpus has no full location | the Unix legs (the off-Unix corpus is also run there); `ConvertTests`' `[UnixTheory]` location cases (`AFullLocation_*`) |
| The copy's own seams at non-default values (`DemoteForTests`, `RedactedSegmentCauseForTests`, `MatchesForTests`, `VaultForTests`, `DecidedForTests`) | the harness sets none; a test setting the live seam doesn't reach the copy (the differential's failure report names the live side's deciding rows only) | `SettingNotStoredTests.Elsewhere_BeatsSetting`, `SettingShapesTests.TheFieldGate_EvenWithTheRedactedSegmentCauseOff`, `ElsewhereTests.NoCopyEqualToSource`, `AttachMacTests`, `AttachRunTests` |
| Callers outside any pipeline (the shared surface above) | they call the live members directly | `AttachLocationReadTests`, `ExtractCommandTests`, `AttachFieldsTests`, `ConvertTests`, the rule-add tests (`AttachRuleAddTests`) |
| Shared files | by construction: both sides call them | their own tests; the default-deny rule |

## The fidelity check

`FrozenCopyTests.TheFrozenCopy_DiffersFromItsBaseOnlyByTheAllowedEdits` reads each frozen file at the base
(`git show <base>:TswapCore/Extract/<file>`, UTF-8, CRLF normalised), replays the recorded edits
(`FrozenCopy.Replay`, which refuses an edit outside the allowed kinds) and requires the copy to equal the result; the
folder may hold nothing but the nine copies and this file. A failure names the copy's file and line. Both tests skip,
with the reason, only when the base commit is not in the clone (`git cat-file -e <base>^{commit}`), never because git
is missing, and never fetch: release.yml's test job is a depth-1 checkout and skips them; ci.yml's test job checks out
the full history (`fetch-depth: 0`), so CI runs them.

By hand, from the repository root:

```bash
TSWAP_TEST_KEY=$(openssl rand -hex 32) dotnet test TswapTests/TswapTests.csproj --filter "FullyQualifiedName~FrozenCopyTests"
# or one file's edits, as a diff:
git show 1059f4200c97ddfb34febe70d2e5aa043c648154:TswapCore/Extract/ExtractScan.cs | diff - TswapTests/Extract/Harness/Frozen/ExtractScan.cs
```

## The re-copy procedure

If an extract fix lands after the base and before the next brief changes the live files, the differential shows it
(the live side has the fix, the copy hasn't). Don't hand-edit the copy (B6c's item 6 re-froze this way):

1. In its own commit, before the next brief's first change to any of the nine files, take a commit where the nine files
   hold the fix and nothing of that brief (normally the merge of the fix on the target branch).
2. Copy the nine files from it again (`git show <commit>:TswapCore/Extract/<file>`) and make the same kinds of edits.
3. Set `FrozenCopy.Base` and this file's base to that commit's full SHA, and update `FrozenCopy.Shared` (the lines
   move) and `FrozenCopy.Files` (the qualified lines move; new references may need one).
4. Run `FrozenCopyTests` and the differential (`FrozenAgainstToday`); both pass.
