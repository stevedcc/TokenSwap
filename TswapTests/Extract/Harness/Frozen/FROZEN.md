# The frozen copy of extract's decision path

Brief B6b-1 (#580): today's decision path, copied into the test project so the differential harness can run it beside
the live one (`FrozenPipeline` against `TodayPipeline`, [DifferentialTests.cs](../DifferentialTests.cs)) while briefs
B6b-2 and B6b-3 restructure the live files. The copy is test code only; nothing in production calls it. The brief:
[docs/briefs/b6b1-extract-frozen-decision-path.md](../../../../docs/briefs/b6b1-extract-frozen-decision-path.md).

**Never edit the files in this folder by hand.** They are the live files at the base with a fixed list of mechanical
edits, and [FrozenCopyTests](../FrozenCopyTests.cs) proves it on every run that has the base commit.

## The base

`e3b454c2b3e0503a6e07c7ef1d8f106d100d197b` (the branch point of B6b-1; `FrozenCopy.Base` in
[FrozenCopy.cs](../FrozenCopy.cs)).

## The frozen files

The eight files B6b-2 and B6b-3 restructure, all in `TswapCore/Extract/` (the live path), each copied here under the
same name into the namespace `TswapTests.Extract.Harness.Frozen` (the links are the copies):

| Copy | Live file | Lines at the base | Lines in the copy |
|------|-----------|------------------:|------------------:|
| [Detection.cs](Detection.cs) | `TswapCore/Extract/Detection.cs` | 473 | 362 |
| [Exclusions.cs](Exclusions.cs) | `TswapCore/Extract/Exclusions.cs` | 326 | 328 |
| [SettingShapes.cs](SettingShapes.cs) | `TswapCore/Extract/SettingShapes.cs` | 675 | 658 |
| [ExtractScan.cs](ExtractScan.cs) | `TswapCore/Extract/ExtractScan.cs` | 1013 | 777 |
| [ExtractConversion.cs](ExtractConversion.cs) | `TswapCore/Extract/ExtractConversion.cs` | 207 | 210 |
| [EnvEntries.cs](EnvEntries.cs) | `TswapCore/Extract/EnvEntries.cs` | 130 | 132 |
| [ElsewhereScan.cs](ElsewhereScan.cs) | `TswapCore/Extract/ElsewhereScan.cs` | 242 | 245 |
| [EmbeddedConfig.cs](EmbeddedConfig.cs) | `TswapCore/Extract/EmbeddedConfig.cs` | 139 | 141 |

Everything in them that is not a shared declaration (below) is copied: methods, fields, and nested types of any
visibility (`SettingShapes.Settings`, `SettingShapes.Reviver`, `ExtractConversion.Resolved`, `ExtractConversion.FileScalars`,
`ExtractScan`'s private records, …). Calls between frozen files bind to the copies: a type of the copy's own namespace
wins over one its `using` lines import.

## Shared declarations

Declarations inside the frozen files that are not copied: the copy binds to the live ones, because the harness compares
them and shared code consumes them. Lines at the base, doc comment included (`FrozenCopy.Shared`):

| File | Declaration | Lines |
|------|-------------|------:|
| Detection.cs | `RuleHits` | 5-24 |
| Detection.cs | `TableRow` | 26-27 |
| Detection.cs | `TableCell` | 29-30 |
| Detection.cs | `ItemAction` | 32-38 |
| Detection.cs | `Silencers` | 40-50 |
| Detection.cs | `ItemReasons` | 52-71 |
| Detection.cs | `Judgement` | 73-99 |
| Detection.cs | `ScalarContext` | 101-105 |
| Detection.cs | `CommentJudgement` | 107-117 |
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
| ExtractScan.cs | `ExtractScan.ScalarJudgement` (nested) | 715-753 |
| SettingShapes.cs | `SettingShapes.Target` (nested) | 184-194 |
| SettingShapes.cs | `SettingShapes.AttachVerdict` (nested) | 196-204 |

**The list is pinned.** `FrozenCopy.Shared` is the one source of both fidelity tests, so a range widened or narrowed
there could pass them silently (two adjacent ranges widened into each other remove the same lines). So
`FrozenCopyTests.TheSharedList_IsTheBriefsTwentyTwo_AndFrozenMdsTable` requires exactly these 22 names, in this order
(a fixed list in the test), and this table's files, names and lines to equal `FrozenCopy.Shared` (it reads the table);
and `EachSharedRange_IsExactlyItsDeclaration_AtTheBase` requires each range at the base to be one declaration: a doc
comment first after a blank line, a blank line after it, and one declaration line, of its name.

These are exactly the brief's list (`Detection.cs:5-117` and `ExtractScan.cs:5-197` split into their declarations);
no further one was found: no other nested type of the frozen files is named by a non-frozen production file or by the
harness's pipeline seam.

**They are checked too.** `--name-only` can't see an edit to a shared declaration inside a frozen file, and such an edit
would move both sides together. `FrozenCopyTests.TheSharedDeclarations_AreUnchanged` reads each one's text at the base
and asserts it is still present verbatim in a file under `TswapCore/`: a move passes, an edit fails naming it. A later
brief may change one, saying so (and updating `FrozenCopy.Shared` with the new base).

## The shared surface

Members of the frozen files that non-frozen production code calls, found mechanically (every reference from a
production file outside the eight into them: `grep -rnE '\b(Detection|Exclusions|SettingShapes|ExtractScan|ExtractConversion|EnvEntries|ElsewhereScan|EmbeddedConfig)\b' TswapCore TswapCli .github`,
doc comments and unrelated words left out):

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
| `Detection.IsKubernetesDataPath` | `TswapCli/Commands/ExtractCommand.cs:710` |
| `EmbeddedConfig.Reason` | `TswapCli/Commands/ExtractCommand.cs:723,819` |

No workflow names them; no production file has a `using static` of one. B6b-2 and B6b-3 keep each one's signature and
behaviour: they may move it, keeping its fully qualified name, or forward it.

**Tests that call frozen members** (outside this folder; they constrain renames in B6b-2 and B6b-3 too):

| Member | Tests |
|--------|-------|
| `Detection.Judge` | `DetectionTests`, `EnvEntriesTests` |
| `Detection.JudgeKey`, `Detection.SecretDocuments` | `DetectionTests` |
| `Detection.JudgeComment` | `DetectionTests`, `CapabilityUrlTests`, `KubeconfigKeyTests` |
| `Detection.HitsOf`, `Detection.CellOf` | the harness's `Properties` |
| `Exclusions.IsReferenceShaped` | `ReferenceTests` |
| `Exclusions.IsCount` | the harness's `Metamorphic`, `MetamorphicTests` |
| `Exclusions.MarkerText` | the harness's `Metamorphic` |
| `Exclusions.IsValueExclusion` | the harness's `Properties` |
| `SettingShapes.AttachFieldName`, `SettingShapes.RedactedSegmentCauseForTests` | `SettingShapesTests` |
| `SettingShapes.Verdicts`, `SettingShapes.AttachVerdict` | `AttachFieldsTests` |
| `SettingShapes.LocationVerdict`, `SettingShapes.ConvertOption` | `ConvertTests` |
| `SettingShapes.NeverSuggest` | `ExtractRealRunInvariantTests`, `ExtractJsonRealRunInvariantTests`, the harness's `Undecided` |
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
| `EnvEntries.CheckNames` | the harness's `Properties` |
| `ElsewhereScan.MatchesForTests` | `ElsewhereTests` |
| `ElsewhereScan.SecretLikeNames` | the harness's `Undecided` |
| `EmbeddedConfig.Judge` | `EmbeddedConfigTests` |
| `EmbeddedConfig.Reason` | `EmbeddedConfigTests`, the harness's `Coverage` |

The harness's `Undecided` and `MetamorphicTests` also name `ExtractScan.IsHeldRepeat`, `ExtractScan.DemoteSettings`
and `ExtractScan.RuleF` in text (a reason or a comment), with line numbers at the base.

## The default-deny rule

Every existing production file outside the eight (`TswapCore/`, `TswapCli/`, the workflows) is shared: the copy calls
the live one, so a change there moves both sides of the differential together, and it can't see the change. So B6b-2
and B6b-3 may change only:

1. the eight frozen files, outside the shared declarations;
2. new files;
3. the set of display files for `-v` that B6b-3's brief names.

Any other existing file stays unchanged unless its brief says otherwise; tests and docs may change as each brief says.

Brief B6b-3 adds to 1: `TswapCore/Extract/DecisionTable.cs`, the decision table B6b-2 made (new after the base, so not
among the eight): the frozen copy doesn't call it, so a change there is the live side's alone and the differential sees it.
Brief B6b-3's display files for `-v` (point 3), by name: `TswapCore/Extract/Explanation.cs`, `TswapCli/CliJson.cs`,
`TswapCli/ExtractReportTemplates.cs`, and in `TswapCli/Commands/ExtractCommand.cs` only `WhyLines`, `WhyJson`, `WhyOf`
and the silenced lines. Both sides render through them, so a change there moves both together; the differential's
projection strips every `why` and `silenced`, and the `-v` goldens and the decider property test them instead. The
frozen copy's explanations name no rows (`Explanation.DecidedBy` empty): rendered as they are, with no `rows:` suffix.
`TswapCore/Extract/Deciders.cs` (the item-to-decider function) is new (point 2).
Moving a declaration verbatim, keeping its fully qualified name, counts as unchanged. This can be checked with
`git diff --name-only <base>...HEAD`, and the shared declarations inside the frozen files with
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
| 1. namespace line | 8 | every file |
| 1. `using TswapCore.Extract;` | 8 | every file |
| 1. `using TswapCore;` | 5 | Detection, SettingShapes, ExtractScan, ExtractConversion, ElsewhereScan |
| 1. alias of a shared nested declaration | 4 | `Target`, `AttachVerdict` (SettingShapes); `JudgedFile`, `ScalarJudgement` (ExtractScan) |
| 2. shared declaration removed | 22 | Detection 9, ExtractScan 11, SettingShapes 2 |
| 3. line qualified | 11 | ExtractConversion 8 (7 `ExtractScan.ScalarJudgement`, 1 `SettingShapes.AttachVerdict`), ExtractScan 2 (`SettingShapes.AttachVerdict`, 3 references), EnvEntries 1 |
| 4. unused member removed | 0 | |
| 5. seam changed | 0 | every seam kept, at its default |

The replay has no operation for kinds 4 and 5, since none was made: a re-copy that needs one adds the operation to
`FrozenCopy.Replay` and says so. The usings go after the namespace line, so they are searched before the enclosing
`TswapTests` namespaces.

## Why default-deny: a shared file's change is invisible

Brief B6b-1's break-it-once, recorded here as the reason for the rule above: `PlainScalarTypes.IsLeadingZeroInteger`
(a shared file) made to return false, a throwaway edit, changes what extract does (no `ambiguous-number` reason any
more), yet `FrozenAgainstToday_ProjectsTheSameOnEveryRun` and its off-Unix twin stayed green (2410 runs each), because
the copy calls the same live helper. Only `git diff --name-only` sees such a change. By contrast, one `CellOf` cell
changed in the copy failed the differential with a shrunk run (`systematic quantity/entropy/Plain`, one file, one
scalar, no vault, no choice: suspicious on one side, converted on the other) and failed the fidelity test naming
`Frozen/Detection.cs:164`.

## Blind spots

What the differential (`FrozenAgainstToday`) can't see, with the existing tests that cover it today. B6b-2 and B6b-3's
reviewers should read changes there against these tests, not against the differential.

| Blind spot | Why the differential is silent | Covered today by |
|------------|--------------------------------|------------------|
| The real run's settle block (`ExtractScan.cs:399-428`: `AttachTentatively`, `AttachFields.Plan`, the revert) | the harness scans dry runs only | `AttachRunTests` (`Attaches`, `ValueChanged`, `OtherVaultKey`, `NeverSuggest_BlocksEvenWithTheRightMac`), `AttachFieldsTests`, `AttachMacTests`, `ExtractRealRunTests`, `ExtractRealRunInvariantTests`, `ExtractJsonRealRunInvariantTests` |
| `AttachFields.Withdraw` (`:446`) | `Attached` items never occur in a dry run | `AttachRunTests.ElsewhereInAttachedSpan_Drops`, `AttachRunTests.AWeakPlannedValue_InAttachedSpan_StillDrops` |
| The real-run refusal without a vault (`:226-227`) | dry runs only | none found by name: the command always passes the vault |
| Attach entries and operator attach rules: verdicts under an entry, `ExtractConversion.NamedVerdicts`, `SettingShapes.LocationVerdict` | the generator writes no attach entry (`SimVault.cs:86` throws) | `ConvertTests` (`AnAttachEntry_AtAConvertedSuggestion_ConvertOption`, `AnExcludedShapeUnderAnEntry_IsConverted_TheEntrysNoteStays`, `ANonSuggestionUnderAnEntry_ConvertedByLocation_KeepsTodaysNote`, `AMarkerTextValue_NamedUnderAnotherVerdict_KeepsTheNote_NoField`), `AttachLocationReadTests`, `AttachReportTests`, `AttachPolicyTests` |
| The `-v` explanation (`ExtractScan.cs:502-610`) | the projection reads only a silenced value's hits, row and silencer, and strips `why` and `silenced` | `ExplainTests` |
| Markers: the `marker-text` reason (`Detection.cs:298-299`), `SettingShapes.Markers` and `MarkerOf`, the elsewhere scan's marker spans, the JSON-marker exclusion | the generator writes no `# tswap:` | `DetectionTests.MarkerStrings_AreDetected_WhereNotJsonMarkers`, `DetectionTests.Outcomes_InD6sOrder`, `SettingShapesTests.Targets`, `SettingShapesTests.TheStem_PicksItsTargets`, `ElsewhereTests.MarkerSpanSkipped`, `ElsewhereJsonTests.MarkerSpanSkipped`, `ElsewhereJsonTests.MarkerSpanSkipped_OnlyJsonWord`, `ExtractJsonPlanTests` (`ExistingMarkerUntouched`, `MalformedExistingMarker`, `StrayMarkerText`), `RuleFTests`, `SettingNotStoredTests` |
| What the projection excludes or samples: names, IDs, `why` and `silenced` text, line order, `Records`, `Rewrites`, `Planned`, `Attached`; `Notes` and `WouldAttach` only through `--json` on every 10th run; `PipelineOutcome.Warnings` never | the projection's format ([Projection.cs](../Projection.cs)) | `ExtractNamingTests`, `ExtractPlanTests`, `ExtractJsonPlanTests`, `ExtractCommandTests`, `AttachReportTests`, `ExplainTests`, `DetectionRulesFileTests` (warnings) |
| Off Unix: `--convert` by location is POSIX-only (#593), so Windows legs don't compare `AtLocation`, `IsEntry`, `ScalarAt` | the off-Unix corpus has no full location | the Unix legs (the off-Unix corpus is also run there); `ConvertTests`' `[UnixTheory]` location cases (`AFullLocation_*`) |
| The copy's own seams at non-default values (`DemoteForTests`, `RedactedSegmentCauseForTests`, `MatchesForTests`, `VaultForTests`) | the harness sets none; a test setting the live seam doesn't reach the copy | `SettingNotStoredTests.Elsewhere_BeatsSetting`, `SettingShapesTests.TheFieldGate_EvenWithTheRedactedSegmentCauseOff`, `ElsewhereTests.NoCopyEqualToSource`, `AttachMacTests`, `AttachRunTests` |
| Callers outside any pipeline (the shared surface above) | they call the live members directly | `AttachLocationReadTests`, `ExtractCommandTests`, `AttachFieldsTests`, `ConvertTests`, the rule-add tests (`AttachRuleAddTests`) |
| Shared files | by construction: both sides call them | their own tests; the default-deny rule |

## The fidelity check

`FrozenCopyTests.TheFrozenCopy_DiffersFromItsBaseOnlyByTheAllowedEdits` reads each frozen file at the base
(`git show <base>:TswapCore/Extract/<file>`, UTF-8, CRLF normalised), replays the recorded edits
(`FrozenCopy.Replay`, which refuses an edit outside the allowed kinds) and requires the copy to equal the result; the
folder may hold nothing but the eight copies and this file. A failure names the copy's file and line. Both tests skip,
with the reason, only when the base commit is not in the clone (`git cat-file -e <base>^{commit}`), never because git
is missing, and never fetch: release.yml's test job is a depth-1 checkout and skips them; ci.yml's test job checks out
the full history (`fetch-depth: 0`), so CI runs them.

By hand, from the repository root:

```bash
TSWAP_TEST_KEY=$(openssl rand -hex 32) dotnet test TswapTests/TswapTests.csproj --filter "FullyQualifiedName~FrozenCopyTests"
# or one file's edits, as a diff:
git show e3b454c2b3e0503a6e07c7ef1d8f106d100d197b:TswapCore/Extract/ExtractScan.cs | diff - TswapTests/Extract/Harness/Frozen/ExtractScan.cs
```

## The re-copy procedure

If an extract fix lands on main after B6b-1 and before B6b-2 changes the live files, the differential shows it (the
live side has the fix, the copy hasn't). Don't hand-edit the copy:

1. In its own commit, before B6b-2's first change to any of the eight files, take a commit where the eight files hold
   the fix and nothing of B6b-2 (normally the merge of the fix on main).
2. Copy the eight files from it again (`git show <commit>:TswapCore/Extract/<file>`) and make the same kinds of edits.
3. Set `FrozenCopy.Base` and this file's base to that commit's full SHA, and update `FrozenCopy.Shared` (the lines
   move) and `FrozenCopy.Files` (the qualified lines move; new references may need one).
4. Run `FrozenCopyTests` and the differential (`FrozenAgainstToday`); both pass.
