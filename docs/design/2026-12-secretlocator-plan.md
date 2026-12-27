# Plan: extract's reading and detection layers as the `SecretLocator` project

Owner's decision, 2026-12-19. The aim is a library that finds secrets in structured configuration (YAML, JSON, Helm;
XML later) and reports where they are, leaving what happens to them to its host. tswap is the first host: it keeps the
vault, the naming, the markers and the rewrite. The library lives in this solution until its interface has survived
XML; only then is a repository of its own considered.

**Since 2026-12-27** the library has a repository of its own, https://github.com/stevedcc/SecretLocator (the owner's decision,
before XML), with its tests and the decision table's document. It targets `net10.0`. tswap has it as a git submodule in
`external/SecretLocator` and compiles its source in `SecretLocator/SecretLocator.csproj`, for `net11.0`. Paths below are
those of their time.

The plan was read at main `dfc80b6c`. Stage B is written against that code and will be revised when it starts.

## What shapes the plan

1. **B6 (#580) restructures the decision path.** Eight files (`Detection`, `Exclusions`, `SettingShapes`,
   `ExtractScan`, `ExtractConversion`, `EnvEntries`, `ElsewhereScan`, `EmbeddedConfig`) had a frozen copy in
   `TswapTests/Extract/Harness/Frozen/`, pinned to `TswapCore/Extract` by path and by line ranges. B6b-2 and B6b-3
   rewrite them; B6c changes table rows and re-froze the copy at its end, with `DecisionTable` as a ninth file. Nothing
   here touches those files before B6c is done. (Stage B's last PR deleted the copy.)
2. **B6 helps the split.** B6b-3 turns the run-level passes into table re-lookups, the form in which they can move
   into a library with a callback for the values the host already knows.
3. **`DetectionRulesFile` is not library material.** It is the hardened loader of the operator's rules file
   (ownership checks, the lock file, attach entries, the MAC) and depends on `ProcessHardening`, `BrokerNative` and
   `UnixLockFile`. The library takes a `DetectionRules` value; tswap keeps loading it.
4. **`Detection` names no vault type, but it calls `SettingShapes.IsSetting` and `Exclusions`,** and those files hold
   vault lookups and tswap's marker syntax. The cut goes through those two files.
5. **A scalar's first judgement is not tswap's final answer.** `ExtractScan.Run` then runs the F pass (a value equal
   to one this run stores, or to a vault value, is judged again) and the setting demotion (a fixed point over the
   vault and the fingerprints). A library with `Detection.Judge` alone gives another host weaker results than tswap.
6. **The tests are not split.** `TswapTests` references both projects. Tests move only if the library does.
   (Split in stage C, below.)
7. **The dependency direction is the easy one.** The readers and their model are used by `MarkerFill`,
   `JsonMarkerFill`, `Check`, `PlaintextScan` and the broker's header sniffer: a layer below TswapCore. TswapCore
   references the library, never the reverse; the compiler proves it.

## Stage A: the reading layer (done in the PR that adds this file)

A new project `SecretLocator/SecretLocator.csproj`: `net11.0`, nullable, `IsAotCompatible` (the trim and NativeAOT
analysers), its internals visible to `TswapCore` and `TswapTests`, and the `YamlDotNet [18.1.1]` reference, moved from
`TswapCore.csproj`. Eight files moved with `git mv`, no line changed, namespaces kept:

| File | Now in | What it is |
|---|---|---|
| `YamlSource.cs`, `SpanRecordingScanner.cs` | `SecretLocator/Yaml/` | the YAML layer over YamlDotNet's parser |
| `YamlTypes.cs` | `SecretLocator/Markers/` | YAML 1.2 and 1.1 plain-scalar typing |
| `ScannedModel.cs` | `SecretLocator/Extract/` | the location: span, line, column, document, key path, style |
| `YamlScalarReader.cs`, `JsonScalarReader.cs` | `SecretLocator/Extract/` | the two readers |
| `KeyPathText.cs`, `PlainScalarTypes.cs` | `SecretLocator/Extract/` | leaf helpers over the model |

The folders follow the kept namespaces (`TswapCore.Yaml`, `TswapCore.Markers`, `TswapCore.Extract`), so a file's
folder still says its namespace; stage C renames both together.

**What the move found.** `YamlTypes.FitsPlain` called `MarkerFill.PlainSafe`, so `YamlTypes` (and
`PlainScalarTypes`, which calls it) could not move unchanged. `FitsPlain` is the fill's question, not YAML typing; a
refactor before stage A moved it to `TswapCore/Markers/PlainFit.cs`. The first dependency map covered
`TswapCore/Extract/` only and missed it. Stage B's map is made over the whole of TswapCore.

**Left stale on purpose.** No line of a moved file may change in stage A, so these comments in the moved files are
now wrong or point outside the library. Stage C item 3 corrects them:

- `ScannedModel.cs:5-8`: the header says the types are public because "TswapCore's internals are visible to
  TswapTests only" and that the YAML layer "in TswapCore/Yaml stays internal". The layer is in `SecretLocator/Yaml`,
  and the library's internals are visible to TswapCore and TswapTests.
- `PlainScalarTypes.cs:9-10`: "private in YamlTypes" of the leading-zero pattern. The `FitsPlain` refactor before
  stage A made `YamlTypes.LeadingZero` internal.
- `KeyPathText.cs:7`: a cref to `OutputRedaction.KeyPath`, a TswapCore type the library cannot see.
- `ScannedModel.cs:92`: a cref to `EnvEntries`, likewise in TswapCore.

## Stage B: the detection layer (after B6c)

Stage B started after B6c had merged, not after B6b-3: B6c still changed table rows, and it re-froze the frozen copy.

**B6c re-froze at its end** (base `7aef586a3631e701d47c63c5c57371874d601ac7`, by the re-copy procedure in
`TswapTests/Extract/Harness/Frozen/FROZEN.md`, deleted with the copy), and brief B6d (#580) re-froze after its extract fix (base
`1059f4200c97ddfb34febe70d2e5aa043c648154`, its item 1), so the differential harness proved that each cut below changed no outcome.
The last PR of stage B, B7's, deleted that copy, after the differential had passed on B7 itself.

Then cuts inside TswapCore, each its own refactor with no outcome change, each a brief in the B series so the
orchestrator's reviews apply. The table is against today's code:

| Cut | What changes |
|---|---|
| B1 | `SettingShapes` splits: the shape predicates (`IsSettingKey`, `IsSetting`, `Shape`, the URL and host rules) from the attach and vault half, which stays |
| B2 | **Its own brief.** tswap's own reference patterns in `Exclusions` (`MarkerText`, `YamlMarkerPrefix`, `MarkerWords`) become a recogniser the host supplies with the rules. Which patterns are generic (`${…}`, templates, `ref+`, `vault:`) and stay built in is decided there, line by line |
| B3 | `Validation.MaxIngestedLength` becomes a rules option; a test pins its default equal to tswap's constant |
| B4 | `InputFormat` leaves `ExtractInputs.cs` for the model |
| B5 | `EnvEntries.CheckNames` (the vault's names) moves into the scan; the judging half stays |
| B6 | `ExtractScan.JudgeFile` becomes a public entry point over a text or bytes, a format and rules: never a path or an `InputEntry` |
| B7 | The run-level passes, in the form B6b-3 left them: the "equal to a value this run stores" half moves, with a callback for the values the host knows (tswap answers from the vault and the fingerprints) |

Then one PR of pure moves, checked as stage A's was: `KeyWords`, `ValueShapes`, `DetectionRules`, `CapabilityUrls`,
`ShortValues`, `Exclusions`, `Detection`, `DecisionTable`, `EmbeddedConfig`, the judging half of `EnvEntries`, the shape
half of `SettingShapes` (`SettingValues`), and B2's and B6's new files, `HostReferences` and `SecretScan`.

**Stays in tswap:** `ExtractScan` (orchestration, naming, vault matching), `ExtractInputs` (the hardened file
collection), `DetectionRulesFile`, `OutputRedaction`, `ElsewhereScan`, `ExtractConversion`, `ExtractPlan`,
`ExtractFields`, `ExtractVault`, the attach files, `SuggestionIds`, `Explanation`, `NamespaceProbe`, the terminal
files, `PlainFit` and everything in `TswapCli`.

**The cuts as made** (B1 to B6 in one PR with the move, which is a commit of its own, B7 in the next; the owner gave
stage B to one session instead of a brief per cut):

| Cut | As made |
|---|---|
| B1 | `SettingValues` is the shape half; the attach and vault half keeps the name `SettingShapes`, because the frozen copy bound to its nested `Target` and `AttachVerdict`. `FieldSecretCheck.LooksRandom` forwards to `ValueShapes.LooksRandom` |
| B2 | `HostReferences`, given with the rules (`DetectionRules.References`), answers three questions: a whole JSON string (YAML is asked by line), anywhere on a line, at a comment's start. `TswapMarkers` is tswap's. `${…}`, templates, `ref+` and `vault:` stay built in: they are other tools' conventions, which any host meets |
| B3 | `DetectionRules.MaxValueLength` |
| B4 | `InputFormat` is a file of `SecretLocator` |
| B5 | `ExtractScan.CheckEnvNames` |
| B6 | `SecretScan.Judge` over a text or UTF-8 bytes; `ExtractScan.JudgeFile` maps its result. Given a text, the positions index that text; given bytes, JSON's are bytes and YAML's index the decoded text |
| B7 | `RunScan.JudgeRepeats`: a value equal to one the run stores, or to one the host holds (a callback: tswap asks the vault for current and previous values). The two passes that look for a known value *inside* a text, the settings' demotion and the env-name check, stay in `ExtractScan`: they match with the vault's fingerprints |

tswap's rule sets all start at `ExtractRules.BuiltIn` (its markers, its length); a test refuses any other start in
TswapCore and TswapCli, since the library's own default knows no markers.

**What the cuts found.** The table above predates B6b: `DecisionTable` moves with `Detection`, which it needs both ways,
and `Detection.Relook` with its carried run facts was tswap's (it takes `ExtractScan.ScalarJudgement`), so it is
`ExtractScan.Relook`, and stays there: the passes that still look a scalar up again are the host's. `EnvEntries.FlowInsertAt`, which finds where a marker would go, moved with the entry's split that
needs it; it is the host's rewriting, for stage C to separate.

**What the copy's deletion freed.** Its shared declarations had to stay verbatim. Since then the comments of
`ScalarFacts.IsSetting` and `RunFacts` name the moved members, and `ExtractScan.ScalarJudgement` carries its run facts
itself instead of through a weak table beside it.

**Stage B is done.** From here an outcome is compared by the chart corpus and the harness's own checks (below).

## Stage C: close the boundary

1. Remove `InternalsVisibleTo TswapCore` from the library. What no longer compiles is the true interface: each member
   is made public on purpose, or its caller changes.
2. A public-API snapshot test: the library's public surface in a checked-in text file, so a change to it is a diff.
3. Rename the namespaces and folders to the library's own, one mechanical PR; correct the comments stage A left stale
   (the list under stage A).
4. **The target frameworks** (owner's decision, 2026-12-19): while the library lives in this solution it targets
   `net11.0`, as tswap does. When it is extracted for publication it targets LTS releases only: `net10.0`, then
   `net12.0` when released. Nothing older, and never an STS release.
5. XML is written against the public interface only. If it needs an internal, the interface is wrong.

**Items 1 and 2 as made** (one PR). tswap used about 20 internals. What each became:

| Internal | Became |
|---|---|
| `YamlSource`, `SpanRecordingScanner` (the marker fill's own walk over YamlDotNet's events) | `YamlStructure.Read`: the walk moved into the library and returns its own types, so no type of the parser's is public and tswap no longer names YamlDotNet. The two reads now share the code that places a failure and an empty scalar, of which the fill held a copy |
| `ScalarDecision`, `ScalarFacts`, the table's rows | `ScalarDecision` is public with the ids and fact names an explanation prints; the facts and rows stay internal |
| `DecisionTable.DecidedForTests`, invoked by `ExtractScan.Relook` | internal: `Detection.Judge` takes the run facts and records the decision itself (gone since the tests were split) |
| `RunFacts`, `Detection.Decide`, `Detection.Chosen` | public: the host's passes establish these facts |
| `RunScan.StoredBy`, `StoredValueOf`, `DecodedData`, `StrictBase64Utf8` | public; the first three take the rules, not a length |
| `SecretScan.Judge` over a `ReadResult` | public, with its arguments checked: tswap needs the read as well as the judgements |
| `EnvEntries.IsEntry`, `SettingValues.HasPinWord`, `KeyPath.Depth`, `FailureReasons` | public |
| `YamlTypes.LeadingZero` | gone: the fill asks `PlainScalarTypes.IsLeadingZeroInteger`, the same pattern |

**`EnvEntries.FlowInsertAt` stays** (stage B left it for stage C to separate). The judgement needs the scan itself: an entry in a flow
sequence is `EnvEntry`, and so converted, only when nothing but `,`, `]`, `}` and a comment follows it on its line. The offset in
`EnvEntrySpan.InsertAt` is that scan's result: where text can be added after the entry, a fact about the file, with nothing of
tswap's marker in it. Moving the offset to tswap would mean the same scan in two places, which could then disagree.

**Item 3 as made** (its own mechanical PR). Two namespaces: `SecretLocator`, at the project's root, and `SecretLocator.Yaml` with
`YamlTypes` in it. `Extract/` and `Markers/` were tswap's names for its own layers. The paths under stages A and B are the ones of their
time. The comments stage A listed are corrected.

**The tests as split** (before the library moves out). `SecretLocator.Tests` has the tests of the library alone; it references
nothing of tswap's and alone sees the internals. `TswapTests` keeps what goes through tswap, over the public surface:

- `ExtractRulesTests`: tswap's markers and longest value. The library's tests have a sample host of their own (`SampleHost`).
- The harness no longer watches each decision through a seam (`DecisionTable.DecidedForTests` is gone). That a decision is the
  table's first matching row and its output is now the library's `DecisionRowTests`, over every combination of run facts; that
  every judgement tswap hands out is the decision for the run facts its passes recorded, and that `-v` names the one that decided, stay with tswap.
- The decision table's document is `docs/secretlocator-decision-table.md`; tswap's passes outside the table stay in its design doc.
- `EvilValues`' cases and a few sample values are in both: two repositories can't share them.

The surface is `SecretLocator.Tests/SecretLocator.PublicApi.txt`. It is wider than a published library needs: much of it (the word
lists, `Exclusions`, `ValueShapes`) is public because tswap's explanations and attach rules ask it.

## What proves "no outcome change" in a PR of this plan

- The full unit suite as a non-root user, against main's result.
- B6a's metamorphic and property harness (in stage B also its differential, against the frozen copy).
- The owner's chart corpus (about 2,000 charts): `tswap extract --dry-run --json` with the binary before and after,
  compared byte for byte.
- A NativeAOT publish of `TswapCli` before and after: the warning count and the binary's size.
- For a pure move: `git diff -M --stat` against the base shows each moved file as a 100% rename.
