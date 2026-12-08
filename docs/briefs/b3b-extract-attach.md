# Brief B3b: operator-attached settings attach at fill time in `tswap extract` (#171)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.4 (GitHub milestone "0.4"), which ships B3 and B4 together. B3b is part of the second half of the design's B3
row, split from B3a on 2026-12-07 (B3a's brief, "The split", and its "Outline: B3b"). It was split again on 2026-12-08
(controller, the owner's brief-sizing rule): **B3b** (this brief) honours `attach_settings` entries in a real run;
**B3c** (`docs/briefs/b3c-attach-rule.md`, after B3b merges) adds `rule add|move attach-setting`, which make them. Until
B3c, `sudo tswap extract rule add attach-setting` and `rule move` keep refusing with `ExtractCommand.NotInThisVersion` as
today, and the tests plant entries directly in the rules file, as B3a's tests already do.

**Base: `origin/main` at 25792a4**, where B3a (PR #530, `docs/briefs/b3-extract-yaml.md`), B4a (PR #529) and B6 have
merged. Every code citation below is at 25792a4 and was checked there on 2026-12-08. Branch `brief/b3b`. If `origin/main`
has moved on when you start, merge it first; a citation that no longer holds is then the merged code's, said in the
task's commit message, and a difference in an interface listed under "What B3b consumes" is a stop and report. **B4b
(`brief/b4b`, extract on JSON) merges to `main` before B3b** (controller, 2026-12-08), so B3b is the second to merge:
merge `origin/main` holding B4b before Task 1. B4b has then removed B3a's D1.8 (the JSON refusal) and its member of
`ExtractReportTemplates.cs:312`, and B3b does the JSON attach work (section "JSON: after merging B4b").

**Invariant names.** B3a's real-run invariant stops at I7, and B4b's JSON invariant already uses I8 for its frozen-copy
check. The design's attach invariant (design "Tests", its I8) is called **IA** in this brief, in YAML and in JSON.

**Which source wins.** The design (`docs/design/2026-12-171-bootstrap-design.md`, ruled through round 17) wins over B3a's
outline wherever they differ, unless B3a's brief records a later decision. The differences, and what this brief follows:

| Point | Outline (B3a brief :1207-1262) | Design | Followed |
|---|---|---|---|
| Where fill-time attach is decided | not said | "When it acts, at fill time" | before the plan (D3), since an attached value is neither converted nor stored |
| JSON | B4 after B3b | B4 row: "operator-attached settings included" | the controller's later ruling (B4b brief D9): whichever of B3b and B4b merges second adds the JSON rows; B4b merges first, so B3b adds them |
| A marker target | "a valid marker's name" | "not a deleted secret (a burned one counts)" (`:1134-1135`) | **stricter** (D2): a marker target counts for attaching only when the vault holds it live (burned included); a deleted **or absent** name doesn't (deliberate deviation, below) |

Read first, in this order:

- AGENTS.md and CLAUDE.md;
- the design: "Settings beside a secret" whole (from "Settings beside a secret: suggest-only in v1" to "Upgrade path",
  `:690-1264`), "Rule files" (`:1288-1395`), "Threat model" (the attach disclosures, `:1817-1902`), the B3 row of
  "Briefs", and "Tests" (the `attach_settings` rows and the design's I8, `:2079-2222`);
- **B3a's brief**, all of it: B3b adds to every B3a interface and restates none of B3a's rules;
- B4b's brief on `origin/brief/b4b` (`git show origin/brief/b4b:docs/briefs/b4b-extract-json.md`, at 07b9522), D9, the
  Task 3 table and Task 4;
- the code: `TswapCore/Extract/SettingShapes.cs` (all), `AttachEntry.cs` (all), `ExtractScan.cs` (`Run`, `RuleF`,
  `Collect`), `ExtractFields.cs`, `ExtractVault.cs`, `ElsewhereScan.cs` (`Run`, `Item`), `ValueShapes.cs` (`Copies`,
  `:89-93`), `DetectionRulesFile.cs` (`LoadOperator`); `TswapCli/Commands/ExtractCommand.cs` (`Scan`, `Apply`, the
  report), `TswapCli/ExtractWrite.cs` (`Stage` `:156-176`), `TswapCli/ExtractVaultView.cs`,
  `TswapCli/ExtractReportTemplates.cs`, `TswapCli/CliJson.cs` (`:61-93`), `TswapCli/FieldWhoSource.cs`;
  `TswapCore/Fields/FieldEdits.cs` (`Apply` `:35`), `FieldRules.cs`, `FieldSecretCheck.cs`, `FieldSet.cs`;
  `TswapCore/VaultWriter.cs` (`SetFields` `:127-136`, `Stage` `:420-424`); `TswapCore/Keyring/RecordKeyDerivation.cs`
  (`:101-141`);
- the tests: `TswapTests/Extract/ExtractRealRunTests.cs` (`:140-175`), `StderrTemplatesTests.cs` (`:105-200`),
  `SettingShapesTests.cs`, `DetectionRulesFileTests.cs` (`RulesSeams` `:9-28`), `FakeRulesFileSystem.cs`,
  `ExtractInvariantTests.cs` (`:305-320`, `:365-385`, `:395-450`), `ExtractRealRunInvariantTests.cs`,
  `TswapTests/FieldSecretCheckTests.cs` (`Stored`, `:46-50`), `TswapTests/RecordVaultTestSupport.cs` (`VaultKey` `:63`).

The standard rules hold:

- one commit per task, in the order given; **test first, every task**: write the task's tests, run them and quote the
  failures in your notes, then write the code. A test that pins behaviour that already holds passes as soon as it is
  written; its break-it-once mutation is then the evidence;
- a break-it-once check per key test: name in the commit message which line you changed and which test failed;
- `./runtests.sh --unit` after each task, the full `./runtests.sh` at the end;
- no hardware suites, `ykman`, `sudo`, real YubiKeys, FIDO2 keys, TPMs or Secure Enclaves, and never `~/.config/tswap`;
  test vaults only (`TSWAP_TEST_KEY`, `RecordVaultTestSupport.InitRecordVault`). Never the real `/etc/tswap` (the
  `DetectionRulesFile.Location` seam);
- commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` and name their paths
  (`git commit -F msg -- <paths>`); no push, merge (beyond the merge of `origin/main` above) or rebase;
- stop and report when the brief can't be built as written;
- **no existing test's assertion changes** except those named in "Existing tests"; any other is a stop and report;
- no message, report line, `--json` field, exception text, test failure text or log holds a value from a scanned file,
  the vault or a typed answer, or any form of one, beyond the design's disclosures; whole-text comparisons use
  `Assert.True(equal, "<case name>")`, never an assertion that prints both texts;
- tests use a fixed clock (`FleetMachine.Clock`) and no sleeps;
- **escapes are written byte-exactly** (brief-writer rule, 2026-12-07): test sources that must hold a BOM or any
  non-ASCII character are written with C# escapes or a script, never typed raw through an editor tool; before each
  commit run `git diff --cached -U0 | grep -nP '[^\x00-\x7F]'` and justify every hit in the commit message (the report
  templates' `✓`, `⚠` and `·` are deliberate).

## What is wrong (evidence)

After B3a, the operator's `attach_settings` entries can be listed, removed and reported in a dry run, but nothing
honours them:

- a real run with an applied entry refuses: `ExtractScan.AttachNotInThisVersion` (`TswapCore/Extract/ExtractScan.cs:147-148`),
  thrown at `:163-165`, listed in `ReportTemplates.ExceptionLines` (`TswapCli/ExtractReportTemplates.cs:312`, one line
  that also holds `ExtractScan.JsonNotInThisVersion(0)`);
- nothing derives `K_attach` (`RecordKeyDerivation.cs` has the names, fingerprint and rolling-hash keys only,
  `:101-141`), so no `value_mac` can be checked;
- `SettingShapes.Attach` (`SettingShapes.cs:328-372`) reports `would-attach` or one `attach-refused` note per entry and
  checks no MAC; a marker-named target is taken whether or not the vault holds that secret (`Markers`, `:284-317`);
- field writes carry one `FieldWho` per record write (`FieldEdits.Apply`'s `who`, `FieldEdits.cs:35`; `VaultWriter.Stage`
  refuses a second staged write for a name, `VaultWriter.cs:420-424`), so a record can't take extract's own edits (label
  `extract`) and an attachment (label `extract:<id>`) in one run;
- never-suggest (`SettingShapes.NeverSuggest`, `:214-235`) checks a candidate against stored and planned values through
  `FieldSecretCheck` (NFC, as given, line-break forms) only, while the `elsewhere` scan also reads each value
  percent-decoded and format-stripped (`ElsewhereScan.cs:64-83`, `ValueShapes.Copies`, `ValueShapes.cs:89-93`): a value
  holding a stored secret in an encoded spelling passes never-suggest;
- the docs say a real run with an `attach-setting` entry refuses (`docs/commands.md:1263-1265`).

## What B3b consumes (B3a as built at 25792a4)

Each of these is used as it is; a difference after the merge of `origin/main` is a stop and report.

- `ExtractScan.Run(ExtractRequest)` (`ExtractScan.cs:154-306`): the naming loop (`:217-271`) gives every stored item a
  `Name`, `SecretName` and `Reused`; then `PlannedIndex`, `ExtractFields.Plan` (`:273-275`), `ExtractPlan.Build` (`:277`),
  `ElsewhereScan.Run` (`:279`), the sort (`:280-282`), the items re-made with their files (`:283-291`), `byScalar`
  (`:292-297`), and `SettingShapes.Run` last (`:303`).
- `ExtractRequest` (`:6-25`): `Vault`, `RealRun`, `Who`, `Facts`, `Paths`, `CurrentDirectory`.
- `IExtractVault` (`ExtractVault.cs:17-42`): `Find`, `ContainsStored`, `LiveNames`, `Fields`, `WriteStamp`, `Index`,
  `Matcher`; `ExtractVault.Empty`; `ExtractVaultView` (`TswapCli/ExtractVaultView.cs`).
- `ExtractFields.Plan` (`ExtractFields.cs:87`), `Carries` (`:74`), `Fits` (`:193`); `PlannedRecord(Name, IsNew, Edits)`
  with `Value` (`:11-17`); `PlannedIndex` (`:24-58`); `ExtractPlan.IsCandidate` (`ExtractPlan.cs:72`).
- `SettingShapes`: `Run` (`:167`), `CandidateOf` (`:203`), `NeverSuggest` (`:214`), `Targets` (`:260`), `Markers` (`:284`),
  `Attach` (`:328`), `AttachFieldName` (`:140`), `LocationKey` (`:320`), `SamePath`/`Duplicate` (`:374-390`).
- `ValueShapes.Copies` (`ValueShapes.cs:89`); `ElsewhereScan.Run` (`ElsewhereScan.cs:26`) and its items' `Scalar`
  (`:160-172`).
- `AttachEntry.Parse`, `LocationReason`, `ParseKeyPart`, `Print` (`AttachEntry.cs`).
- `ExtractWrite.WriteVault` and `Stage` (`ExtractWrite.cs:96-176`), `IExtractVaultWriter` (`:14-27`), the planning-window
  text (`:70-71`).
- `DetectionRulesFile.LoadOperator` (`DetectionRulesFile.cs:192`), `OperatorRules`, `RulesContent.AttachSettings`.
- `ExtractCommand.Scan`'s unlock, `HeldOutput`, `FingerprintRedaction.Matcher` and `FlushAll` (`ExtractCommand.cs:100-178`,
  `:296-314`); `Apply` (`:254-277`).
- `ExtractNote` (`ExtractScan.cs:97-107`), `WouldAttach` (`:117-120`), `ExtractNoteJson`/`ExtractItemJson` (`CliJson.cs:68-78`).

## Design decisions

Decisions the design left open, or that tighten it toward fail-closed, are marked **(B3b)**.

### D1. `K_attach` and `value_mac`

- `RecordKeyDerivation.DeriveAttachKey(byte[] vaultKey) → byte[]`: `HKDF.DeriveKey(SHA256, vaultKey, 32, salt: null,
  info: UTF-8("tswap-extract-attach-v1"))`, beside `DeriveFingerprintKey` (`RecordKeyDerivation.cs:124-129`), the same
  length check on `vaultKey`.
- `TswapCore/Extract/AttachMac.cs` (new): `public sealed class AttachMacKey : IDisposable` holding the 32 bytes
  (`Derive(byte[] vaultKey)`, `Dispose` zeroes them; `ToString` prints `AttachMacKey`), and
  `public static class AttachMac` with:
  - `string Compute(AttachMacKey key, string id, string value)`: requires `id` to be 16 lower-case hex (else
    `ArgumentException`, so a later change to the id's form can't silently break the framing, design "The value's MAC");
    `value` is normalised with `FieldRules.NormaliseValue` (NFC); the MAC is `HMACSHA256(key, UTF-8(id) || 0x00 ||
    UTF-8(nfc))`, returned as 64 lower-case hex. Every byte array it makes is zeroed;
  - `bool Matches(AttachMacKey key, AttachEntry entry, string value)`: false at once when `entry.ValueMac` isn't
    exactly 64 lower-case hex characters or `entry.Id` isn't exactly 16 lower-case hex characters **(B3b, defence in
    depth: `AttachEntry.Parse` already refuses any other form, so no entry that reaches here has one)**, so `Compute`'s
    `ArgumentException` is never reached from `Matches`; otherwise the 32 bytes of `HMACSHA256` (as `Compute` makes them, before
    the hex) against `Convert.FromHexString(entry.ValueMac)` with `CryptographicOperations.FixedTimeEquals`. It never
    throws on an entry's MAC or id.
- **Known-answer vectors** (computed with RFC 5869 HKDF-SHA256 and HMAC-SHA256, and recomputed independently by both
  round-1 reviewers; pinned so the derivation can't drift): with `K_v` = bytes `00 01 02 … 1f` (32 bytes), `K_attach` =
  `bd4e92e1855e8a6d70c7abfaa02215483442088bf8fc07393bc1d97545a2c7fb`, and with `id` = `0123456789abcdef`:

  | value | `value_mac` |
  |---|---|
  | `https://auth.example.com/oauth/token` | `a878fb6554d313b435c652dd58533377f357f10d00d2be2367f63512a3eae027` |
  | `bearer` | `302db11741f51c3459afea6cd0873bfca1eb1efe2f1fcc5c264c7081529f8a11` |
  | `12` | `c317fc87bbd99bf9b23c39f12b91a5f9efeed20ba9b21bc8ad46ebae114903af` |

  With `K_v` = bytes `01 02 … 20`, `bearer` gives `5b33ac1fd2b672a468113c7ed6b3c559fe50b0976bff66443f82a700335bde82`.
  If your implementation gives other values, check it against RFC 5869 first; a difference that remains is a stop and
  report, never an edit of these vectors.
- **Where it lives in a run** **(B3b)**: `IExtractVault` gains `bool AttachMatches(AttachEntry entry, string value)`.
  `ExtractVault.Empty` returns false. `ExtractVaultView` takes an optional `AttachMacKey` (the caller's, as it takes the
  `FingerprintKeys`) and throws `InvalidOperationException` when asked without one. `ExtractCommand.Scan` derives the key
  right after `FingerprintKeys.Derive(key)` (`:120`) **in a real run only** (the design: a dry run "needs the metadata,
  never `K_attach`"), and disposes it in the same `finally` as `keys` (`:174`). So a dry run that ever asked for a MAC
  is an internal error, never an answer. The test seam for that: `ExtractScan.VaultForTests` (new, `internal static
  Action<IExtractVault>?`, invoked in `Run` right after `vault` is assigned, `:159`).

### D2. Fill-time attach: the verdicts

`SettingShapes` gains:

```csharp
/// <summary>One applied entry's outcome at one read file. ToString prints the reason only.</summary>
public sealed record AttachVerdict(AttachEntry Entry, ScannedFile File, ExtractItem? Item, ScannedScalar? Scalar,
    IReadOnlyList<Target> Targets, string? Reason);   // Reason null: every condition of "Suggested, exactly" holds

internal static IReadOnlyList<AttachVerdict> Verdicts(IReadOnlyList<ExtractItem> items, IReadOnlyList<ScannedFile> files,
    OperatorRules rules, OutputRedaction redaction, IExtractVault vault);

/// <summary>A candidate's targets for attaching: Targets, then the live filter and the dedupe below.</summary>
internal static IReadOnlyList<Target> AttachTargets(ExtractItem item, IReadOnlyList<ExtractItem> items,
    OutputRedaction redaction, IExtractVault vault);
```

`AttachVerdict` is **public** (MiMo r3 I1: the public `SettingShapes.Run` takes it, and a public method can't expose an
internal type, CS0051; `AttachEntry`, `ScannedFile`, `ExtractItem`, `ScannedScalar` and `Target` are public already; B3c
needs it from TswapCli too). `Verdicts` and `AttachTargets` stay `internal` here (B3c makes `AttachTargets` public).
`ExtractScan.Run` calls `Verdicts(items, [.. byEntry.Values], …)` at `:271`: the final `files` list is built only at
`:283-290`, so it passes the `ScannedFile`s of `byEntry` at that point (in `collected.Entries` order), which D5.11
re-files (GLM r3 minor 7). `Verdicts` is today's `Attach` (`:328-372`) split into a decision and its rendering:

- Only where the operator rules are `Applied`; empty otherwise (Windows, unverified, ignored, none).
- Per entry, per read file whose `RealPath` equals the entry's file ordinally (as `:337`): the reasons in the design's
  order (`not-in-file`, `not-a-setting-key`, `never-suggest`, `no-shape`, `no-target`), computed exactly as `Attach`
  computes them today, except that `no-target` means `AttachTargets` is empty. `value-changed` is not decided here (D3).
- **`AttachTargets`** is today's `Targets` (`:260-282`, stem choice included), then two steps **(B3b)**:
  - **marker targets must be live:** a target from `Markers` stays only when `vault.LiveNames` holds its raw marker name
    (burned included; deleted **and absent** names dropped). With `ExtractVault.Empty` (T72b's scan-level tests) this
    filter is skipped, as B3a skips `containsStored` there (`ExtractScan.cs:210`). **A deliberate deviation, stricter than
    the design** ("not a deleted secret (a burned one counts)", `:1134-1135`, says nothing of an absent one): an absent
    marker target would become a reused `PlannedRecord` (D5.2) with no record behind it, and B3a D9's planning window
    (`ExtractWrite.cs:164-166`) would then fail the whole run with "The vault changed while extract ran". So a marker an
    agent planted naming a bogus secret can't stop a real run; the entry gives `no-target` there instead (fail-closed:
    nothing is attached);
  - **one target per secret:** targets are deduplicated by `SecretName` (ordinal), the first in `Targets`' order kept, so
    two sibling items of one secret (the same value twice, the second reused with `reused: run`) are one target,
    not a `field-name-collision` with itself;
  - **a live marker target is named as the vault names it** (GLM r2 minor 2): its `Name` is
    `redaction.VaultName(vault.Matcher.RedactName(name))`, as B3a renders a reused secret's name (`ExtractScan.cs:247`),
    not `Markers`' `redaction.Judged(name)` alone (`SettingShapes.cs:313`). With `ExtractVault.Empty` the `Markers`
    rendering stays.
- **The live filter and the dedupe live in `AttachTargets` only.** Suggestions keep today's `Targets` unchanged (the
  design: a suggestion stands while its target is missing, and "it attaches once one is there", `:1023`, `:1217`), so
  `SettingShapesTests.Targets` (`:160-168`, whose `api-token` marker names no stored secret) stays green unchanged. A dry
  run applies `AttachTargets` too (it has the vault): its `would attach` lines name only live, distinct targets.
- `Target` gains `string? SecretName` (the raw name: the item's `SecretName`, or the marker's name) and
  `RedactedText KeyPath` (the target's key path as `redaction.KeyPath` renders it), for D5 and B3c's record line.
- **Never-suggest reads the decoded copies** **(B3b, controller ruling 2026-12-08, fail-closed)**: `NeverSuggest`'s two
  containment checks (`FieldSecretCheck.Refusal(vault.Index, …)` and `ContainsAny(others, …)`, `:221` and `:233-235`)
  run over the value **and** each of its `ValueShapes.Copies` (percent-decoded once and format-stripped, a copy equal to
  the value skipped), the copies `ElsewhereScan` reads (`ElsewhereScan.cs:64-83`). **And `others` holds every planned
  text** **(B3b, controller ruling on GLM r3 minor 2, fail-closed)**: today it holds the other stored or suspicious
  **value** items' `Value` only (`:233-234`); it also takes every stored **key** item's text (its `Value`) and every
  stored item's `StoredValue` where it differs from its `Value` (a `k8s-data` item's decoding), still never the
  candidate's own value, comments still excluded. So the candidate and its copies are checked against every text
  `PlannedIndex` holds. A candidate any copy of which holds a stored or planned value is never-suggest, for suggestions
  and verdicts alike, and **a dry run never says `would attach` for such a value**. This is stricter than today only for
  values holding an encoded stored or planned value; no existing fixture has one, so every existing test stays green
  (a change is a stop and report). **Residual, stated** (GLM r2 minor 3): the copies are not composed (one percent-decode,
  and the format-stripped copy of the value as written), so a stored secret encoded twice (`%2541` for `A`) or both
  percent-encoded and format-split is not seen. It is bounded: such a value attaches only if the operator typed that
  exact spelling at `rule add` with the MAC to match.
- **One computation, before the plan** **(B3b)**: `ExtractScan.Run` calls `Verdicts` right after the naming loop
  (`:271`), before `PlannedIndex` (`:273`), in both runs. Why the result can't differ from today's end-of-run
  computation: `NeverSuggest`'s inputs are the item's hits and path, the vault, and the other stored or suspicious
  **value** items' values (`:233-235`); the plan only turns converted items into stored left-in-place ones (still
  `Stored`), and `ElsewhereScan` adds items whose `Value` contains a stored or planned value, so a candidate containing
  such a `Value` already contains that stored or planned value and is never-suggest before the plan; comment items are
  excluded, and key items and `StoredValue`s are read the same before and after the plan. `Targets` reads `Stored` and `Name`, which the plan doesn't
  change. **One difference, stated** (GLM r2 I-2): `ElsewhereScan` replaces a suspicious item with an `elsewhere` item on
  the same scalar (`ElsewhereScan.cs:121-125`). For an entry at a location whose value is suspicious and holds a stored
  or planned value, today's end-of-run `Attach` finds the `elsewhere` item (no K hit) and says `not-a-setting-key`;
  `Verdicts`, before the plan, sees the original item and says `never-suggest`, which is the truer reason. No existing
  fixture has this case. In both runs the value is never attached.
- **The rendering** **(B3b)**: `SettingShapes.Run` (`:303`, public, `vault` already optional, `:167-168`) gains two
  optional parameters, `IReadOnlyList<AttachVerdict>? verdicts = null` (null: no verdicts, so no attach notes or
  would-attach items) and `bool realRun = false`, and no longer calls `Attach`; `ExtractScan.Run` passes both, the
  verdicts after they are re-pointed (D5.11). It renders
  `attach-refused` notes from every verdict with a reason, as today. It renders `would-attach` items from verdicts with
  reason null **in a dry run only**; **a real run renders no `would-attach`**: each reason-null verdict there ends
  attached (D7's lines), `value-changed` (a note), reverted (D5.6, with its field notes), or withdrawn (D5.10, which
  renders nothing for it: its `elsewhere` item reports the span). Every existing `SettingShapes*`, `ExtractCommandTests`
  and invariant test stays green unchanged: the T72b corpus's marker target `old` (`ExtractInvariantTests.cs:314-315`)
  is a dead marker target in a fixture with entries, and it drops out of `AttachTargets`, but **no existing assertion
  counts it** (its would-attach floor is `> 0` over the whole corpus); no existing fixture with an entry has two sibling
  items of one secret. A difference is a stop and report.

### D3. Fill-time attach: the real run

In a real run, after D2 and before `PlannedIndex`, `ExtractScan.Run` calls `internal static void
AttachTentatively(List<ExtractItem> items, List<AttachVerdict> verdicts, IExtractVault vault)` (new, in
`ExtractScan`), which takes each verdict with `Reason` null:

1. **The MAC** (design "When it acts", reason 6): `vault.AttachMatches(entry, item.Value!)`; false replaces the verdict
   with one whose reason is `value-changed`, and the item keeps its ordinary outcome (converted, stored with a marker,
   and suggested again by the end-of-run suggestions, since it is still a stored candidate).
2. **Attached, tentatively:** the item's judgement is **replaced** with `Judgement with { Action = ItemAction.Attached,
   Reason = null, CapabilityUrlCause = false }` (MiMo r3 I2: a setting left in place with a reason, `marker-text` or
   `ambiguous-number`, is a candidate too, and an attached item must carry no reason: `ExtractRealRunInvariantTests.cs:218`
   pins `(Action is LeftInPlace) == (Reason is not null)`, and D7's `--json` has no `reason`). `ItemAction.Attached` is
   new, the last member of `ItemAction`; `Judgement.Stored` is then false (`Detection.cs:60`). The item's original
   judgement and its provisional name are kept aside (`ExtractItem.ProvisionalName`, internal: the judgement, name,
   secret name and `Reused` the naming loop gave it) and `Name`, `SecretName` and `Reused` cleared. So it carries no record (`ExtractFields.Carries`
   needs `Stored`), is no planned value, no plan candidate (`ExtractPlan.IsCandidate` needs `Converted`), and its span is
   never edited (I2 holds; I5 doesn't apply).
3. **One item, several entries:** two entries name the same location only if they are two spellings of one file (the
   design's case-insensitive Linux folder); `extract` matches only the exact real-path spelling (`:337`), and the loader
   refuses a duplicate `location` or `id` (`DetectionRulesFile.cs:412-418`), so at most one acts. If two verdicts with
   reason null ever name the same item, `AttachTentatively` throws `InvalidOperationException` (T72b's internal error,
   exit 1, nothing written): unreachable today, kept as defence in depth, pinned by a unit row.
4. Then D5 (the field plan) decides which attachments survive; an item with **none** left reverts (D5.6).

**A second occurrence in the run** (stated, conservative): the F pass (`ExtractScan.cs:202`) runs before the verdicts,
so a value that occurs twice in the run is an F hit on both and never-suggest on both; neither is attached.

`ItemAction.Attached` is handled explicitly by every `switch` and pattern over `ItemAction` (grep `ItemAction.` in
`TswapCore/` and `TswapCli/`; list each site in the commit message): `ExitCode` (`ExtractCommand.cs:366-374`) counts it
as neither left in place nor suspicious (unchanged code: it tests `LeftInPlace` and `Suspicious` only; say so in the
commit), `Counts` (D7), `ActionText` (`attached`), `ItemLine` (D7). A dry run never makes one.

**B3a's D1.6 is removed:** `ExtractScan.AttachNotInThisVersion` (`ExtractScan.cs:146-148`), its check (`:163-165`) and its
`ExceptionLines` entry (`ExtractReportTemplates.cs:312`, only that member of the line). See "Existing tests" for the tests
this touches.

**A file `changed` at write time** (B3a D10.1): its attached items stay `attached` (their span was never edited, and
`ExtractCommand.Apply` turns only `ExtractPlan.IsCandidate` items into `changed` ones, `:265-266`) and the fields are
already committed; the value they hold is the one read and MAC-checked. The next run checks again. Pinned by
`ChangedAtWrite`.

### D4. One label per edit: `FieldEdit.Who`

`FieldEdit` (`FieldEdits.cs:7`) gains `public FieldWho? Who { get; init; }`. `FieldEdits.Apply` stamps each changed entry
with `edit.Who ?? who` (the `who` parameter for every edit without one); its history keeps the replaced entry's own
`Who`, as today (`FieldEdits.cs:62-64`). A **behaviour-preserving**
change for every existing caller, since **no existing caller sets `Who`**: every `FieldEdits`, `FieldMerge`,
`FieldCommand` and vault test stays green unchanged. (A record's synthesised `Equals` compares every field, the
init-only `Who` included, so two edits that differ only in `Who` are unequal; nothing compares edits today.)
`PlannedRecord.ToString` prints names only. This is how one `SetValue` or `SetFields` (one staged write per name,
`VaultWriter.cs:420-424`) carries extract's own edits (`--by extract`) and each attachment (`--by extract:<id>`).

### D5. The field plan (design "Writing an operator-attached field")

`TswapCore/Extract/AttachFields.cs` (new):

```csharp
/// <summary>One surviving attachment. ToString prints "AttachedSetting".</summary>
public sealed record AttachedSetting(ExtractItem Setting, RedactedText TargetName, RedactedText Field)
{
    internal string RecordName { get; init; } = "";   // the target's SecretName
    internal FieldEdit Edit { get; init; } = null!;    // the edit appended to that record (with its Who)
}

internal static class AttachFields
{
    internal sealed record Result(List<AttachedSetting> Attached, List<ExtractItem> Reverted, List<ExtractNote> Notes);

    /// <summary>
    /// D5.1-D5.8 over the tentatively attached items, found in items by each verdict's Scalar (never by its Item
    /// reference); records is changed in place; a reverted item is replaced in items (D5.6).
    /// </summary>
    internal static Result Plan(List<ExtractItem> items, IReadOnlyList<AttachVerdict> verdicts,
        List<PlannedRecord> records, IExtractVault vault, PlannedIndex planned, FieldWho who,
        Func<string, FieldWho> attachWho, OutputRedaction redaction, bool secondPass);

    /// <summary>D5.10: withdraws every attachment of the given items from records and attached.</summary>
    internal static void Withdraw(IReadOnlySet<ExtractItem> settings, List<PlannedRecord> records,
        List<AttachedSetting> attached);

    /// <summary>
    /// Test seam: when set, Plan treats every attachment as field-kept in a call with secondPass true, and only there.
    /// secondPass changes nothing else in Plan: it only gates this seam.
    /// </summary>
    internal static bool SecondPassForTests;
}
```

`ExtractScanResult` gains `public IReadOnlyList<AttachedSetting> Attached { get; init; } = [];`. `ExtractRequest` gains
`public Func<string, FieldWho> AttachWho { get; init; }`, default `id => new("", null, false, false, "extract:" + id)`
(as `Who`'s default, `ExtractScan.cs:22`); the command passes `id => FieldWhoSource.Current(ctx, "extract:" + id)`.

The order in `ExtractScan.Run` (real run): naming loop → `Verdicts` → `AttachTentatively` (D3) → `PlannedIndex` →
`ExtractFields.Plan` → `AttachFields.Plan` (D5.1-D5.8, with D5.6's second pass) → `ExtractPlan.Build` →
`ElsewhereScan.Run` → D5.10 → the sort and the re-made items (`:280-291`) → D5.11 → `SettingShapes.Run`.

`AttachFields.Plan` takes each tentatively attached item **in `items`' order at that point**, which is the naming loop's
(`raw`, built by `Collect`, `ExtractScan.cs:452`: files in input order, then line, then column), not the later sort
(`:280-282`, which only adds the original index as a last tie-break; for these items the two orders agree). For each
item, for each of its verdict's `Targets` in the order `AttachTargets` gives:

1. **The attachment:** field name `SettingShapes.AttachFieldName(last key)`; value `FieldRules.NormaliseValue(item.Value)`;
   who `attachWho(entry.Id)`; a `TswapException` from it (`FieldWhoSource.ValidateBy`) is caught and becomes
   `field-skipped-label`.
2. **The record it goes to:** the target's `SecretName`. For an item target, its planned record (new or reused). For a
   marker target with no planned record yet, a new `PlannedRecord(name, IsNew: false, [])` is added (so B3a D9's planning
   window checks its write stamp like any reused record). Such a record also enters `ExtractPlan`'s `PlannedLookup`
   (`ExtractPlan.cs:320-324`), so its `Contains(name)` is true for a secret no marker of this run names; harmless
   (stated): the name is a live vault secret, and `Contains` only lets a marker fill.
3. **Own checks first**, each dropping only this attachment, with its note code: `field-skipped-name`
   (`FieldRules.ValidateName` refuses the name), `field-skipped-value` (`FieldRules.ValidateValue`), `field-skipped-label`
   (the `--by` label refused), `field-skipped-secret` (`FieldSecretCheck.Refusal(vault.Index, planned.Index, name, field,
   value)`). **Defence in depth** **(B3b)**: through a real run, the first three can't fire today (a setting key always
   has words, so `AttachFieldName` gives a valid name; every setting shape is printable ASCII, so `ValidateValue` passes;
   `extract:<id>` is 24 ASCII characters); they stay because `ExtractFields.Fits` treats a rule refusal as an internal
   error (`ExtractFields.cs:197-199`), and they are pinned by unit rows on `AttachFields.Plan`. `field-skipped-secret`
   was reachable through a key item's text or a `k8s-data` decoding (GLM r2 minor 10); D2 now gives never-suggest every
   planned text (GLM r3 minor 2), so that value is never-suggest in both runs and never reaches here: the check stays
   as defence in depth, pinned by `Skipped_Each` and by row `PlannedKeyText_NeverSuggest`.
4. **Ownership,** judged on the record **before this run** (`vault.Fields(name)`; none for a new record), comparing values
   after NFC: a live field of that name with label exactly `extract:<id>` is set to the value (an `Apply` of an equal
   value changes nothing, the steady state); a live field with any other label or none, or a delete marker of any label,
   is kept, note `field-kept` with `label` (the existing entry's `Who.By`, or none); no field: the first attachment in
   this order writes it, every later attachment of that field name to that record gets `field-name-collision`.
5. **The trial:** the record's own edits (from `ExtractFields.Plan`, already within the caps) plus its surviving
   attachments, through `ExtractFields.Fits(before, edits, who, name)`. While it fails, the attachments are dropped in
   reverse order, each with `field-skipped-cap`; the own edits always fit alone. No exception text is kept.
6. **An item with no surviving attachment reverts** (design "A value whose attachment is dropped … is converted, never
   left in place"). **An item with at least one surviving attachment stays attached to the surviving targets**
   (controller ruling, 2026-12-08, fail-closed): the design is written for one target, and converting the value as well
   as attaching it would put a planned secret value in a visible field, which `FieldSecretCheck` forbids. A reverted
   item gets back its provisional name and its **original judgement** (replaced in `items`): converted, or left in
   place with its reason and stored (an `ambiguous-number` or `marker-text` setting), the ordinary outcome
   `value-changed` also keeps. **`ExtractScan.Run` owns the settle**
   (MiMo r2 Important), with `planned` and `fields` as reassignable locals:

   ```csharp
   var attach = AttachFields.Plan(items, verdicts, fields.Records, vault, planned, request.Who, request.AttachWho, redaction, secondPass: false);
   if (attach.Reverted.Count > 0)
   {
       planned.Dispose();
       planned = new PlannedIndex(/* as :273-274, over items as the first pass left them */);
       fields = ExtractFields.Plan(items, vault, request.Who, planned);   // replaces the first pass's records and notes
       attach = AttachFields.Plan(items, verdicts, fields.Records, vault, planned, request.Who, request.AttachWho, redaction, secondPass: true);
       if (attach.Reverted.Count > 0)
           throw new InvalidOperationException("A second attach pass dropped an attachment.");
   }
   ```

   **Disposal** (GLM r3 minor 3): from its first creation (`:273`) to the `return`, `Run` holds `planned` under a
   `try`/`catch` that disposes whichever `PlannedIndex` it holds then and rethrows, so no exception in `Run` (the
   settle's own included) leaves a planned key unzeroed; on success the caller disposes it, as today. This also closes
   the same gap in B3a's single instance.

   So the new `PlannedIndex` is the one `ExtractPlan.Build`, `ElsewhereScan.Run` (`:279`) and the result's `Planned`
   get, and the new `fields.Records` and `fields.Notes` are the ones returned; the first pass's are never added to
   them. Only the last `attach` is kept. A reverted value is a new secret of its own (a reused or planned one would have been an F hit, never-suggest),
   so its record is new and is no attachment's target, and its value is contained in no other attached value
   (never-suggest's `ContainsAny`, `:233-235`, ran over every stored value): the second pass drops nothing more. If it
   does, the run stops with the `InvalidOperationException` above (internal error, exit 1, nothing written).
   `ExtractPlan.Build` runs **after** this settles, so a reverted item is planned and gets its marker like any converted
   one.
7. The surviving attachments' `FieldEdit`s (each with its `Who`) are appended to their records' `Edits` after the own
   edits, and each is an `AttachedSetting` (`TargetName` the target's rendered name, `Field` the field name through
   `redaction.Judged`, D5.8). `PlannedRecord` gains `internal RedactedText ShownName` and `internal RedactedText
   ShownPath` (the rendered name and the display path of the file of its first item, or of the setting for a
   marker-target record), and `ExtractWrite.Stage` uses them for the planning-window and `VerifyFailed` texts instead of
   `byName[record.Name]` (`ExtractWrite.cs:158-162`, which has no entry for a marker-target record).
8. **Every note** is an `ExtractNote` with `Code` the note code, `Reason` the same code (the positional member is
   non-nullable), `Name` the target's rendered name, and two new init properties `Field` (the field name through
   `redaction.Judged`, or `OutputRedaction.Generated("[field]")` when that is null) and `Label` (for `field-kept` with a
   label: the label through the vault matcher's `RedactName` (a `--by` label is free text), then
   `redaction.Judged`, or `OutputRedaction.Generated("[label]")` when that is null; null for none). `NoteLine`
   (`ExtractCommand.cs:532-543`) branches on `Code` for the seven field codes **before** it indexes `NoteTexts`, as it
   does for `consumers-skipped`.
9. Nothing of D5 runs in a dry run.
10. **An `elsewhere` hit inside an attached span drops the attachment** **(B3b, controller ruling 2026-12-08,
    fail-closed)**. An attached span is not a handled span for `ElsewhereScan` (`ElsewhereScan.cs:43`, which skips
    converted and left-in-place spans only), so a raw-text or cross-token hit there (B3a's stated residual class) gives
    an `elsewhere` item on the attached scalar. After `ElsewhereScan.Run`, every attached item whose `Scalar` is the
    `Scalar` (by reference) of an `elsewhere` item is removed from `items` (the `elsewhere` item takes its place, as it
    replaces a suspicious item) and `AttachFields.Withdraw` removes all its attachments: each edit from its record's
    `Edits`, and a marker-target record left with no edits is removed. The value is neither stored nor in a field; the
    span is left in place with its `elsewhere` item (exit 3). Field notes and drops of other attachments made before the
    withdrawal stand (conservative: a later attachment that lost a field name to a withdrawn one stays dropped with
    `field-name-collision`). **Residual, stated** (GLM r2 minor 3): a cross-token hit that **begins** in an earlier token
    and ends inside an attached span is reported on the earlier token (`ElsewhereScan.cs:152-155`), so D5.10 doesn't
    withdraw. It is bounded: no whole stored value is in the field, and the part inside the span is the operator-typed
    value, already in the file in plaintext. On JSON, D5.10 works through B4b's JSON branch of `ElsewhereScan` (its D7).
11. **Re-pointing** (after the items are re-made at `:291`; GLM r1 I-1): every reference D2-D5 hold to an item is to the
    item before `ExtractFields.Plan`, `ElsewhereScan` and `:291` replaced it with `with` copies. So, as `byScalar` does
    (`:292-297`), a lookup over the final `items` by `Scalar` (reference equality) re-points each verdict's `Item` and
    each `AttachedSetting.Setting` before `SettingShapes.Run` and the result use them: the one item of that scalar that
    is not an `elsewhere` item; **when the only item of that scalar is an `elsewhere` item** (it replaced a suspicious
    item, or D5.10 withdrew an attached one), the verdict re-points to it and keeps its reason (GLM r2 I-2); two
    non-`elsewhere` items of one scalar are an internal error. Each verdict's `File` and each field note's `File` take
    the final file (`byEntry[file.Entry]`, `:283-291`), since `TextReport` prints a note only when `n.File == file`
    (`ExtractCommand.cs:483`). `AttachFields`' notes join `fields.Notes` before the ordering at `:299-301`, so they are
    ordered and re-filed with them. `ExtractCommand.Apply`
    (`:254-277`) maps `Attached` as it maps `WouldAttach` (`Setting = map[a.Setting]`), so `AfterCommit` never meets a
    stale reference.

### D6. Staging

`ExtractWrite.Stage` is unchanged in shape: a new record's `SetValue` and a reused record's `SetFields` carry the
appended attachments; a marker-target record with edits gets `SetFields`; its planning-window check is a reused
record's (`writer.Record(name)` live with `Write` equal to `vault.WriteStamp(name)`). The staging trial
(`ExtractFields.Fits` over `writer.Fields(name)`) covers the attachments too; a different outcome is `VerifyFailed`, as
in B3a.

### D7. The report

Every new line is a `ReportTemplates` template, listed in `ReportTemplates.Lines` (so T72b's invariant test reads it)
in the same commit that first prints it; every hole goes through `OutputRedaction`; vault-derived text (a target name
from the vault, a label) through the vault matcher's `RedactName` first. **Split by task** (GLM r2 I-1): the text lines
of an attached item, the `value-changed` note, the field notes (`NoteLine`'s branch, `ItemLine`'s and `ActionText`'s
`Attached` cases) and the label's redaction are Task 3's, since Task 3's runs print them; the summary clause and the
`--json` members are Task 4's.

- **An attached item** (real run only), its item line (`ReportTemplates.Attached`) then one line per surviving
  attachment (`ReportTemplates.AttachedTo`), from `result.Attached`:
  - `  ✓ line <n>  <x>: kept in place as a setting (an operator rule; not stored)`;
  - `      attached to <x> as field <x>`.
- **`value-changed`:** an `attach-refused` note with reason `value-changed` and the design's text, `the value, or the
  vault key, differs from the one typed at rule add; if the setting is right, add the location again`, in
  `ReportTemplates.NoteTexts`.
- **Field notes**, template `ReportTemplates.FieldNote` = `  · line <n>  <x>: not attached to <x> as field <x> ({0})`,
  `{0}` from `ReportTemplates.FieldNoteTexts` (keyed by code):
  - `field-kept`: `that field there has another label (<x>) or was deleted, and tswap keeps it` (the hole the label,
    or the generated text `none`);
  - `field-name-collision`: `another rule's value took that field first`;
  - `field-skipped-name`: `the key doesn't make a valid field name`;
  - `field-skipped-value`: `the value can't be held in a field`;
  - `field-skipped-label`: `the rule's label can't be a field label`;
  - `field-skipped-secret`: `the value holds a stored or planned secret value`;
  - `field-skipped-cap`: `the secret's fields would be over their limits`.
  A note never changes the exit code.
- **Summary, real run:** `ReportTemplates.RealSummary` gains a `{5}` right after the converted parenthesis
  (`…same value as earlier in this run{4}){5}, <n> {0} left in place…`): `ReportTemplates.AttachedClause` = `, <n> kept as
  settings` when the count of attached items is above 0, empty otherwise, so every existing summary line is unchanged.
  The count is inserted in `numbers` (`ExtractCommand.cs:517-519`) right after the converted parenthesis's numbers
  (after `Run`, or after `Vault` when `c.Vault > 0`), only when the clause is printed. `BuildLines`
  (`ExtractReportTemplates.cs:223-231`) passes `RealSummary` a sixth argument from `["", AttachedClause]` (an innermost
  loop for `RealSummary` only; `Summary` keeps its five), so `string.Format` never meets a missing argument and `Lines`
  holds both real summaries. The dry-run summary is unchanged (a dry run attaches nothing).
- **`--json`:** an attached item is one `ExtractItemJson` per `AttachedSetting` with `action` `attached`, `name` the
  target, `field`, and no `cause`, `reused` or `reason` (design: "one item per target"); its own ordinary item is not
  printed (the value is neither converted nor left in place). `ExtractNoteJson` gains `Field` and `Label` init
  properties (omitted when null, `CliJson.cs:93`); `code` takes the seven codes above (their `reason` member is null);
  `reason` takes `value-changed` on `attach-refused`. No new summary member **(B3b)**: the attached count is the number
  of distinct attached locations among `items`; a new member would change `ExtractInvariantTests.Properties["summary"]`.
- Nothing changes in a dry run's text or `--json`, except that `would attach` lines name only live, distinct targets
  (D2).

## Tasks

Entries in every test are planted directly in the rules file through `RulesSeams` over `FakeRulesFileSystem`, as B3a's
tests plant them (`ExtractRealRunTests.cs:140-142`), with a real MAC from `AttachMac.Compute` over the test vault's key
(`RecordVaultTestSupport.VaultKey`). An entry names a POSIX real path, so **every row with an applied entry is
`[UnixFact]`** (on Windows `AttachEntry.LocationReason`, `AttachEntry.cs:71`, refuses `{f.Root}/a.yaml`, the rules file
is invalid and the run exits 1); the rest run everywhere.

### Task 1: `K_attach`, `value_mac`, `IExtractVault.AttachMatches`

Files: `TswapCore/Keyring/RecordKeyDerivation.cs`, `TswapCore/Extract/AttachMac.cs` (new), `ExtractVault.cs`,
`ExtractScan.cs` (`VaultForTests` only), `TswapCli/ExtractVaultView.cs`, `TswapCli/Commands/ExtractCommand.cs` (the
derivation); tests `TswapTests/Extract/AttachMacTests.cs` (new).

Write the tests, run them and quote the failures, then write the code (D1).

| Test | Input | Expected |
|---|---|---|
| `AttachKey_KnownAnswer` | `K_v` = `00..1f` | D1's `K_attach` |
| `Mac_KnownAnswers` | D1's three values, `id` `0123456789abcdef` | D1's three MACs |
| `Mac_OtherVaultKey` | `K_v` = `01..20`, `bearer` | D1's other MAC, and not equal to the first |
| `Mac_Nfc` | `e` + U+0301 and U+00E9 (C# escapes) | equal MACs |
| `Mac_IdForm` | `id` `0123456789ABCDEF`, `0123`, 17 hex | `ArgumentException` each |
| `Matches_FixedTime` | an entry with the right MAC, one with a MAC differing in its last hex digit | true, false |
| `Matches_MalformedMac` | an `AttachEntry` built directly (bypassing `Parse`) with `ValueMac` of 63 hex, 64 with an upper-case digit, 64 with a `g`; and one with the right MAC but `Id` `0123456789ABCDEF` | false each, no exception |
| `EmptyVault_NeverMatches` | `ExtractVault.Empty.AttachMatches` | false |
| `DryRun_HasNoAttachKey` [UnixFact] | an applied entry; `ExtractScan.VaultForTests = v => v.AttachMatches(entry, "x")`; `--dry-run` | internal error text, exit 1 |
| `KeyZeroed` | `AttachMacKey` after `Dispose` (an internal accessor) | all zero |
| `NoValueInRulesFile` | an entry made by `Compute` for `bearer` | the JSON holds no `bearer`, no SHA-256 of it in hex or base64 |

Break-it-once: change the info label to `tswap-extract-attach-v2` → `AttachKey_KnownAnswer` fails; drop the `0x00` →
`Mac_KnownAnswers` fails; drop the length check in `Matches` → `Matches_MalformedMac` throws.

### Task 2: per-edit `Who`

Files: `TswapCore/Fields/FieldEdits.cs`; tests in `TswapTests/FieldEditsWhoTests.cs` (new).

Write the tests, run them and quote the failures, then write the code (D4).

| Test | Input | Expected |
|---|---|---|
| `EditWho_Wins` | two edits, the second with `Who` label `extract:0123456789abcdef`, `who` label `extract` | entries' `Who.By` `extract` and `extract:0123456789abcdef`; history pushes carry the replaced entries' own who |
| `NoEditWho_Unchanged` | every existing `FieldEdits` test | unchanged (the suite) |
| `CapsUnchanged` | 64 live fields plus one new edit with a `Who` | refused as without it |

Break-it-once: use `who` for every edit → `EditWho_Wins` fails.

### Task 3: fill-time attach and the field plan (verdicts, MAC, `Attached`, D1.6 removed, D5, D6)

**Tasks 3 and 4 of the first draft are merged (GLM r1 I-3)**: with the verdicts alone, a commit would set `Attached` and
write no field, a value neither stored nor in a field (an IA violation), even though the suite stayed green. Merged,
every commit keeps IA's property. Its commit message names both break-it-once checks.

Files: `TswapCore/Extract/SettingShapes.cs`, `ExtractScan.cs`, `AttachFields.cs` (new), `ExtractFields.cs`
(`PlannedRecord` shown name and path), `Detection.cs` (`ItemAction.Attached`), `TswapCli/Commands/ExtractCommand.cs` (the
switches, `Apply`, `AttachWho`, and D7's text half: `ItemLine`, `ActionText`, `NoteLine`), `TswapCli/ExtractWrite.cs`
(`Stage`), `TswapCli/ExtractReportTemplates.cs` (D1.6's member of `:312` gone; `Attached`, `AttachedTo`, the
`value-changed` entry of `NoteTexts`, `FieldNote`, `FieldNoteTexts`, all listed in `Lines`); tests `TswapTests/Extract/AttachRunTests.cs` (new: real `extract` on a `FleetMachine` vault with
`RulesSeams` over `FakeRulesFileSystem`, platform Linux, and Mac where marked) and `TswapTests/Extract/AttachFieldsTests.cs`
(new: the same harness, and unit rows calling `AttachFields.Plan` or `ExtractScan.AttachTentatively` directly where
marked "unit").

Write the tests, run them and quote the failures, then write the code (D2, D3, D5, D6, and D7's text half). Every row
but the unit ones and `Windows_NoAttach` is [UnixFact].

**`AttachRunTests`:**

| Test | File and entry | Expected |
|---|---|---|
| `Attaches` | `token: q9z-secret-1\ntoken_url: https://auth.example.com/oauth/token\n`, entry at `token_url@1` with the right MAC | `token` converted; `token_url` attached: span unchanged (bytes), not in the vault (no secret named `…token_url`), exit 0; field `token_url` on `a-token` with `--by extract:<id>` (`field show --history`) |
| `Attaches_MacOs` | the same, platform Mac | the same |
| `ValueChanged` | the same, entry MAC of another value | `token_url` converted and stored, suggested with a rule line, note `attach-refused`/`value-changed`, no field |
| `OtherVaultKey` | entry MAC made under another `K_v` | `value-changed` |
| `EachRefusal` | one entry per reason: `not-in-file`, `not-a-setting-key` (non-K key, and K under an exclusion), `never-suggest` (V, a stored value, a planned value), `no-shape`, `no-target` | that note; the value's ordinary outcome; no field |
| `NeverSuggest_BlocksEvenWithTheRightMac` | the entry made (right MAC) for `https://auth.example.com/oauth/token`; then that same value stored in the vault as another secret `other` (as if stored after `rule add`); a real run | `never-suggest` note; not attached; the value converted reusing `other` (`reused: vault`); no field |
| `EncodedSecret_NeverSuggest` | vault holds `deep-hidden-token-77`; two rows: `token_url: https://auth.example.com/deep%2Dhidden%2Dtoken%2D77` (percent-encoded) and the value with U+200B after `deep` (C# escape, format-stripped copy), each with the right MAC | `never-suggest` note each; not attached; no field |
| `ElsewhereInAttachedSpan_Drops` | vault holds a secret whose value runs from inside the setting's span into the next token (start: `oauth/token  # zz-note-91` against `token_url: https://auth.example.com/oauth/token  # zz-note-91`), right MAC; if B6's matcher reports no hit for that spelling, use another cross-token spelling that it does report and name it in the commit message | no field written, no attachment in `--json`; one `elsewhere` item at `token_url` naming that secret; the span unchanged; the value not stored; exit 3 |
| `MarkerTarget_Live` | `token: ""  # tswap: s1` beside `token_url` (vault holds `s1`) | attached to `s1`; field written on `s1` |
| `MarkerTarget_Deleted` | the same, `s1` deleted | `no-target`; dry run lists no `would attach` to `s1` |
| `MarkerTarget_Absent` | the same, the vault never held `s1` | `no-target`; the run completes (no planning-window refusal), `token_url` converted; the dry run's suggestion for `token_url` still lists its rule line (suggestions keep `Targets`) |
| `MarkerTarget_Burned` | `s1` burned | attached |
| `MarkerTarget_Previous` | `# tswap: s1:previous` | not a target |
| `TwoSiblingsOneSecret` | `a_token: Zq9-same\nb_token: Zq9-same\ntoken_url: https://auth.example.com/t\n`, right MAC | attached once to the one secret; no `field-name-collision` |
| `DryRun_NeverChecksMac` | wrong MAC, `--dry-run` | `would attach (if …)` as B3a, no `value-changed` |
| `RealRun_NoWouldAttach` | `Attaches`, text and `--json` | no `would attach` line, no `would-attach` item |
| `SteadyState` | `Attaches`, then the same run twice more | each run: attached, field unchanged (no new history entry), the span unchanged, exit 0 |
| `NewTarget_SameValue` | after `Attaches`, a copy of the work tree elsewhere | the copy's entry doesn't match (another real path): no `would attach`, stored |
| `SwappedAfterRuleAdd` | entry for value A, file holds B | `value-changed` |
| `ChangedAtWrite` | `Attaches` with `ExtractWrite.BeforeRereadForTests` appending a line to the file | the file `changed` (B3a's text); `token_url` still `attached`; the field committed; exit as B3a's `ChangedDuringRun` gives |
| `EntryRemoved_NextRunConverts` | `Attaches`, then the entry removed from the rules file, then a real run | `token_url` converted and stored with a marker; the field from the first run unchanged |
| `PlannedKeyText_NeverSuggest` | (a) a Kubernetes Secret whose `data:` holds `other: ` + base64 of `auth.example.com` (stored, left in place as `k8s-data`, its decoded value planned) and whose `stringData:` holds `token: q9z-secret-2` and `token_url: https://auth.example.com/oauth/token`; (b) a stored key item's text in the setting value, the same way; entries with the right MAC; if B3a stores neither text as described, use another planned key or `k8s-data` text a shaped value can hold and name it in the commit message | both runs: note `never-suggest`, no field, `token_url` converted; the dry run prints no `would attach` and no rule line for it |
| `AttachedWithReason_Cleared` | `token: q9z-secret-3\ntoken_ttl: 0123\n` (`token_ttl` left in place as `ambiguous-number`), entry with the right MAC over `0123`; and `token: q9z-secret-4\ntoken_url: https://a.example  # tswap: x\n` (`marker-text`) | `token_ttl` (and `token_url`) `attached`; in `--json` its item has `action` `attached` and no `reason`; every item satisfies `(Action is LeftInPlace) == (Reason is not null)`; the span unchanged; field written |
| `ElsewhereReplaced_Verdict` | an entry at a location whose value is suspicious and holds a stored value (an `elsewhere` item replaces the suspicious one) | the note `never-suggest` (D2's stated difference), no exception, no field, in both runs |
| `Windows_NoAttach` [WindowsFact] | the same file, no rules file | `token_url` stored, rule line `(operator rules aren't applied here: not supported on Windows)` |
| `NoValueInOutput` | every row | I4 over stdout, stderr, `--json` |

**`AttachFieldsTests`:**

| Test | Setup | Expected |
|---|---|---|
| `Stem_And_AllTargets` | `db_password: Zq9-x1\napi_token: Zq9-y1\ndb_password_length: 12\n` (stem `db password`); and `a_password: Zq9-x2\nb_token: Zq9-y2\ntoken_ttl: 300\n` (stem `token`, which no target starts with) | `db_password_length` on `db_password`'s secret only; `token_ttl` on both |
| `TrTr_FieldName` | `CultureInfo.CurrentCulture` set to `tr-TR`; key `TOKEN_URI` | field `token_uri` (no dotless i) |
| `Reserved_Name` | repository `key_words` `["expires"]`; `auth: {token: Zq9-x3, expires: 30}` | field `setting-expires` |
| `Ownership_SameLabel` | the record already has `token_url` by `extract:<id>` with another value | set to the file's value |
| `Ownership_OtherLabel` | `token_url` by `ops` | kept, note `field-kept` with label `ops`; the value converted when it has no other target |
| `Ownership_DeleteMarker` | `token_url` unset (a delete marker) | `field-kept`, label none |
| `Collision` | two entries, two settings with one field name onto one record | first writes, second `field-name-collision` |
| `Skipped_Each` (unit) | `AttachFields.Plan` over crafted verdicts: a field name `ValidateName` refuses (an item whose last key is 65 `-`: `AttachFieldName` gives the empty name), a value with U+200B (C# escape), an `attachWho` that throws `TswapException`, a value holding a stored value | `field-skipped-name`, `-value`, `-label`, `-secret`; no exception text in any note |
| `Skipped_Cap` | target at 64 live fields | `field-skipped-cap`; own edits kept |
| `Cap_ReverseOrder` | two attachments, room for one | the second dropped |
| `Reverts_WhenAllDropped` | the only attachment `field-kept` | the value converted with its provisional name, stored with a marker, `consumers` recorded |
| `StaysAttached_WhenOneSurvives` | two targets, one `field-kept` | attached to the other; not stored |
| `NoExceptionText` | every drop | no `FieldEdits` message in output |
| `MarkerTargetRecord_Staged` | `MarkerTarget_Live` | `SetFields` on `s1`; planning window: a seam gives `s1` a field after the unlock → the planning-window text naming `s1`, exit 1, nothing written |
| `OneWrite_TwoLabels` | a new secret with `consumers` and an attachment | one record write; `consumers` by `extract`, the field by `extract:<id>` |
| `SecondPass_DropsNothing` | `AttachFields.SecondPassForTests = true` over `Reverts_WhenAllDropped` plus one more attached item | internal error, exit 1, nothing written |
| `TwoVerdictsOneItem` (unit) | `ExtractScan.AttachTentatively` with two reason-null verdicts for one item | `InvalidOperationException` |
| `RePointed_AfterSort` | `Attaches` with an `elsewhere` item and a converted item earlier in the file (so `:291` re-makes every item) | the run completes without an exception in `AfterCommit` (exit 3, from the `elsewhere` item left in place, GLM r3 minor 1; no `PartialLine`), and the attached lines and every note are printed (a note re-filed to the final file) |
| `Text_Attached` | `Attaches` | exact item lines: `  ✓ line 2  token_url: kept in place as a setting (an operator rule; not stored)`, then `      attached to a-token as field token_url` |
| `Text_Notes` | each D7 note's case | its exact line (`value-changed` and the seven field codes), `field-kept` with and without a label |
| `Label_Redacted` | a `field-kept` label equal to a stored value | the label redacted |
| `Templates_Listed_Text` | every row above | every line printed is in `ReportTemplates.Lines` (T72b's invariant reader) |

Break-it-once: skip `AttachMatches` → `ValueChanged` fails (attached); skip the ownership check (D5.4) →
`Ownership_OtherLabel` fails (the field overwritten); write the label `extract` on attachments →
`OneWrite_TwoLabels` and `SteadyState` fail; print the label raw → `Label_Redacted` fails; drop the live filter → `MarkerTarget_Deleted` and
`MarkerTarget_Absent` fail; scan only the value in `NeverSuggest` → `EncodedSecret_NeverSuggest` fails (attached); skip
D5.10 → `ElsewhereInAttachedSpan_Drops` fails (field written); drop the reverse order (drop first) → `Cap_ReverseOrder`
fails; skip the revert → `Reverts_WhenAllDropped` fails (the value neither stored nor attached: IA); skip the re-pointing
→ `RePointed_AfterSort` fails; keep the judgement's reason in D3.2 → `AttachedWithReason_Cleared` fails; leave key texts
out of never-suggest's `others` → `PlannedKeyText_NeverSuggest` (b) fails (`would attach` in the dry run).

### Task 4: the report

Files: `TswapCli/ExtractReportTemplates.cs` (`RealSummary`, `AttachedClause`, `BuildLines`),
`TswapCli/Commands/ExtractCommand.cs` (the summary numbers, `Json`), `TswapCli/CliJson.cs`; tests
`TswapTests/Extract/AttachReportTests.cs` (new). Every row with an applied entry is [UnixFact];
`Summary_NoClauseWithoutAttach` and `Templates_Listed` run everywhere. Until this task, an attached item's `--json` is
its one ordinary item with `action` `attached` (Task 3's `ActionText`); this task makes it one item per attachment.

Write the tests, run them and quote the failures, then write the code (D7's summary and `--json` half).

| Test | Expected |
|---|---|
| `Summary_Attached` | `Attaches`' summary line with `, 1 kept as settings` in its place and every number after it unchanged; with `Vault > 0` too |
| `Json_Attached` | one `attached` item per target with `name`, `field`; no ordinary item for that location; no `reused`, `cause` or `reason` |
| `Json_Notes` | each code; `field`; `label` only on `field-kept` with one; `reason` null on the field codes |
| `Summary_NoClauseWithoutAttach` | any B3a fixture: the summary line unchanged |
| `Templates_Listed` | `ReportTemplates.Lines` and T72b's invariant reader: both real summaries listed |

Break-it-once: insert the count at the end of `numbers` → `Summary_Attached` fails; print the ordinary item as well →
`Json_Attached` fails.

### Task 5: the invariant (IA)

File: `TswapTests/Extract/ExtractRealRunInvariantTests.cs`. The generator gains, for `i % 20 == 9` (20 of 400 cases)
**and only when `!OperatingSystem.IsWindows()`** (as T72b's corpus guards its entries, `ExtractInvariantTests.cs:373-385`;
on Windows the case plants nothing extra and the IA floors are not checked), **a YAML document of its own, appended
last** (GLM r2 minor 1, MiMo r2 minor 2): `---\ntoken: Zq9-at-<i>\ntoken_url: https://auth.example.com/oauth/token\n`,
so its only target is that `token` (the case's own `token: {values[0]}` line, `:61`, stays, with the run reuse it
plants), and an entry at `token_url@<d>`, `<d>` that document's number (1, plus 1 when `i % 8 == 1`, plus 2 when
`i % 9 == 4`, the documents `Generate` appends before it). Half (`i % 40 == 9`) with the right MAC (attached), a
quarter (`i % 80 == 29`) with a wrong one (`value-changed`), a quarter (`i % 80 == 69`) whose target already exists:
`Plant` ingests `Zq9-at-<i>` as `at-target` and sets its field `token_url=https://old.example.com/x` with `--by ops`
before the run, so the run reuses `at-target` and finds the field under another label (`field-kept`, reverted). The
setting value occurs once in the case. Every planted case is odd, so it runs with `--json` (the generator's choice); IA
reads `--json`, and Tasks 3 and 4 pin the text lines. The setting values and `Zq9-at-<i>` are added to the I4 list
(`:266-268`; GLM r3 minor 4).

Invariant added, **IA** (the design's I8): every K hit is stored with a marker unless an applied entry attaches it (or
an `elsewhere` hit withdrew it, D5.10: then it is left in place as `elsewhere`); every attached value's span is
byte-identical and the value is in no record (`FieldSecretCheck.Holders(index, value)` is empty, the index built from the
vault as `FieldSecretCheckTests.Stored` builds it, `:46-50`); no field is written but through an entry (every field with a
label starting `extract:` names an entry's `id`); no suggested value meets a never-suggest cause. Floors (a counter at
zero fails; Linux and macOS only): `attached` ≥ 8, `value-changed` ≥ 4, `field-kept` ≥ 4 (the plantings give 10, 5 and
5). Write it, run it, quote the failures. Break-it-once: let an attached item also be stored → IA fails.

### Task 6: docs (before the JSON commit)

Files: `docs/commands.md` (the `extract` sections: attach in a real run, the attached lines, `value-changed`, the field
notes, the summary clause; the sentence saying a real run with an `attach-setting` entry refuses, `:1263-1265` at
25792a4, removed from whatever "In this version" paragraph B4b left; `:1338`'s "not in this version" stays until B3c),
`docs/security-model.md` (the attach paragraph: the MAC, the online test, what a field discloses, never-suggest over
the decoded copies, and that an `elsewhere` hit in an attached span drops the attachment), `TswapTests/Docs/us-spellings-allowed.txt`
if needed. The security-model paragraph also states (GLM r2 minors 3 and 8, MiMo r2):
- the two residuals: a cross-token hit that begins before an attached span and ends inside it doesn't withdraw the
  attachment (the field then holds only the operator-typed value, already in the file in plaintext); and the decoded
  copies are not composed, so a doubly encoded stored secret attaches if the operator typed that spelling;
- **a field outlives its entry**: removing the entry stops future attaching, and the next run converts the value, but
  the field written earlier keeps it (design `:1093`, "can't take back what a field has already shown"); the field is
  then a stored secret's value in a visible field until unset. The same follows whenever a later run converts the value
  while the field stays (GLM r3 minor 6, design `:1215-1228`): after a clone moves without `rule move` (the entry no
  longer matches), or on a machine where the operator rules aren't applied (Windows, an unverified or ignored rules
  file);
- a marker target the vault doesn't hold yet attaches nothing (D2's deviation): a run before the target exists
  converts the value and ends the attach, so the operator adds the location again after the take-back. **Restate D5.6, not the design's
single-target sentence** (`:1149-1150`): a value whose attachments are all dropped is converted; one with a surviving
attachment stays attached to the survivors. The test: the existing doc-link, command-reference and spelling tests pass.
No security advisory or CVE id.

## Platforms

CI runs the unit suite on Linux, macOS and Windows. Rows are marked [UnixFact] or [WindowsFact] as stated; the rest run
everywhere.

- **Linux:** everything.
- **macOS:** fill-time attach works (rules are applied on the file checks, design "Platforms"): Task 3's
  `Attaches_MacOs`; every [UnixFact] row runs.
- **Windows:** no operator rules file, so no entry applies: a real run stores every setting as a secret and prints the
  "not applied here" rule line (`Windows_NoAttach`, run in Windows CI). Rows with entries are [UnixFact]; Task 5's
  plantings and floors are skipped there. This is the owner's Windows compromise: it works, it is tested, and it
  attaches nothing.
- Line endings, paths and case rules as B3a's "Platforms" section.

## JSON: after merging B4b

B4b (D9) leaves attach for JSON to whichever of B3b and B4b merges second; B4b merges first (controller, 2026-12-08), so
**B3b does this work, in one commit of its own after Task 6 and before the full run**, on the tree with B4b merged.
Attaching works on items and key paths, never on the file text, so the fill-time code is format-agnostic
(`SettingShapes.Markers` already has its JSON branch, `:302-305`), with one exception: D5.10 sees a JSON span only
through B4b's JSON branch of `ElsewhereScan` (B4b D7), pinned by the last row below.

1. **Rows** in `TswapTests/Extract/ExtractJsonRealRunTests.cs` (B4b's Task 3 file), each [UnixFact], each with the right
   MAC unless said:
   - `Attaches_Json`: `{"auth": {"token": "q9z-secret-1", "token_url": "https://auth.example.com/oauth/token"}}`, entry
     at `<real path>/app.json#auth.token_url@1`: attached, the file's bytes at that value unchanged, the field written
     with `--by extract:<id>`;
   - `ValueChanged_Json`: the same, the MAC of another value: `value-changed`, converted, stored;
   - `MarkerTarget_Json`: `{"auth": {"token": "# tswap: s1:json", "token_url": "https://auth.example.com/t"}}`, the vault
     holding `s1`: attached to `s1`;
   - `AttachedNumber_Json`: `{"db": {"password": "Zq9-db-1", "password_pool_size": 12}}` (GLM r3 I1: the key needs a K
     word, `password` in `KeyWords.BuiltInWords`, and a last word in `SettingShapes.SettingWords` and `NumberWords`,
     `size`; `pool_size` has neither K word nor item), the MAC computed over the token text `12`: attached (the MAC
     input is the number's token text, `item.Value`), the bytes `12` unchanged, field `password_pool_size` = `12`, on
     `password`'s secret (the stem `password pool` matches no target, so all targets);
   - `EscapedString_Json`: `"token_url": "https:\/\/auth.example.com\/oauth\/token"` (the bytes `\/` written with
     `File.WriteAllBytes`), the MAC computed over the **decoded** `https://auth.example.com/oauth/token`: attached; the
     file's bytes unchanged, `\/` included; the field holds the decoded value;
   - `ElsewhereInAttachedSpan_Drops_Json` (GLM r2 minor 6), in `ExtractJsonRealRunTests.cs` with the input shape of
     B4b's `CrossTokenHit` (`ElsewhereJsonTests.cs`; MiMo r3 minor 2): the JSON form of Task 3's
     `ElsewhereInAttachedSpan_Drops`, a stored value starting inside the attached string's span: no field, an
     `elsewhere` item at that location, exit 3.

   **How they join B4b's sweeps** (GLM r3 I2, against B4b as merged, 07b3d73): each row is its own `[UnixFact]` test,
   and the first five also join `Rows()` (`ExtractJsonRealRunTests.cs`, the list `DryRun_SameExit` and
   `NoValueInOutput` iterate) with a `Setup` that plants the entry (`f.Rules.WithFile(…)` with
   `AttachMac.Compute(AttachMacKey.Derive(f.VaultKey), id, value)`, and the vault secrets the row needs), skipped on
   Windows (`if (!OperatingSystem.IsWindows())`, so there the row is a plain conversion and its dry and real runs
   still agree). Their listed values are the secrets and the setting values, never `12` (too short for a form check,
   and it is the number on its own line). Each dry run's exit equals its real run's: attached, `value-changed` and
   the reverted cases all exit 0 both ways. `ElsewhereInAttachedSpan_Drops_Json` does **not** join `Rows()`: its dry
   run converts the setting, which makes its span handled, so the cross-token hit is skipped (exit 0), while the real
   run attaches and gets the `elsewhere` item (exit 3); the difference is the behaviour under test.
2. **IA in B4b's JSON generator** (`ExtractJsonRealRunInvariantTests.cs`, B4b's Task 4): the same moduli as Task 5, for
   `i % 20 == 9` and only when `!OperatingSystem.IsWindows()`. The pair `"token": "Zq9-at-<i>"` and
   `"token_url": "https://auth.example.com/oauth/token"` goes **in one object of its own**, written as one extra member
   `"attach_case": {…}` of the case's top-level object (GLM r2 I-3). `i % 20 == 9` gives `i % 4 == 1`, so the
   position is `nested` (`Positions[1]`), never the document root (GLM r3 minor 9). The member is one `Entry` on a line
   of its own carrying **two `Expect.Item` plants** (`"attach token"`, `"attach setting"`), in all three quarters
   (GLM r3 I2, MiMo r3 minor 3): its line then has two items whatever the outcome (the token converted or reused, the
   setting attached, `value-changed` or reverted), which is what B4b's I1 counts. The setting value is written once and is **never among the case's repeats** (a repeat is an F hit, so
   never-suggest). The entry is at the pair's JSON location (`…#attach_case.token_url@1`). Half right MAC (attached), a
   quarter wrong (`value-changed`), a quarter a target that already holds the field under another label (`field-kept`,
   reverted; planted as Task 5 plants it); when `i % 80 == 49` (5 of the attached cases) the value written escaped
   (`\/` for each `/`). The invariant **IA**, word for word as Task 5's; the setting values and `Zq9-at-<i>` added to
   `c.Secrets` (B4b's I4 and I7 list; GLM r3 minor 4). **B4b's I1 needs no change** (GLM r3 I2): it compares item counts
   per line and the suspicious count, names no outcome, and its `(Action is LeftInPlace) == (Reason is not null)` holds
   for an attached item (D3.2). Floors (Linux and macOS only):
   `attached` ≥ 8, `value-changed` ≥ 4, `field-kept` ≥ 4, an escaped attached value ≥ 2. B4b's own I8 (the frozen-copy
   check) keeps its name.
3. **B4b's `AttachEntries_StillRefused`** is deleted: "Existing tests" item 4.
4. **Break-it-once** (GLM r3 minor 5): compute the MAC over the escaped text (`https:\/\/…`) → `EscapedString_Json`
   fails (`value-changed`); skip D5.10 for JSON items → `ElsewhereInAttachedSpan_Drops_Json` fails (field written).
5. **Docs** (GLM r3 minor 5; Task 6 ran before this commit): `docs/commands.md` gains one sentence that attach works in
   JSON files too, the MAC over the decoded string (a number: its token text), the file's bytes unchanged.

B3c has its own JSON rows for `rule add`.

## Existing tests

**Needing the owner's sanction** (B3a's brief removes D1.6 "until B3b" and sanctions no B3b test change; the controller
is asking the owner; the commit that makes each change names it as "owner-sanctioned <date>"):

1. `ExtractRealRunTests.AttachEntries_Refused` (`:144-159`): deleted; the refusal it pins is removed (D3). Task 3's
   `Attaches` replaces it.
2. `ExtractRealRunTests.AttachEntries_DryRunReports` (`:160-175`): its assertion `Assert.DoesNotContain(
   ExtractScan.AttachNotInThisVersion, run.Err)` (`:173`) is removed (the constant no longer exists); its other
   assertions stay. **Option for the owner** (GLM r1): replace it with `Assert.Empty(run.Err)`, which keeps the intent
   more strongly; not applied unless the owner chooses it.

**Input only (controller ruling requested, as for B3a's `StderrTemplatesTests`):**

3. `StderrTemplatesTests.ExceptionLines_EachProduced_NoneExtra`: the producer block for `AttachNotInThisVersion`
   (`StderrTemplatesTests.cs:188-195`) removed. Its assertion (every template produced, none extra) is unchanged.

**B4b's tests, in the JSON commit** (against B4b as merged, 07b3d73; GLM r3 I2):

4. `ExtractJsonRealRunTests.AttachEntries_StillRefused` (`:277-292` at 48e6e1d, the same code as 07b3d73): deleted; the
   refusal it pins is removed (D3). `Attaches_Json` replaces it. **Needs the owner's sanction**, as items 1 and 2.
5. `ExtractJsonRealRunTests.DryRun_SameExit` and `NoValueInOutput`: **no change**. They iterate `Rows()`, which never
   held `AttachEntries_StillRefused`; five new rows join `Rows()` (the JSON section), which is new input under the
   unchanged assertions. No sanction needed.
6. `ExtractJsonRealRunInvariantTests`' I1: **no assertion change** (it counts items per line; the generator's two new
   `Expect.Item` plants are input). No sanction needed.

**Unchanged:** `ExtractRuleCommandTests.RuleAddAttachSetting_RefusesInThisVersion` and the `not-in-this-version` rows
stay green (B3c changes them); `SettingShapesTests.Targets` (D2). **Every existing `SettingShapesTests` and
`ExtractCommandTests` fixture with entries keeps its dry-run output** after the verdicts move before the plan (D2): the
existing suite is the check (MiMo r3 minor 4: this was listed as a row, `VerdictsBeforePlan_Same`, but it is a property
of the unchanged suite, not a new test). **Setup, not assertions:** fixtures that need an attach
key get `RecordVaultTestSupport.VaultKey`. Any other assertion that would change is a stop and report.

## File ownership

| File | B3b |
|---|---|
| `TswapCore/Keyring/RecordKeyDerivation.cs` | `DeriveAttachKey` |
| `TswapCore/Extract/AttachMac.cs`, `AttachFields.cs` | new |
| `TswapCore/Extract/ExtractVault.cs`, `ExtractScan.cs`, `SettingShapes.cs`, `ExtractFields.cs`, `Detection.cs` (`ItemAction`) | edits |
| `TswapCore/Fields/FieldEdits.cs` | `FieldEdit.Who` (D4) |
| `TswapCli/Commands/ExtractCommand.cs`, `ExtractWrite.cs`, `ExtractVaultView.cs`, `ExtractReportTemplates.cs`, `CliJson.cs` | edits |
| `docs/commands.md`, `docs/security-model.md` | Task 6 |
| `TswapTests/…` | the new files above; the changes under "Existing tests"; Task 5's generator |

B4b merges first and edits `ExtractScan.cs`, `ExtractCommand.cs`, `ExtractReportTemplates.cs`, `ExtractRealRunTests.cs`
and `StderrTemplatesTests.cs` too; `ExtractReportTemplates.cs:312` was **one line** holding both `AttachNotInThisVersion`
and `JsonNotInThisVersion(0)`, and B4b removes its member, so B3b removes only `AttachNotInThisVersion` from what remains.
B3b merges `origin/main` first (header) and resolves there; it changes none of B4b's rules beyond the JSON section's
named test changes; B4b is on `main` at 07b3d73. The JSON commit also edits B4b's `ExtractJsonRealRunTests.cs` and
`ExtractJsonRealRunInvariantTests.cs`.

## Out of scope

- `rule add|move attach-setting`, the terminal and the process checks (B3c).
- Automatic attach (#513); non-K setting keys; new setting words or shapes.
- B4b's JSON plan (only the JSON section's attach work); B5a, B5b, B7.

## Checks for the controller

Manual, after the build, on the spare test machine (Linux 6.17 or later, outside any container; never the owner's keys):

1. A root-owned rules file with an entry written by a small script (`AttachMac.Compute` over the test vault's key, as
   the tests do), then a real run over a copy of a chart: the value attached, the field on the secret
   (`tswap field show NAME --history`: `--by extract:<id>`), the file unchanged at that value; then the value changed:
   `value-changed`, stored, suggested.

## Questions for the owner

1. **Sanction** for "Existing tests" items 1 and 2 (the controller is asking), and whether item 2 takes
   `Assert.Empty(run.Err)` instead of a plain removal.
2. **Sanction** for "Existing tests" item 4 (B4b's `AttachEntries_StillRefused` deleted). Items 5 and 6 change no
   assertion and need none.

## Amendment history

- 2026-12-08: first draft, expanding B3a's outline against the design and B3a as built at 25792a4.
- 2026-12-08: split (controller, brief-sizing rule): `rule add|move attach-setting` (the terminal read, the checks, the
  location read, the write under the lock, the usage) moved to B3c, `docs/briefs/b3c-attach-rule.md`; tasks renumbered.
  Controller ruling recorded in D5.6: a value with a surviving attachment stays attached, never converted into a visible
  field.
- 2026-12-08, round 1 (GLM `b3b-brief-r1-glm.md`, MiMo `b3b-brief-r1-mimo.md`; controller rulings). Applied:
  - GLM I-1: D5.11 re-points verdicts and attachments by `Scalar` after `:291`; `Apply` maps `Attached`; row
    `RePointed_AfterSort`.
  - GLM I-2: `ExtractScanResult.Attached` (`AttachedSetting`) carries the report; a real run renders no would-attach
    (D2, row `RealRun_NoWouldAttach`).
  - GLM I-3: Tasks 3 and 4 merged (chosen over moving assertions: no commit ships an attached value with no field);
    `ExtractScan.cs` added to Task 1 for `VaultForTests`.
  - GLM I-4: every row with an entry `[UnixFact]`; Task 5's plantings and floors guarded `!OperatingSystem.IsWindows()`;
    the JSON rows likewise.
  - GLM I-5: `AttachFields.Plan`/`Withdraw`/`SecondPassForTests` and `ExtractScan.AttachTentatively` named with
    signatures; the three unreachable skip codes stated as defence in depth and pinned by unit rows.
  - GLM I-6: row `NeverSuggest_BlocksEvenWithTheRightMac`.
  - GLM I-7 and MiMo M5 (ruling, fail-closed): never-suggest scans `ValueShapes.Copies` (D2); an `elsewhere` hit in an
    attached span withdraws the attachment, the span gets its `elsewhere` item, exit 3 (D5.10); rows
    `EncodedSecret_NeverSuggest`, `ElsewhereInAttachedSpan_Drops`.
  - MiMo I1 (ruling): the live filter lives in `AttachTargets` only; suggestions keep `Targets`
    (`SettingShapesTests.Targets` green); "absent excluded" kept and recorded as a deliberate deviation; row
    `MarkerTarget_Absent`.
  - MiMo I2 and GLM M-8 (ruling): the JSON hand-over names its rows, plantings, invariant text, floors and Windows guard;
    the attach invariant is "IA" in YAML and JSON; rows `AttachedNumber_Json` and `EscapedString_Json`;
    `AttachEntries_StillRefused` placed in B4b's Task 3 and `DryRun_SameExit`'s exception edit named.
  - GLM M-1 (ruling): targets deduplicated by `SecretName`; row `TwoSiblingsOneSecret`.
  - GLM M-2: `[label]` and `[field]` fallbacks. M-3: `AttachWho`'s default. M-4: `PlannedLookup` stated. M-5:
    `AttachedClause`, the `numbers` insertion and `BuildLines`' sixth argument. M-6: setting values in I4; "in no
    record" via `FieldSecretCheck.Holders`. M-7: rows `ChangedAtWrite`, `EntryRemoved_NextRunConverts`. M-9: B4b
    conflict list and the one shared line. M-10: `:1263-1265`. M-11: the order at D5 time. M-12: field notes branch on
    `Code`, `Reason` = code. M-13: a second occurrence stated. M-14 and MiMo M4: `Matches` never throws; row
    `Matches_MalformedMac`.
  - MiMo M1: D4's equality sentence corrected. M2: Task 3 reference fixed. M3: row `TwoVerdictsOneItem`. M6:
    `ExtractPlan.Build` runs after the settle. M7: Task 6 restates D5.6.
  - GLM's `Assert.Empty(run.Err)` (ruling): listed as an owner option under "Existing tests" item 2, not applied.
  - Rejected: none.
- 2026-12-08, round 2 (GLM `b3b-brief-r2-glm.md` and `-rest.md`, MiMo `b3b-brief-r2-mimo.md`; controller rulings).
  Applied:
  - MiMo Important (ruling): `ExtractScan.Run` owns D5.6's settle, with code; `AttachFields.Plan` gains `bool
    secondPass` and takes `List<ExtractItem>`, finding items by `Scalar`; the new `PlannedIndex` and `ExtractFields`
    result are the caller's locals, so `ElsewhereScan` and the result get them.
  - GLM I-1 (ruling): D7's text half (attached lines, `value-changed`, field notes, `NoteLine`/`ItemLine`/`ActionText`,
    label redaction, their `Lines` entries) moved into Task 3 with rows `Text_Attached`, `Text_Notes`,
    `Label_Redacted`, `Templates_Listed_Text`; Task 4 keeps the summary and `--json`.
  - GLM I-2 (ruling): D5.11 re-points a verdict whose item an `elsewhere` item replaced, keeping its reason; verdict and
    field notes take the final files; `AttachFields`' notes join `fields.Notes`; D2's "can't differ" names the one
    difference (`not-a-setting-key` → `never-suggest`); row `ElsewhereReplaced_Verdict`.
  - GLM I-3 (ruling): B4b merges first, so the JSON section is B3b's own commit after merging main; the pair's
    placement, "written once", B4b's I1 accepting `attached`, all listed under "Existing tests" items 4-6 for sanction.
  - GLM minors: 1 and MiMo minor 2, Task 5's pair in a document of its own (chosen over GLM's "replace the case's
    `token:` line", which would drop that line's run-reuse planting) and the field-kept target planted in `Plant`; 2
    marker targets named through `RedactName`/`VaultName`; 3 (ruling) both residuals stated in D2, D5.10 and Task 6; 4
    and MiMo minor 3, D4's history wording; 5 ownership and label break-it-once; 6 `ElsewhereInAttachedSpan_Drops_Json`;
    7 `SettingShapes.Run`'s new parameters optional; 8 the field outlives its entry (Task 6); 9 six citations
    (`:159`, `:22`, `:14-27`, `:17-42`, `:46-50`, `:254-277`); 10 `field-skipped-secret` reachable, stated, row
    `PlannedKeyText_SkippedSecret`.
  - MiMo minors: 4 D2's sentence on the T72b corpus's dead marker; 5 `DryRun_SameExit` sweeps the new JSON rows; 6
    `Matches` returns false for a malformed `id` too (row extended); MiMo's closing note on the absent-marker cost
    added to Task 6.
  - Rejected: none.
- 2026-12-08, round 3 (GLM `b3b-brief-r3-glm.md`, MiMo `b3b-brief-r3-mimo.md`; controller rulings). Applied:
  - MiMo I1 (ruling): `AttachVerdict` public (CS0051 otherwise).
  - MiMo I2 (ruling): D3.2 replaces the judgement with `Action = Attached, Reason = null`; a revert restores the
    original judgement (so an `ambiguous-number` or `marker-text` setting goes back to left in place, not to
    `Converted`); row `AttachedWithReason_Cleared`.
  - GLM I1 (ruling): `AttachedNumber_Json`'s key is `password_pool_size`, checked against `KeyWords.BuiltInWords`,
    `SettingWords` and `NumberWords`.
  - GLM I2 (ruling): "Existing tests" items 5 and 6 rewritten against B4b as merged (07b3d73): neither changes an
    assertion, both out of the owner question; five JSON rows join `Rows()` through a `Setup` that plants the entry, `12`
    not listed; the generator's two `Expect.Item` plants. `ElsewhereInAttachedSpan_Drops_Json` stays out of `Rows()`:
    its dry run (setting converted, span handled, exit 0) and real run (attached, `elsewhere`, exit 3) differ by
    design, so `DryRun_SameExit` would fail on it.
  - GLM minor 2 (ruling, stricter option): never-suggest's `others` also holds stored key items' texts and
    `StoredValue` decodings, so the dry run never says `would attach` for such a value; `field-skipped-secret` is defence
    in depth again; row renamed `PlannedKeyText_NeverSuggest`.
  - GLM minors: 1 `RePointed_AfterSort` exits 3; 3 `planned` disposed on any exception in `Run`; 4 `Zq9-at-<i>` in both
    I4 lists; 5 the JSON commit's break-it-once and docs sentence; 6 the field outlives a clone move or unapplied rules
    too; 7 `Verdicts` gets `byEntry`'s files; 8 the "same value earlier" phrase replaced; 9 the root-wrapper clause
    removed (`i % 4 == 1` is never `root`).
  - MiMo minors: 1 `SecondPassForTests`' comment and `secondPass`'s role; 2 the `CrossTokenHit` reference; 3 the
    planted lines (the two `Expect.Item` plants); 4 `VerdictsBeforePlan_Same` moved under "Existing tests".
  - Rejected: none.
  - **Frozen after this entry** (controller, 2026-12-08): remaining issues go to code review.
