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
task's commit message, and a difference in an interface listed under "What B3b consumes" is a stop and report. B4b
(`brief/b4b`, extract on JSON) is being implemented in parallel: see "JSON: what the second to merge adds".

**Which source wins.** The design (`docs/design/2026-12-171-bootstrap-design.md`, ruled through round 17) wins over B3a's
outline wherever they differ, unless B3a's brief records a later decision. The differences, and what this brief follows:

| Point | Outline (B3a brief :1207-1262) | Design | Followed |
|---|---|---|---|
| Where fill-time attach is decided | not said | "When it acts, at fill time" | before the plan (D3), since an attached value is neither converted nor stored |
| JSON | B4 after B3b | B4 row: "operator-attached settings included" | the controller's later ruling (B4b brief D9): whichever of B3b and B4b merges second adds the JSON rows |

Read first, in this order:

- AGENTS.md and CLAUDE.md;
- the design: "Settings beside a secret" whole (from "Settings beside a secret: suggest-only in v1" to "Upgrade path",
  `:690-1264`), "Rule files" (`:1288-1395`), "Threat model" (the attach disclosures, `:1817-1902`), the B3 row of
  "Briefs", and "Tests" (the `attach_settings` rows and I8, `:2079-2208`);
- **B3a's brief**, all of it: B3b adds to every B3a interface and restates none of B3a's rules;
- B4b's brief on `origin/brief/b4b` (`git show origin/brief/b4b:docs/briefs/b4b-extract-json.md`), D9 only;
- the code: `TswapCore/Extract/SettingShapes.cs` (all), `AttachEntry.cs` (all), `ExtractScan.cs` (`Run`, `RuleF`),
  `ExtractFields.cs`, `ExtractVault.cs`, `DetectionRulesFile.cs` (`LoadOperator`); `TswapCli/Commands/ExtractCommand.cs`
  (`Scan`, the report), `TswapCli/ExtractWrite.cs` (`Stage` `:156-176`), `TswapCli/ExtractVaultView.cs`,
  `TswapCli/ExtractReportTemplates.cs`, `TswapCli/CliJson.cs` (`:61-91`), `TswapCli/FieldWhoSource.cs`;
  `TswapCore/Fields/FieldEdits.cs` (`Apply` `:35`), `FieldRules.cs`, `FieldSecretCheck.cs`, `FieldSet.cs`;
  `TswapCore/VaultWriter.cs` (`SetFields` `:127-136`, `Stage` `:420-424`); `TswapCore/Keyring/RecordKeyDerivation.cs`
  (`:101-141`);
- the tests: `TswapTests/Extract/ExtractRealRunTests.cs` (`:140-175`), `StderrTemplatesTests.cs` (`:105-200`),
  `SettingShapesTests.cs`, `DetectionRulesFileTests.cs` (`RulesSeams` `:9-28`), `FakeRulesFileSystem.cs`,
  `ExtractInvariantTests.cs` (`:395-450`), `ExtractRealRunInvariantTests.cs`, `TswapTests/RecordVaultTestSupport.cs`
  (`VaultKey` `:63`).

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
  the vault or a typed answer, or any form of one, beyond the design's disclosures; whole-text comparisons use `Assert.True(equal, "<case name>")`, never an
  assertion that prints both texts;
- tests use a fixed clock (`FleetMachine.Clock`) and no sleeps;
- **escapes are written byte-exactly** (brief-writer rule, 2026-12-07): test sources that must hold a BOM or any non-ASCII character are written with C# escapes or a script, never typed raw
  through an editor tool; before each commit run `git diff --cached -U0 | grep -nP '[^\x00-\x7F]'` and justify every hit
  in the commit message (the report templates' `✓`, `⚠` and `·` are deliberate).

## What is wrong (evidence)

After B3a, the operator's `attach_settings` entries can be listed, removed and reported in a dry run, but nothing
honours them:

- a real run with an applied entry refuses: `ExtractScan.AttachNotInThisVersion` (`TswapCore/Extract/ExtractScan.cs:147-148`),
  thrown at `:163-165`, listed in `ReportTemplates.ExceptionLines` (`TswapCli/ExtractReportTemplates.cs:312`);
- nothing derives `K_attach` (`RecordKeyDerivation.cs` has the names, fingerprint and rolling-hash keys only,
  `:101-141`), so no `value_mac` can be checked;
- `SettingShapes.Attach` (`SettingShapes.cs:328-372`) reports `would-attach` or one `attach-refused` note per entry and
  checks no MAC; a marker-named target is taken whether or not the vault holds that secret (`Markers`, `:284-317`);
- field writes carry one `FieldWho` per record write (`FieldEdits.Apply`'s `who`, `FieldEdits.cs:35`; `VaultWriter.Stage`
  refuses a second staged write for a name, `VaultWriter.cs:420-424`), so a record can't take extract's own edits (label
  `extract`) and an attachment (label `extract:<id>`) in one run;
- the docs say a real run with an `attach-setting` entry refuses (`docs/commands.md:1262-1264`).

## What B3b consumes (B3a as built at 25792a4)

Each of these is used as it is; a difference after the merge of `origin/main` is a stop and report.

- `ExtractScan.Run(ExtractRequest)` (`ExtractScan.cs:154-306`): the naming loop (`:217-271`) gives every stored item a
  `Name`, `SecretName` and `Reused`; then `PlannedIndex`, `ExtractFields.Plan` (`:273-275`), `ExtractPlan.Build` (`:277`),
  `ElsewhereScan.Run` (`:279`), and `SettingShapes.Run` last (`:303`).
- `ExtractRequest` (`:6-25`): `Vault`, `RealRun`, `Who`, `Facts`, `Paths`, `CurrentDirectory`.
- `IExtractVault` (`ExtractVault.cs:17-46`): `Find`, `ContainsStored`, `LiveNames`, `Fields`, `WriteStamp`, `Index`,
  `Matcher`; `ExtractVault.Empty`; `ExtractVaultView` (`TswapCli/ExtractVaultView.cs`).
- `ExtractFields.Plan` (`ExtractFields.cs:87`), `Carries` (`:74`), `Fits` (`:193`); `PlannedRecord(Name, IsNew, Edits)`
  with `Value` (`:11-17`); `PlannedIndex` (`:24-58`).
- `SettingShapes`: `Run` (`:167`), `CandidateOf` (`:203`), `NeverSuggest` (`:214`), `Targets` (`:260`), `Markers` (`:284`),
  `Attach` (`:328`), `AttachFieldName` (`:140`), `LocationKey` (`:320`), `SamePath`/`Duplicate` (`:374-390`).
- `AttachEntry.Parse`, `LocationReason`, `ParseKeyPart`, `Print` (`AttachEntry.cs`).
- `ExtractWrite.WriteVault` and `Stage` (`ExtractWrite.cs:96-176`), `IExtractVaultWriter` (`:13-26`), the planning-window
  text (`:70-71`).
- `DetectionRulesFile.LoadOperator` (`DetectionRulesFile.cs:192`), `OperatorRules`, `RulesContent.AttachSettings`.
- `ExtractCommand.Scan`'s unlock, `HeldOutput`, `FingerprintRedaction.Matcher` and `FlushAll` (`ExtractCommand.cs:100-178`,
  `:296-314`).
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
  - `bool Matches(AttachMacKey key, AttachEntry entry, string value)`: `Compute`'s bytes against
    `Convert.FromHexString(entry.ValueMac)` with `CryptographicOperations.FixedTimeEquals`.
- **Known-answer vectors** (computed with RFC 5869 HKDF-SHA256 and HMAC-SHA256; pinned so the derivation can't drift):
  with `K_v` = bytes `00 01 02 … 1f` (32 bytes), `K_attach` = `bd4e92e1855e8a6d70c7abfaa02215483442088bf8fc07393bc1d97545a2c7fb`,
  and with `id` = `0123456789abcdef`:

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
  right after `FingerprintKeys.Derive(key)` **in a real run only** (the design: a dry run "needs the metadata, never
  `K_attach`"), and disposes it in the same `finally` as `keys`. So a dry run that ever asked for a MAC is an internal
  error, never an answer.

### D2. Fill-time attach: the verdicts

`SettingShapes` gains `internal static IReadOnlyList<AttachVerdict> Verdicts(IReadOnlyList<ExtractItem> items,
IReadOnlyList<ScannedFile> files, OperatorRules rules, OutputRedaction redaction, IExtractVault vault)`, which is today's
`Attach` (`:328-372`) split into a decision and its rendering:

```csharp
/// <summary>One applied entry's outcome at one read file. ToString prints the reason only.</summary>
internal sealed record AttachVerdict(AttachEntry Entry, ScannedFile File, ExtractItem? Item, ScannedScalar? Scalar,
    IReadOnlyList<Target> Targets, string? Reason);   // Reason null: every condition of "Suggested, exactly" holds
```

- Only where the operator rules are `Applied`; empty otherwise (Windows, unverified, ignored, none).
- Per entry, per read file whose `RealPath` equals the entry's file ordinally (as `:337`): the reasons in the design's
  order (`not-in-file`, `not-a-setting-key`, `never-suggest`, `no-shape`, `no-target`), computed exactly as `Attach`
  computes them today. `value-changed` is not decided here (D3).
- **Marker targets must be live** **(B3b; design "The target secret, stated once": "not a deleted secret")**: a target
  from `Markers` counts only when `vault.LiveNames` holds its raw marker name (burned included, deleted and absent
  excluded). With `ExtractVault.Empty` (T72b's scan-level tests) the filter is skipped, as B3a skips `containsStored`
  there (`ExtractScan.cs:210`), so no T72b assertion changes. A dry run applies it too (it has the vault).
- `Target` gains `string? SecretName` (the raw name: the item's `SecretName`, or the marker's name) and
  `RedactedText KeyPath` (the target's key path as `redaction.KeyPath` renders it), for D5 and B3c's record line.
- **One computation, before the plan** **(B3b)**: `ExtractScan.Run` calls `Verdicts` right after the naming loop
  (`:271`), before `PlannedIndex` (`:273`), in both runs, and `SettingShapes.Run` (`:303`) takes the verdicts instead of
  calling `Attach`, rendering `would-attach` items and `attach-refused` notes from them exactly as today. Why the result
  can't differ from today's end-of-run computation: `NeverSuggest`'s inputs are the item's hits and path, the vault, and
  the other stored or suspicious **value** items' values (`:233-235`); the plan only turns converted items into stored
  left-in-place ones (still `Stored`), and `ElsewhereScan` adds items whose `Value` contains a stored or planned value, so
  a candidate containing such a `Value` already contains that stored or planned value and is never-suggest before the
  plan; comment and key items are excluded by `i.Source is ItemSource.Value`. `Targets` reads `Stored` and `Name`, which
  the plan doesn't change. Every existing `SettingShapes*`, `ExtractCommandTests` and invariant test stays green
  unchanged; a difference is a stop and report.

### D3. Fill-time attach: the real run

In a real run, after D2 and before `PlannedIndex`, `ExtractScan.Run` takes each verdict with `Reason` null:

1. **The MAC** (design "When it acts", reason 6): `vault.AttachMatches(entry, item.Value!)`; false gives the verdict
   the reason `value-changed`, and the item keeps its ordinary outcome (converted, stored with a marker, and suggested
   again by the end-of-run suggestions, since it is still a stored candidate).
2. **Attached, tentatively:** the item becomes `ItemAction.Attached` (new, last member of `ItemAction`), `Stored` false,
   with its provisional name kept aside (`ExtractItem.ProvisionalName`, internal: the name, secret name and `Reused` the
   naming loop gave it) and `Name`, `SecretName` and `Reused` cleared. So it carries no record (`ExtractFields.Carries`
   needs `Stored`), is no planned value, no plan candidate (`ExtractPlan.IsCandidate` needs `Converted`), and its span is
   never edited (I2 holds; I5 doesn't apply).
3. **One item, several entries:** two entries name the same location only if they are two spellings of one file (the
   design's case-insensitive Linux folder); `extract` matches only the exact real-path spelling (`:337`), so at most one
   acts. If two verdicts with reason null ever name the same item, the run stops with `InvalidOperationException`
   (T72b's internal error, exit 1, nothing written).
4. Then D5 (the field plan) decides which attachments survive; an item with **none** left reverts (D5.6).

`ItemAction.Attached` is handled explicitly by every `switch` and pattern over `ItemAction` (grep `ItemAction.` in
`TswapCore/` and `TswapCli/`; list each site in the commit message): `ExitCode` counts it as neither left in place nor
suspicious, `Counts` (D7), `ActionText` (`attached`), `ItemLine` (D7). A dry run never makes one.

**B3a's D1.6 is removed:** `ExtractScan.AttachNotInThisVersion` (`ExtractScan.cs:146-148`), its check (`:163-165`) and its
`ExceptionLines` entry (`ExtractReportTemplates.cs:312`). See "Existing tests" for the tests this touches.

**A file `changed` at write time** (B3a D10.1): its attached items stay `attached` (their span was never edited) and the
fields are already committed; the value they hold is the one read and MAC-checked. The next run checks again. Stated.

### D4. One label per edit: `FieldEdit.Who`

`FieldEdit` (`FieldEdits.cs:7`) gains `public FieldWho? Who { get; init; }`. `FieldEdits.Apply` stamps each changed entry
and its history with `edit.Who ?? who` (the `who` parameter for every edit without one). A **behaviour-preserving**
change for every existing caller (none sets it): every `FieldEdits`, `FieldMerge`, `FieldCommand` and vault test stays
green unchanged. `FieldEdit`'s positional equality is unchanged (the property is not in the primary constructor), and
`PlannedRecord.ToString` prints names only. This is how one `SetValue` or `SetFields` (one staged write per name,
`VaultWriter.cs:420-424`) carries extract's own edits (`--by extract`) and each attachment (`--by extract:<id>`).

### D5. The field plan (design "Writing an operator-attached field")

`TswapCore/Extract/AttachFields.cs` (new, internal). After `ExtractFields.Plan` (which no longer sees attached items),
for each tentatively attached item in report order (files in input order, then line, then column; the design's "input
order"), and for each of its verdict's `Targets` in the order `Targets` gives:

1. **The attachment:** field name `SettingShapes.AttachFieldName(last key)`; value `FieldRules.NormaliseValue(item.Value)`;
   who `FieldWhoSource.Current`'s record with label `extract:<id>` (the command passes a factory
   `Func<string, FieldWho>` on `ExtractRequest`, `AttachWho`, built from `FieldWhoSource.Current(ctx, "extract:" + id)`;
   its `TswapException` from `ValidateBy` is caught and becomes `field-skipped-label`).
2. **The record it goes to:** the target's `SecretName`. For an item target, its planned record (new or reused). For a
   marker target with no planned record yet, a new `PlannedRecord(name, IsNew: false, [])` is added (so B3a D9's planning
   window checks its write stamp like any reused record).
3. **Own checks first**, each dropping only this attachment, with its note code: `field-skipped-name`
   (`FieldRules.ValidateName` refuses the name), `field-skipped-value` (`FieldRules.ValidateValue`), `field-skipped-label`
   (the `--by` label refused), `field-skipped-secret` (`FieldSecretCheck.Refusal(vault.Index, planned.Index, name, field,
   value)`).
4. **Ownership,** judged on the record **before this run** (`vault.Fields(name)`; none for a new record), comparing values
   after NFC: a live field of that name with label exactly `extract:<id>` is set to the value (an `Apply` of an equal
   value changes nothing, the steady state); a live field with any other label or none, or a delete marker of any label,
   is kept, note `field-kept` with `label` (the existing entry's `Who.By`, or none); no field: the first attachment in
   this order writes it, every later attachment of that field name to that record gets `field-name-collision`.
5. **The trial:** the record's own edits (from `ExtractFields.Plan`, already within the caps) plus its surviving
   attachments, through `ExtractFields.Fits(before, edits, extractWho, name)`. While it fails, the attachments are
   dropped in reverse order, each with `field-skipped-cap`; the own edits always fit alone. No exception text is kept.
6. **An item with no surviving attachment reverts** (design "A value whose attachment is dropped … is converted, never
   left in place"). **An item with at least one surviving attachment stays attached to the surviving targets** (controller
   ruling, 2026-12-08, fail-closed): the design is written for one target, and converting the value as well as attaching
   it would put a planned secret value in a visible field, which `FieldSecretCheck` forbids. A reverted item gets back its provisional name and `Converted`; then `PlannedIndex` and
   `ExtractFields.Plan` run once more, and D5 runs once more over the remaining attached items. A reverted value is a new
   secret of its own (a reused or planned one would have been an F hit, never-suggest), so its record is new and is no
   attachment's target, and its value is contained in no other attached value (never-suggest's `ContainsAny`, `:233-235`,
   ran over every stored value): the second D5 drops nothing more. If it does, the run stops with
   `InvalidOperationException` (internal error, exit 1, nothing written).
7. The surviving attachments' `FieldEdit`s (each with its `Who`) are appended to their records' `Edits` after the own
   edits. `PlannedRecord` gains `internal RedactedText ShownName` and `internal RedactedText ShownPath` (the rendered name
   and the display path of the file of its first item, or of the setting for a marker-target record), and
   `ExtractWrite.Stage` uses them for the planning-window and `VerifyFailed` texts instead of `byName[record.Name]`
   (`ExtractWrite.cs:158-162`, which has no entry for a marker-target record).
8. Every note is an `ExtractNote` with `Code` the note code, `Name` the target's rendered name, and two new init
   properties `Field` (the field name, rendered through `redaction.Judged`) and `Label` (for `field-kept`: the label,
   through the vault matcher's `RedactName` (a `--by` label is free text) then `OutputRedaction`, or null for none).

### D6. Staging

`ExtractWrite.Stage` is unchanged in shape: a new record's `SetValue` and a reused record's `SetFields` carry the
appended attachments; a marker-target record with edits gets `SetFields`; its planning-window check is a reused
record's (`writer.Record(name)` live with `Write` equal to `vault.WriteStamp(name)`). The staging trial
(`ExtractFields.Fits` over `writer.Fields(name)`) covers the attachments too; a different outcome is `VerifyFailed`, as
in B3a.

### D7. The report

Every new line is a `ReportTemplates` template, listed in `ReportTemplates.Lines` (so T72b's invariant test reads it);
every hole goes through `OutputRedaction`; vault-derived text (a target name from the vault, a label) through the vault
matcher's `RedactName` first.

- **An attached item** (real run only), its item line then one line per surviving attachment:
  - `  ✓ line <n>  <x>: kept in place as a setting (an operator rule; not stored)`;
  - `      attached to <x> as field <x>`.
- **`value-changed`:** an `attach-refused` note with reason `value-changed` and the design's text, `the value, or the
  vault key, differs from the one typed at rule add; if the setting is right, add the location again`, in
  `ReportTemplates.NoteTexts`.
- **Field notes**, each `  · line <n>  <x>: not attached to <x> as field <x> ({0})` with `{0}`:
  - `field-kept`: `that field there has another label (<x>) or was deleted, and tswap keeps it` (the hole the label, or
    `none`);
  - `field-name-collision`: `another rule's value took that field first`;
  - `field-skipped-name`: `the key doesn't make a valid field name`;
  - `field-skipped-value`: `the value can't be held in a field`;
  - `field-skipped-label`: `the rule's label can't be a field label`;
  - `field-skipped-secret`: `the value holds a stored or planned secret value`;
  - `field-skipped-cap`: `the secret's fields would be over their limits`.
  A note never changes the exit code.
- **Summary, real run:** `ReportTemplates.RealSummary` gains a `{5}`, after the converted parenthesis: `, <n> kept as
  settings` when the count of attached items is above 0, empty otherwise, so every existing summary line is unchanged.
  The dry-run summary is unchanged (a dry run attaches nothing).
- **`--json`:** an attached item is one `ExtractItemJson` per surviving attachment with `action` `attached`, `name` the
  target, `field`, and no `reused`, `reason` or `cause` (design: "one item per target"); its own ordinary item is not
  printed (the value is neither converted nor left in place). `ExtractNoteJson` gains `Field` and `Label` init properties
  (omitted when null, `CliJson.cs:93`); `code` takes the seven codes above; `reason` takes `value-changed`. No new summary
  member **(B3b)**: the attached count is the number of distinct attached locations among `items`; a new member would
  change `ExtractInvariantTests.Properties["summary"]`.
- Nothing changes in a dry run's text or `--json`, except that a marker target the vault doesn't hold is no longer
  listed (D2).

## Tasks

Entries in every test are planted directly in the rules file through `RulesSeams` over `FakeRulesFileSystem`, as B3a's
tests plant them (`ExtractRealRunTests.cs:140-142`), with a real MAC from `AttachMac.Compute` over the test vault's key
(`RecordVaultTestSupport.VaultKey`).

### Task 1: `K_attach`, `value_mac`, `IExtractVault.AttachMatches`

Files: `TswapCore/Keyring/RecordKeyDerivation.cs`, `TswapCore/Extract/AttachMac.cs` (new), `ExtractVault.cs`,
`TswapCli/ExtractVaultView.cs`, `TswapCli/Commands/ExtractCommand.cs` (the derivation); tests
`TswapTests/Extract/AttachMacTests.cs` (new).

Write the tests, run them and quote the failures, then write the code (D1).

| Test | Input | Expected |
|---|---|---|
| `AttachKey_KnownAnswer` | `K_v` = `00..1f` | D1's `K_attach` |
| `Mac_KnownAnswers` | D1's three values, `id` `0123456789abcdef` | D1's three MACs |
| `Mac_OtherVaultKey` | `K_v` = `01..20`, `bearer` | D1's other MAC, and not equal to the first |
| `Mac_Nfc` | `e` + U+0301 and U+00E9 (C# escapes) | equal MACs |
| `Mac_IdForm` | `id` `0123456789ABCDEF`, `0123`, 17 hex | `ArgumentException` each |
| `Matches_FixedTime` | an entry with the right MAC, one with a MAC differing in its last hex digit | true, false |
| `EmptyVault_NeverMatches` | `ExtractVault.Empty.AttachMatches` | false |
| `DryRun_HasNoAttachKey` | a dry run whose scan calls `AttachMatches` (a test seam on `ExtractScan`) | internal error, exit 1 |
| `KeyZeroed` | `AttachMacKey` after `Dispose` (an internal accessor) | all zero |
| `NoValueInRulesFile` | an entry made by `Compute` for `bearer` | the JSON holds no `bearer`, no SHA-256 of it in hex or base64 |

Break-it-once: change the info label to `tswap-extract-attach-v2` → `AttachKey_KnownAnswer` fails; drop the `0x00` →
`Mac_KnownAnswers` fails.

### Task 2: per-edit `Who`

Files: `TswapCore/Fields/FieldEdits.cs`; tests in `TswapTests/FieldEditsWhoTests.cs` (new).

Write the tests, run them and quote the failures, then write the code (D4).

| Test | Input | Expected |
|---|---|---|
| `EditWho_Wins` | two edits, the second with `Who` label `extract:0123456789abcdef`, `who` label `extract` | entries' `Who.By` `extract` and `extract:0123456789abcdef`; history pushes carry the replaced entries' own who |
| `NoEditWho_Unchanged` | every existing `FieldEdits` test | unchanged (the suite) |
| `CapsUnchanged` | 64 live fields plus one new edit with a `Who` | refused as without it |

Break-it-once: use `who` for every edit → `EditWho_Wins` fails.

### Task 3: fill-time attach (verdicts, MAC, `Attached`, D1.6 removed)

Files: `TswapCore/Extract/SettingShapes.cs`, `ExtractScan.cs`, `Detection.cs` (`ItemAction.Attached`),
`TswapCli/Commands/ExtractCommand.cs` (the switches), `TswapCli/ExtractReportTemplates.cs` (D1.6's line gone); tests
`TswapTests/Extract/AttachRunTests.cs` (new). Every row is [Unix] (the operator rules file is POSIX), runs a real
`extract` on a `FleetMachine` vault with `RulesSeams` over `FakeRulesFileSystem` (platform Linux, and once more Mac where
marked), entries written with real MACs.

Write the tests, run them and quote the failures, then write the code (D2, D3).

| Test | File and entry | Expected |
|---|---|---|
| `Attaches` | `token: q9z-secret-1\ntoken_url: https://auth.example.com/oauth/token\n`, entry at `token_url@1` with the right MAC | `token` converted; `token_url` attached: span unchanged (bytes), not in the vault (no secret named `…token_url`), exit 0; field `token_url` on `a-token` with `--by extract:<id>` (`field show --history`) |
| `Attaches_MacOs` | the same, platform Mac | the same |
| `ValueChanged` | the same, entry MAC of another value | `token_url` converted and stored, suggested with a rule line, note `attach-refused`/`value-changed`, no field |
| `OtherVaultKey` | entry MAC made under another `K_v` | `value-changed` |
| `EachRefusal` | one entry per reason: `not-in-file`, `not-a-setting-key` (non-K key, and K under an exclusion), `never-suggest` (V, a stored value, a planned value), `no-shape`, `no-target` | that note; the value's ordinary outcome; no field |
| `MarkerTarget_Live` | `token: ""  # tswap: s1` beside `token_url` (vault holds `s1`) | attached to `s1` |
| `MarkerTarget_Deleted` | the same, `s1` deleted | `no-target`; dry run lists no `would attach` to `s1` |
| `MarkerTarget_Burned` | `s1` burned | attached |
| `MarkerTarget_Previous` | `# tswap: s1:previous` | not a target |
| `DryRun_NeverChecksMac` | wrong MAC, `--dry-run` | `would attach (if …)` as B3a, no `value-changed` |
| `SteadyState` | `Attaches`, then the same run twice more | each run: attached, field unchanged (no new history entry), the span unchanged, exit 0 |
| `NewTarget_SameValue` | after `Attaches`, a copy of the work tree elsewhere | the copy's entry doesn't match (another real path): no `would attach`, stored |
| `SwappedAfterRuleAdd` | entry for value A, file holds B | `value-changed` |
| `Windows_NoAttach` [Windows] | the same file, no rules file | `token_url` stored, rule line `(operator rules aren't applied here: not supported on Windows)` |
| `VerdictsBeforePlan_Same` | every `SettingShapesTests` and `ExtractCommandTests` fixture with entries | identical dry-run output before and after the move of the verdicts (the suite) |
| `NoValueInOutput` | every row | I4 over stdout, stderr, `--json` |

Break-it-once: skip `AttachMatches` → `ValueChanged` fails (attached); drop the live filter → `MarkerTarget_Deleted` fails.

### Task 4: the field plan and staging

Files: `TswapCore/Extract/AttachFields.cs` (new), `ExtractFields.cs` (`PlannedRecord` shown name and path),
`ExtractScan.cs`, `TswapCli/ExtractWrite.cs` (`Stage`), `ExtractRequest.AttachWho`; tests
`TswapTests/Extract/AttachFieldsTests.cs` (new), [Unix] as Task 3.

Write the tests, run them and quote the failures, then write the code (D5, D6).

| Test | Setup | Expected |
|---|---|---|
| `Stem_And_AllTargets` | `db_password: Zq9-x1\napi_token: Zq9-y1\ndb_password_length: 12\n` (stem `db password`); and `a_password: Zq9-x2\nb_token: Zq9-y2\ntoken_ttl: 300\n` (stem `token`, which no target starts with) | `db_password_length` on `db_password`'s secret only; `token_ttl` on both |
| `TrTr_FieldName` | `CultureInfo.CurrentCulture` set to `tr-TR`; key `TOKEN_URI` | field `token_uri` (no dotless i) |
| `Reserved_Name` | repository `key_words` `["expires"]`; `auth: {token: Zq9-x3, expires: 30}` | field `setting-expires` |
| `Ownership_SameLabel` | the record already has `token_url` by `extract:<id>` with another value | set to the file's value |
| `Ownership_OtherLabel` | `token_url` by `ops` | kept, note `field-kept` with label `ops`; the value converted when it has no other target |
| `Ownership_DeleteMarker` | `token_url` unset (a delete marker) | `field-kept`, label none |
| `Collision` | two entries, two settings with one field name onto one record | first writes, second `field-name-collision` |
| `Skipped_Each` | a field name that `ValidateName` refuses (a key of 65 `-`), a value with U+200B (C# escape), a label seam that refuses, a value holding a stored value (seam past never-suggest) | `field-skipped-name`, `-value`, `-label`, `-secret` |
| `Skipped_Cap` | target at 64 live fields | `field-skipped-cap`; own edits kept |
| `Cap_ReverseOrder` | two attachments, room for one | the second dropped |
| `Reverts_WhenAllDropped` | the only attachment `field-kept` | the value converted with its provisional name, stored, `consumers` recorded |
| `StaysAttached_WhenOneSurvives` | two targets, one `field-kept` | attached to the other; not stored |
| `NoExceptionText` | every drop | no `FieldEdits` message in output |
| `MarkerTargetRecord_Staged` | `MarkerTarget_Live` | `SetFields` on `s1`; planning window: a seam gives `s1` a field after the unlock → the planning-window text naming `s1`, exit 1, nothing written |
| `OneWrite_TwoLabels` | a new secret with `consumers` and an attachment | one record write; `consumers` by `extract`, the field by `extract:<id>` |
| `SecondPass_DropsNothing` | a seam that makes the second D5 drop one more | internal error, exit 1, nothing written |

Break-it-once: drop the reverse order (drop first) → `Cap_ReverseOrder` fails; skip the revert → `Reverts_WhenAllDropped`
fails (the value neither stored nor attached: I8).

### Task 5: the report

Files: `TswapCli/ExtractReportTemplates.cs`, `TswapCli/Commands/ExtractCommand.cs`, `TswapCli/CliJson.cs`; tests
`TswapTests/Extract/AttachReportTests.cs` (new).

Write the tests, run them and quote the failures, then write the code (D7).

| Test | Expected |
|---|---|
| `Text_Attached` | `Attaches`' exact lines: the item line, `      attached to a-token as field token_url`, the summary with `, 1 kept as settings` |
| `Text_Notes` | each D7 note's exact line |
| `Json_Attached` | one `attached` item per target with `name`, `field`; no ordinary item for that location; no `reused` |
| `Json_Notes` | each code; `field`; `label` only on `field-kept` with one |
| `Label_Redacted` | a `field-kept` label equal to a stored value | the label redacted |
| `Summary_NoClauseWithoutAttach` | any B3a fixture | the summary line unchanged |
| `Templates_Listed` | `ReportTemplates.Lines` and T72b's invariant reader | every new line produced is listed |

Break-it-once: print the label raw → `Label_Redacted` fails.

### Task 6: the invariant (I8)

File: `TswapTests/Extract/ExtractRealRunInvariantTests.cs`. The generator gains, for `i % 20 == 9` (20 cases), a setting
beside a target with an entry: half with the right MAC (attached), a quarter with a wrong one (`value-changed`), a quarter
whose target record holds the field under another label (`field-kept`, reverted). Invariants added: **I8** every K hit
is stored with a marker unless an applied entry attaches it; every attached value's span is byte-identical and the value
is in no record; no field is written but through an entry; no suggested value meets a never-suggest cause. Floors:
`attached` ≥ 8, `value-changed` ≥ 4, `field-kept` ≥ 4. Write it, run it, quote the failures. Break-it-once: let an
attached item also be stored → I8 fails.

### Task 7: docs (last)

Files: `docs/commands.md` (the `extract` sections: attach in a real run, the attached lines, `value-changed`, the field
notes, the summary clause; the "In this version" paragraph, `:1262-1264`, keeps only the JSON refusal while B4b hasn't
merged; `:1338`'s "not in this version" stays until B3c), `docs/security-model.md` (the attach paragraph: the MAC, the
online test, what a field discloses), `TswapTests/Docs/us-spellings-allowed.txt` if needed. The test: the existing
doc-link, command-reference and spelling tests pass. No security advisory or CVE id.

## Platforms

CI runs the unit suite on Linux, macOS and Windows. Rows are marked [Unix] or [Windows] as stated; the rest run
everywhere.

- **Linux:** everything.
- **macOS:** fill-time attach works (rules are applied on the file checks, design "Platforms"): Task 3's
  `Attaches_MacOs`.
- **Windows:** no operator rules file, so no entry applies: a real run stores every setting as a secret and prints the
  "not applied here" rule line (`Windows_NoAttach`, run in Windows CI). This is the owner's Windows compromise: it works,
  it is tested, and it attaches nothing.
- Line endings, paths and case rules as B3a's "Platforms" section.

## JSON: what the second to merge adds

B4b (D9) leaves attach for JSON to whichever of B3b and B4b merges second. Attaching works on items and key paths, never
on the file text, so the fill-time code is format-agnostic. **If B3b merges second**, B3b's last task (after Task 7,
before the full run) adds; **if B4b merges second**, B4b adds after merging B3b:

1. **Rows:** `Attaches_Json` (an entry at `<real path>/app.json#auth.token_url@1` with the right MAC: attached, the
   value's bytes unchanged, the field written), `ValueChanged_Json`, `MarkerTarget_Json` (a `"# tswap: s1:json"`
   sibling), and the I8 rows in B4b's JSON invariant generator.
2. **B4b's `AttachEntries_StillRefused`** (B4b's Task 4 table) is deleted, like B3a's `AttachEntries_Refused` below
   (needs the same sanction).

Nothing else differs: `Verdicts`, the MAC, the field plan and the report read items, not text. B3c has its own JSON rows
for `rule add`.

## Existing tests

**Needing the owner's sanction** (B3a's brief removes D1.6 "until B3b" and sanctions no B3b test change; the controller
is asking the owner; the commit that makes each change names it as "owner-sanctioned <date>"):

1. `ExtractRealRunTests.AttachEntries_Refused` (`:144-158`): deleted; the refusal it pins is removed (D3). Task 3's
   `Attaches` replaces it.
2. `ExtractRealRunTests.AttachEntries_DryRunReports` (`:160-175`): its assertion `Assert.DoesNotContain(
   ExtractScan.AttachNotInThisVersion, run.Err)` is removed (the constant no longer exists); its other assertions stay.

**Input only (controller ruling requested, as for B3a's `StderrTemplatesTests`):**

3. `StderrTemplatesTests.ExceptionLines_EachProduced_NoneExtra`: the producer block for `AttachNotInThisVersion`
   (`StderrTemplatesTests.cs:188-195`) removed. Its assertion (every template produced, none extra) is unchanged.

**Unchanged:** `ExtractRuleCommandTests.RuleAddAttachSetting_RefusesInThisVersion` and the `not-in-this-version` rows
stay green (B3c changes them). **Setup, not assertions:** fixtures that need an attach key get
`RecordVaultTestSupport.VaultKey`. Any other assertion that would change is a stop and report.

## File ownership

| File | B3b |
|---|---|
| `TswapCore/Keyring/RecordKeyDerivation.cs` | `DeriveAttachKey` |
| `TswapCore/Extract/AttachMac.cs`, `AttachFields.cs` | new |
| `TswapCore/Extract/ExtractVault.cs`, `ExtractScan.cs`, `SettingShapes.cs`, `ExtractFields.cs`, `Detection.cs` (`ItemAction`) | edits |
| `TswapCore/Fields/FieldEdits.cs` | `FieldEdit.Who` (D4) |
| `TswapCli/Commands/ExtractCommand.cs`, `ExtractWrite.cs`, `ExtractVaultView.cs`, `ExtractReportTemplates.cs`, `CliJson.cs` | edits |
| `docs/commands.md`, `docs/security-model.md` | Task 7 |
| `TswapTests/…` | the new files above; the changes under "Existing tests" |

B4b, in flight, edits `ExtractScan.cs`, `ExtractCommand.cs` and `ExtractReportTemplates.cs` too: the later of the two
merges `origin/main` first and resolves there; neither changes the other's rules.

## Out of scope

- `rule add|move attach-setting`, the terminal and the process checks (B3c).
- Automatic attach (#513); non-K setting keys; new setting words or shapes.
- B4b's JSON plan (only the attach rows above, by whichever merges second); B5a, B5b, B7.

## Checks for the controller

Manual, after the build, on the spare test machine (Linux 6.17 or later, outside any container; never the owner's keys):

1. A root-owned rules file with an entry written by a small script (`AttachMac.Compute` over the test vault's key, as
   the tests do), then a real run over a copy of a chart: the value attached, the field on the secret
   (`tswap field show NAME --history`: `--by extract:<id>`), the file unchanged at that value; then the value changed:
   `value-changed`, stored, suggested.

## Questions for the owner

1. **Sanction** for "Existing tests" items 1 and 2 (the controller is asking).

## Amendment history

- 2026-12-08: first draft, expanding B3a's outline against the design and B3a as built at 25792a4.
- 2026-12-08: split (controller, brief-sizing rule): `rule add|move attach-setting` (the terminal read, the checks, the
  location read, the write under the lock, the usage) moved to B3c, `docs/briefs/b3c-attach-rule.md`; tasks renumbered.
  Controller ruling recorded in D5.6: a value with a surviving attachment stays attached, never converted into a visible
  field.
