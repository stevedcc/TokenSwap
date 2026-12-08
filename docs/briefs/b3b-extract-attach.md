# Brief B3b: operator-attached settings in `tswap extract` (#171)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.4 (GitHub milestone "0.4"), which ships B3 and B4 together. B3b is the second half of the design's B3 row,
split from B3a on 2026-12-07 (B3a's brief, "The split", and its "Outline: B3b"). It expands that outline.

**Base: `origin/main` at 25792a4**, where B3a (PR #530, `docs/briefs/b3-extract-yaml.md`), B4a (PR #529) and B6 have
merged. Every code citation below is at 25792a4 and was checked there on 2026-12-08. Branch `brief/b3b`. If `origin/main`
has moved on when you start, merge it first; a citation that no longer holds is then the merged code's, said in the
task's commit message, and a difference in an interface listed under "What B3b consumes" is a stop and report. B4b
(`brief/b4b`, extract on JSON) is being implemented in parallel: see "JSON: what the second to merge adds".

**Which source wins.** The design (`docs/design/2026-12-171-bootstrap-design.md`, ruled through round 17) wins over B3a's
outline wherever they differ, unless B3a's brief records a later decision. The differences, and what this brief follows:

| Point | Outline (B3a brief :1207-1262) | Design | Followed |
|---|---|---|---|
| The read's outcomes | `Line`, `EndOfInput`, `Stopped` | line, end of input, stopped ("The read this needs, for B3") | the design's three, plus `NotForeground` for the before-check made inside the read **(B3b, D9)**: a tightening that closes the gap between the check and the handlers |
| `rule add`'s check order | lists the foreground check after the location read | step 5 (before the prompt) | step 5, and also once among step 1's checks **(B3b, D10)**, so a background run refuses before the vault opens |
| Where fill-time attach is decided | not said | "When it acts, at fill time" | before the plan (D3), since an attached value is neither converted nor stored |
| JSON | B4 after B3b | B4 row: "operator-attached settings included" | the controller's later ruling (B4b brief D9): whichever of B3b and B4b merges second adds the JSON rows |

Read first, in this order:

- AGENTS.md and CLAUDE.md;
- the design: "Settings beside a secret" whole (from "Settings beside a secret: suggest-only in v1" to "Upgrade path",
  `:690-1264`), "The command" (R5, "Process hardening" and "So the rules guarantee is conditional", `:85-325`), "Rule
  files" (`:1288-1395`), "Threat model" (the attach disclosures, `:1817-1902`), the B3 row of "Briefs", and "Tests" (the
  `attach_settings` rows and I8, `:2079-2208`);
- **B3a's brief**, all of it: B3b adds to every B3a interface and restates none of B3a's rules;
- B4b's brief on `origin/brief/b4b` (`git show origin/brief/b4b:docs/briefs/b4b-extract-json.md`), D9 only;
- the code: `TswapCore/Extract/SettingShapes.cs` (all), `AttachEntry.cs` (all), `ExtractScan.cs` (`Run`, `RuleF`),
  `ExtractFields.cs`, `ExtractVault.cs`, `DetectionRulesFile.cs` (`Change` `:488-598`, `RealRulesFileSystem` `:626-852`),
  `NamespaceProbe.cs`, `ExtractInputs.cs` (`IExtractFileFacts` `:20-56`, `Judge` `:241-311`, `ReadFile` `:314-388`);
  `TswapCli/Commands/ExtractCommand.cs` (all), `TswapCli/ExtractWrite.cs` (`Stage` `:156-176`), `TswapCli/ExtractVaultView.cs`,
  `TswapCli/ExtractReportTemplates.cs`, `TswapCli/CliJson.cs` (`:61-91`), `TswapCli/ITerminal.cs`,
  `TswapCli/ControllingTerminal.cs` (all), `TswapCli/ChildProcesses.cs` (`:69-110`), `TswapCli/CliEnvironment.cs`
  (`SudoEscalated` `:51-56`, `:92-93`), `TswapCli/CliHost.cs` (`:56-70`), `TswapCli/FieldWhoSource.cs`;
  `TswapCore/Fields/FieldEdits.cs` (`Apply` `:35`), `FieldRules.cs`, `FieldSecretCheck.cs`, `FieldSet.cs`;
  `TswapCore/VaultWriter.cs` (`SetFields` `:127-136`, `Stage` `:420-424`); `TswapCore/Keyring/RecordKeyDerivation.cs`
  (`:101-141`); `TswapCore/Agent/PeerIdentity.cs` (`:305-330`, the `/proc/<pid>` directory descriptor);
- the tests: `TswapTests/Extract/ExtractRealRunTests.cs` (`:140-175`), `ExtractRuleCommandTests.cs` (`:160-200`,
  `:470-486`), `StderrTemplatesTests.cs` (`:105-200`), `SettingShapesTests.cs`, `DetectionRulesFileTests.cs` (`RulesSeams`
  `:9-28`), `FakeRulesFileSystem.cs`, `ExtractInvariantTests.cs` (`:395-450`), `ExtractRealRunInvariantTests.cs`;
  `TswapTests/ControllingTerminalPtyTests.cs`, `TswapTests/FakeTerminal.cs`, `TswapTests/EndToEndTests.cs` (`EnrolOnPty`
  `:1195-1330`), `TswapTests/RecordVaultTestSupport.cs` (`VaultKey` `:63`).

The standard rules hold:

- one commit per task, in the order given; **test first, every task**: write the task's tests, run them and quote the
  failures in your notes, then write the code. A test that pins behaviour that already holds passes as soon as it is
  written; its break-it-once mutation is then the evidence;
- a break-it-once check per key test: name in the commit message which line you changed and which test failed;
- `./runtests.sh --unit` after each task, the full `./runtests.sh` at the end;
- no hardware suites, `ykman`, `sudo`, real YubiKeys, FIDO2 keys, TPMs or Secure Enclaves, and never `~/.config/tswap`;
  test vaults only (`TSWAP_TEST_KEY`, `RecordVaultTestSupport.InitRecordVault`). **No test touches a terminal it didn't
  create** (only `openpty` pairs the test opens, or `FakeTerminal`), **never `/dev/tty` of the test process**, never the
  real `/proc/sys/dev/tty/legacy_tiocsti` as a decision input (a seam), never the real `/etc/tswap` (the
  `DetectionRulesFile.Location` seam), and never another process's `/proc/<pid>/environ` except processes the test
  started itself;
- commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` and name their paths
  (`git commit -F msg -- <paths>`); no push, merge (beyond the merge of `origin/main` above) or rebase;
- stop and report when the brief can't be built as written;
- **no existing test's assertion changes** except those named in "Existing tests"; any other is a stop and report;
- no message, report line, `--json` field, exception text, test failure text or log holds a value from a scanned file,
  the vault or a typed answer, or any form of one, beyond the design's disclosures (the one is `rule add|move`'s record
  line on the operator's terminal, D11); whole-text comparisons use `Assert.True(equal, "<case name>")`, never an
  assertion that prints both texts;
- tests use a fixed clock (`FleetMachine.Clock`) and no sleeps; a pty test waits on an event the code under test sets
  (as `ControllingTerminalPtyTests`' `ObservedTermios`) and bounds the wait only to fail a hung test, never to decide an
  outcome;
- **escapes are written byte-exactly** (brief-writer rule, 2026-12-07): test sources that must hold ESC (`\x1b`), a
  bracketed-paste marker, a BOM or any non-ASCII character are written with C# escapes or a script, never typed raw
  through an editor tool; before each commit run `git diff --cached -U0 | grep -nP '[^\x00-\x7F]'` and justify every hit
  in the commit message (the report templates' `✓`, `⚠` and `·` are deliberate).

## What is wrong (evidence)

After B3a, the operator's `attach_settings` entries can be listed, removed and reported in a dry run, but nothing
honours them:

- a real run with an applied entry refuses: `ExtractScan.AttachNotInThisVersion` (`TswapCore/Extract/ExtractScan.cs:147-148`),
  thrown at `:163-165`, listed in `ReportTemplates.ExceptionLines` (`TswapCli/ExtractReportTemplates.cs:312`);
- `sudo tswap extract rule add attach-setting` and `rule move` refuse with `ExtractCommand.NotInThisVersion`
  (`TswapCli/Commands/ExtractCommand.cs:42-43`, thrown at `:679-680`, listed at `ExtractReportTemplates.cs:317`), so no
  entry can be made except by hand-editing the root file, and then no `value_mac` can be right: nothing derives `K_attach`
  (`RecordKeyDerivation.cs` has the names, fingerprint and rolling-hash keys only, `:101-141`);
- `SettingShapes.Attach` (`SettingShapes.cs:328-372`) reports `would-attach` or one `attach-refused` note per entry and
  checks no MAC; a marker-named target is taken whether or not the vault holds that secret (`Markers`, `:284-317`);
- field writes carry one `FieldWho` per record write (`FieldEdits.Apply`'s `who`, `FieldEdits.cs:35`; `VaultWriter.Stage`
  refuses a second staged write for a name, `VaultWriter.cs:420-424`), so a record can't take extract's own edits (label
  `extract`) and an attachment (label `extract:<id>`) in one run;
- `ITerminal` (`TswapCli/ITerminal.cs:9-19`) has no read that refuses a paste, detects a stop or checks the foreground;
  `ControllingTerminal.UnixTty.ReadSecret` resumes after a stop (#295: `ResumedText`, `ControllingTerminal.cs:184-198`);
- the docs say `attach-setting` is "not in this version" (`docs/commands.md:1262-1264`, `:1338`).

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
- `DetectionRulesFile.LoadOperator`, `ReadTrusted`, `Validate`, `Change` (`DetectionRulesFile.cs:192`, `:222`, `:357`,
  `:488`), `IRulesFileSystem` (`:27-66`), `RealRulesFileSystem`'s open flags (`:656-694`); `NamespaceProbe.Probe()`.
- `ExtractCommand.Scan`'s unlock, `HeldOutput`, `FingerprintRedaction.Matcher` and `FlushAll` (`ExtractCommand.cs:100-178`,
  `:296-314`); `Rule` (`:672-726`).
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
  `RedactedText KeyPath` (the target's key path as `redaction.KeyPath` renders it), for D5 and D11.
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
   marker target with no planned record yet, a new `PlannedRecord(name, IsNew: false, [])` is added (so D9's planning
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
   left in place") **(B3b: an item with at least one surviving attachment stays attached**; the design is written for one
   target; storing the value as well as attaching it would put a planned secret value in a visible field, which
   `FieldSecretCheck` forbids). A reverted item gets back its provisional name and `Converted`; then `PlannedIndex` and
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

### D8. `extract rule add attach-setting <location>`: the order

`TswapCli/Commands/ExtractAttachRule.cs` (new, `internal static class ExtractAttachRule`), called from `ExtractCommand.Rule`
for `["add", "attach-setting", _]` and `["move", "attach-setting", _, _]` (replacing `:679-680`). Every refusal is a
`TswapException`, exit 1, with nothing written to the rules file or the vault; a cancel is exit 1 with
`cancelled; nothing was recorded.` Each text is fixed prose whose only hole is a location (printable ASCII, checked by
`AttachEntry.LocationReason`), listed in `ReportTemplates.ExceptionLines`. In this order (design "`rule add`", steps 1-7):

1. **Checks** (D10), in this order: the location's grammar (`AttachEntry.LocationReason`, the existing
   `The location isn't valid: it <reason>.` text, `ExtractCommand.cs:719-721`); the platform; both R5 proofs;
   `ctx.RequireSudo("extract rule add")`; `SudoEscalated`; `legacy_tiocsti`; the controlling terminal; the foreground
   **(B3b, the early check)**; the process chains.
2. **The vault, read-only** (design step 2): `ctx.Storage.LoadConfig()`, `ctx.Unlock`, `ctx.OpenVault(key, held)` with a
   `HeldOutput` as `ExtractCommand.Scan` holds it (`:107-121`), `FingerprintKeys.Derive`, `AttachMacKey.Derive`,
   `FingerprintRedaction.Matcher(ctx, view, keys, "extract rule add", changesFile: false)` (refuses unfingerprinted
   records, `FingerprintTexts.Refusal`), held lines flushed through `RedactName` as `FlushAll` does. No `VaultWriter` is
   opened. Keys and views disposed in a `finally`.
3. **The location, read once** (D12).
4. **The suggestion, with the vault** (D12): the location's own refusals, then every condition of "Suggested, exactly"
   but the target, then `FieldRules.ValidateValue`.
5. **The typed answer** (D9, D11).
6. **The write under the lock** (D13).
7. **The record line** on the terminal (D11), after the write.

### D9. The terminal read: `ITerminal.ReadAnswer`

`ITerminal` gains (default interface members, so `FakeTerminal` and other implementations compile unchanged until they
override):

```csharp
public enum AnswerOutcome { Line, EndOfInput, NotForeground, TakenOver }

/// <summary>A read's outcome; Line holds the bytes (the caller zeroes them). ToString prints the outcome only.</summary>
public sealed record TerminalAnswer(AnswerOutcome Outcome, byte[]? Line);

TerminalAnswer ReadAnswer(string prompt) => throw new NotSupportedException();
/// <summary>The terminal's session id (tcgetsid), or null when it can't be read.</summary>
int? SessionId() => null;
/// <summary>Whether this process's group is the terminal's foreground group; null when it can't be told.</summary>
bool? InForeground() => null;
```

`ControllingTerminal.UnixTty.ReadAnswer(prompt)` (Linux and macOS compile it; only Linux calls it), in this order:

1. **Handlers first:** `PosixSignalRegistration` for SIGINT, SIGTERM, SIGQUIT and SIGHUP (each: bracketed paste off,
   then the saved terminal settings put back; the default action then ends the process, as `ReadSecret` documents,
   `:160-171`); and SIGCONT (under the same lock-and-finished pattern as `ReadSecret`, `:183-198`): set `stopped`, write
   the paste-off sequence, put back the saved settings, write one byte to a self-pipe, `context.Cancel = true`. **No
   `ResumedText`, and the quiet mode is not set again.** SIGTSTP stays unintercepted (`:160-167`: a handler would swallow
   the stop).
2. **Foreground, before anything is written:** `InForeground()`, which is `tcgetpgrp(fd) > 0 && tcgetpgrp(fd) ==
   getpgrp()` (Linux `tiocgpgrp` returns `pid_vnr` of the foreground group, 0 when there is none or it is outside the
   caller's PID namespace, and `-ENOTTY` when the fd isn't the caller's controlling terminal, `drivers/tty/tty_jobctrl.c`
   at v6.17); false or null gives `NotForeground` and nothing is written. Checked first because a background process's
   `tcsetattr` sends it SIGTTOU (`__tty_check_change`), which would stop it before any check ran.
3. **Settings:** `tcgetattr` and the quiet line mode with `TCSAFLUSH` (`LineMode(saved, echo: false)`, `:231-240`); a
   failure of either gives `EndOfInput` (fail closed: nothing is read with the echo on), as `ReadSecret` does (`:149-150`).
4. **The prompt**, then `ESC [ ? 2 0 0 4 h` (bytes `1b 5b 3f 32 30 30 34 68`) written raw through `Write`'s byte path,
   never through `TerminalSafeLine`.
5. **The read:** `poll` on the terminal fd and the self-pipe's read end (both `POLLIN`, no timeout, `EINTR` retried);
   the pipe readable, or `stopped` set, gives `TakenOver`; otherwise one byte is read (as `ReadBytesLine`, `:254-301`) and
   the loop polls again; LF ends the line (a trailing CR is dropped); end of input with no byte gives `EndOfInput`.
6. **Every exit path** (`finally`): `ESC [ ? 2 0 0 4 l` (`1b 5b 3f 32 30 30 34 6c`) raw, the saved settings back, `"\n"`,
   the handlers disposed, both pipe ends closed. A line already read is zeroed on any outcome but `Line`.
7. **After the read:** `stopped` set, or `InForeground()` not true, gives `TakenOver` (the line zeroed).

The self-pipe is `pipe2(O_CLOEXEC)` on Linux (`O_CLOEXEC` = `0x80000`, `RealRulesFileSystem.LinuxCloexec`,
`DetectionRulesFile.cs:666`). `SessionId()` is `tcgetsid(fd)` (Linux `tiocgsid`: `-ENOTTY` unless the fd is the caller's
controlling terminal or the tty has no session); a result of 0 or less is null. `ReadSecret` and `ReadLine` keep #295's
and #296's behaviour, byte for byte. `WindowsConsole.ReadAnswer` throws `InvalidOperationException(NeverReads)` as its
other reads do (`:348-350`); it is never reached (D10). For in-process pty tests, `UnixTty.OpenPath` gains an optional
`Func<bool?>? foreground` seam replacing `InForeground` (a pty the test opened is not the test process's controlling
terminal, so the real query answers `-ENOTTY`).

### D10. The checks (step 1), per platform

`TswapCli/AttachRuleChecks.cs` (new). Seams, each an `internal static` field reset by a test fixture in `finally`
(`StaticSeamCollection`): `Platform` (via `DetectionRulesFile.Location.Platform`, as today), `NamespaceProbe.Calls` (as
today), `SudoEscalated` (`Func<CommandContext, bool>`, default `ctx.Env.SudoEscalated`), `InvokingUid`
(`Func<CommandContext, uint?>`, default the uid `CliEnvironment.CheckInvokingUser` returns for `SUDO_USER`/`SUDO_UID`),
`LegacyTiocsti` (`Func<byte[]?>`), `Processes` (`IProcessTable`, below). In a Debug build only, `CliHost` sets all of
them but the terminal ones to "passes" when `TSWAP_TEST_KEY` is set and `TSWAP_TEST_ATTACH_CHECKS=1` (beside
`TSWAP_TEST_SUDO_BYPASS`, `CliHost.cs:64-70`), for the end-to-end row; a Release build has no such path.

| Check | Linux | macOS | Windows |
|---|---|---|---|
| platform | runs on | refuses: `rule add attach-setting needs Linux: macOS can't turn off TIOCSTI, so a process started from this terminal could type the answer.` (design text; XNU's `ttioctl_locked`, `case TIOCSTI:`, lets a non-root caller push a byte into its controlling terminal open for reading, and no sysctl turns that off) | refuses with `ExtractCommand.WindowsRefusal`, as every `rule add` does (`:699-704`): no operator rules file exists there. Nothing is opened: no terminal, no vault, no file. This is Windows' compromise: entries can't be made or applied there; a real run stores every setting as a secret, and the report's rule line reads `(operator rules aren't applied here: not supported on Windows)` |
| both R5 proofs | `NamespaceProbe.Probe()`: user not proved gives the existing `KernelRefusal`/`ForeignNamespaceRefusal`; user proved and mount not gives `MountRefusal` = `rule add attach-setting and rule move need tswap to prove this is the system's own mount namespace (Linux 6.17 or later, outside any container): the checks it makes read /proc by path. Nothing was read or written.` | not reached | not reached |
| sudo | `ctx.RequireSudo("extract rule add")` (its existing text), then `SudoEscalated` true, else `SudoUserRefusal` = `rule add attach-setting runs under sudo from the vault user's own login: from a root shell there is no vault user whose key could check the value. Nothing was read or written.` | | |
| `legacy_tiocsti` | `/proc/sys/dev/tty/legacy_tiocsti` read whole; passes only when its bytes are exactly `30 0a` (`"0\n"`). Parser-first: the entry's handler is `proc_dobool` (`drivers/tty/tty_io.c` at v6.17, `tty_table`), which prints the boolean as `%d` and a line feed; with it 0, `tiocsti()` returns `-EIO` to any caller without `CAP_SYS_ADMIN` (`if (!tty_legacy_tiocsti && !capable(CAP_SYS_ADMIN))`). A missing file (before Linux 6.2), an unreadable one, `"1\n"`, or any other bytes (a second line, white space, a sign) refuse: `TiocstiRefusal` = `rule add attach-setting needs dev.tty.legacy_tiocsti set to 0, so no process but root can type into this terminal: run sudo sysctl -w dev.tty.legacy_tiocsti=0 and keep it in a file under /etc/sysctl.d/. Nothing was read or written.` | | |
| controlling terminal | `ctx.Terminal?.Invoke()` (the binary's `ControllingTerminal.Open()`, `/dev/tty`); null refuses: `NoTerminalRefusal` = `rule add attach-setting asks for the value on a terminal, and this process has none. Nothing was read or written.` | | |
| foreground (early, B3b) | `InForeground()` not true refuses with D11's foreground text | | |
| process chains | `IProcessTable` (below); a detection refuses with `MultiplexerRefusal` = `rule add attach-setting refuses to run inside a terminal multiplexer or an editor's terminal (tmux, screen, zellij, dtach, abduco, VS Code, JetBrains): another program can type there. Run it in a plain terminal. Nothing was read or written.`; anything unreadable with `ChainUnreadableRefusal` = `rule add attach-setting couldn't check the processes this terminal runs under. Nothing was read or written.` | | |

**The process chains, parser-first** (design step 1, last bullet). `IProcessTable.Read(int pid) → ProcessFacts?`
(`ProcessFacts(int Pid, int ParentPid, byte[] Comm, byte[] Environ)`, `ToString` printing the pid only), null when
anything can't be read. The real Linux table:

- opens `/proc/<pid>` with `O_RDONLY | O_DIRECTORY | O_CLOEXEC` and reads `stat`, `comm` and `environ` with `openat`
  relative to that descriptor, as `PeerIdentity` pins a peer (`PeerIdentity.cs:307`): once the directory is open, a pid
  reused by another process fails the reads (`ESRCH`) instead of answering for it;
- `stat`: the parent is the second field after the **last** `)` (`comm` may hold spaces and `)`; as
  `ChildProcesses.cs:105-106`), decimal digits only, else null;
- `comm`: at most 16 bytes; one trailing LF removed;
- `environ`: read whole, at most `ExtractInputs.MaxFileBytes` bytes (more is null); entries are the NUL-separated byte
  strings (a final empty piece after the last NUL is ignored). An entry's **name** is its bytes before the first `=`, or
  the whole entry when it has none. Compared as bytes, never decoded.

Detection, refusing when **any** process of either chain has:

- an entry whose name is exactly `TMUX`, `STY` or `ZELLIJ` (any value, empty included, and an entry without `=`); names
  are case-sensitive on Linux, compared ordinally;
- an entry whose name is `TERM_PROGRAM` and value `vscode`, or `TERMINAL_EMULATOR` and value `JetBrains-JediTerm`, the
  value compared ignoring ASCII case **(B3b: a tightening)**; every such entry is looked at, not only the first, so a
  second `TERM_PROGRAM` can't hide behind a first;
- a `comm` that starts, ignoring ASCII case, with `tmux`, `screen`, `zellij`, `dtach` or `abduco` (covers `SCREEN`).

The chains: **own**, from this process's parent up to PID 1 inclusive; **session**, from the terminal's session id
(`SessionId()`) up to PID 1 inclusive. Before either, `/proc/self/stat` is read and its first field must equal
`Environment.ProcessId`, else `ChainUnreadableRefusal` **(B3b)**: the pids `getpid`, `tcgetsid` and the `stat` files give
are then in one PID namespace numbering, so the chains name the processes they mean. Each walk stops after PID 1, ends at
a parent of 0, and refuses beyond 256 steps (a loop or a corrupted table). Nothing read is printed, logged or kept after
the check; the `Environ` arrays are zeroed.

What this can't detect is the design's list ("What it can't detect"): restated in the docs task, not graded here.

### D11. The prompt, the answer and the record line

- **The prompt** (design step 5, the design's text): five lines, each through `Validation.TerminalSafeLine`:
  `Type the setting value you expect at <location>, by hand and from memory (don't paste).` /
  `If you have to open the file or the repository to find it, you are trusting what is there: cancel,` /
  `and take it from a source the agent can't write.` /
  `It will be kept as a field on its secret, visible to anyone who can run 'tswap field show'.` /
  `It isn't echoed; an empty line cancels: `.
- **The answer**, in this order: `EndOfInput`, or a `Line` of length 0, is the cancel; `NotForeground` refuses with
  `rule add isn't in the terminal's foreground (run it directly, not in the background or under 'timeout' without
  '--foreground'); nothing was recorded.`; `TakenOver` refuses with `the terminal was taken over during the read; nothing
  was recorded.`; a line holding `1b 5b 32 30 30 7e` or `1b 5b 32 30 31 7e` (`ESC[200~`, `ESC[201~`) or **any byte
  outside `20`-`7e`** refuses with `that answer was pasted or held control characters; type the value by hand. Nothing was
  recorded.` (every setting shape is printable ASCII, so the byte rule costs nothing and makes the marker rule a
  subset). Then the bytes are decoded as ASCII, normalised to NFC, and compared ordinally with the location's NFC value
  from D12; a difference refuses with `the value typed doesn't match the value at <location>; nothing was recorded. If
  you typed it from the file, the file may have been changed: check it against a source the agent can't write.` The
  answer's bytes are zeroed in a `finally`; the strings made from them can't be (a stated parser residual).
- **`rule move` only:** `AttachMac.Matches(key, oldEntry, value)` must hold, else `the value typed doesn't match the
  value recorded for <old location>, or the vault key changed; nothing was recorded. Use rule add at the new location.`
- **The record line**, after the write, written to the terminal only (never stdout or stderr), through
  `TerminalSafeLine`: `Recorded <location> = <value>, beside <key path>[, <key path>…].`, the key paths being D2's
  `Target.KeyPath` texts (redacted, from the file); with no target, `Recorded <location> = <value>, beside no secret yet
  (it attaches once one is there).` `rule move`: `Moved <old location> to <new location> = <value>, beside …`. The value
  has passed the printable-ASCII rule.
- **stdout**, after the write: `Added '<location>' to attach_settings in <rules path>.` / `Moved '<old>' to '<new>' in
  attach_settings in <rules path>.` (no value); a re-add with an equal MAC writes nothing and prints `'<location>'
  already holds this value in attach_settings; nothing changed.` (exit 0, no record line).

### D12. The location, read once, and the suggestion

`TswapCli/AttachLocationRead.cs` (new, Linux), from the parsed location's `<file>`:

1. `realpath(<file>)` must equal `<file>` byte for byte, else `<location>'s file isn't its own real path (a link or a
   moved file); nothing was read.`
2. **Type before any open:** `statx(AT_FDCWD, <file>, AT_SYMLINK_NOFOLLOW (0x100), STATX_TYPE | STATX_MODE |
   STATX_NLINK | STATX_UID | STATX_INO | STATX_SIZE (0x1 | 0x2 | 0x4 | 0x8 | 0x100 | 0x200))`; the returned `stx_mask`
   must hold every requested bit, and `stx_mode & 0xF000` must be `0x8000` (a regular file), else `<location> isn't a
   regular file; nothing was opened.` (a FIFO, a device, a folder, a link). Offsets in `struct statx`
   (`include/uapi/linux/stat.h`): `stx_mask` 0, `stx_nlink` 16, `stx_uid` 20, `stx_mode` 28 (`u16`), `stx_ino` 32,
   `stx_size` 40, `stx_dev_major` 136, `stx_dev_minor` 140; the existing `FStat` reads the first three the same way
   (`DetectionRulesFile.cs:740-747`). Before relying on `stx_dev_major`/`_minor`, check in `fs/stat.c` (`cp_statx`, v6.17)
   that they are copied whatever the mask; if not, stop and report.
3. **Open:** `open(<file>, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC)` with `RealRulesFileSystem`'s
   per-architecture flags (`LinuxOpenFlags`, `:681-692`; an unknown architecture refuses, as there).
4. **The descriptor:** `statx(fd, "", AT_EMPTY_PATH (0x1000), same mask)` must give a regular file with the same
   device and inode as step 2, and `readlink("/proc/self/fd/<fd>")` must equal `<file>` byte for byte (a parent swapped
   for a link, or the file deleted and shown with ` (deleted)`, refuses). Refusal text as step 2's.
5. **Extract's admission** through `ExtractInputs.Collect` over the one path, with a pinned `IExtractFileFacts`
   (`PinnedFileFacts`, new) that answers from the descriptor: `LinkCount` its `stx_nlink`, `Owner` its `stx_uid`,
   `EffectiveUid` the **invoking** user's uid (`AttachRuleChecks.InvokingUid`; null refuses), `Mode`, `FileId` (dev, ino),
   `EntryType` regular, `IsLink` false, `RealPath` `<file>`, and `OpenRead` a read-only `MemoryStream` over one buffer read
   from the descriptor (at most `MaxFileBytes + 1` bytes). **A second `OpenRead` throws `InvalidOperationException`**: the
   file is read once. Any not-read reason refuses: `<location>'s file isn't one extract reads (<reason text>); its entry
   would never act. Nothing was recorded.`, the reason text from `ReportTemplates.FileReason`.
6. **The scan:** `ExtractScan.Run` over that one path with the pinned facts, `Vault` an `ExtractVaultView` over the
   read-only view (no `AttachMacKey`), `RealRun` false, and `RepositoryWords` false (`ExtractRequest` gains `bool
   RepositoryWords { get; init; } = true`; false skips `DetectionRulesFile.LoadRepository`, `ExtractScan.cs:192-198`)
   **(B3b)**: this process is root, and the repository file is agent-writable and would be opened as root. Stated
   consequence: a location that is a K hit only through the repository's `key_words` can't get an entry
   (`not-a-setting-key`, the safe direction). The buffer is zeroed after the scan.
7. **The location's item** (the same lookup as `Verdicts`): with the file's scalar at the key part, in order:
   - the scalar's line holds a valid tswap marker after it (YAML: `Exclusions.YamlMarker` on a comment of that line, as
     `Markers` finds one, `:293-301`): `<location> holds a tswap marker: an earlier run stored this value. Take it back
     first (see "Taking a stored value back").` (design text, the docs section's title);
   - no such scalar: `not-in-file`;
   - `not-a-setting-key`, `never-suggest`, `no-shape`: the verdict's own computation, without the target condition
     (`SettingShapes.LocationVerdict(item, …)`, the part of `Verdicts` before `no-target`, shared so the two can't drift);
   - `FieldRules.ValidateValue(value)` refusing: `field-value`.
   Each refuses with `<location> can't have an attach entry: <text>. Nothing was recorded.`, `<text>` the `NoteTexts`
   sentence for the reason (`not-in-file`: `there is no value at this location in the file`; `never-suggest`: `the value
   there may be a secret`; `field-value`: `the value there can't be held in a field`). The value itself is never shown.
8. The targets for D11's record line: `Verdicts`' targets for this item (possibly none).

### D13. The write under the lock

`DetectionRulesFile.Change` (`:488-598`) is split, behaviour-preserving, into its lock-and-write core and the list edit:
`internal static string ChangeAttach(Func<IReadOnlyList<AttachEntry>, AttachChange> decide, Action<string> warn)`, where
the core does what `Change` does today (folder, lock, stale temporaries, the trusted read and validation, the write) and
`decide` gets the current entries **under the lock** and returns the new list and the stdout line, or a refusal, or "no
change" with its note. `Change` keeps its signature and its tests (`DetectionRulesFileTests`, `ExtractRuleCommandTests`)
stay green unchanged.

- **add:** an entry with this location keeps its `id`; its new MAC (computed now, from D12's NFC value, never a re-read)
  equal to the stored one is "no change" (D11's note); otherwise its `value_mac` is replaced. No entry: an `id` is drawn
  (`AttachRuleChecks.RandomId`, a seam; default 8 bytes of `RandomNumberGenerator` as 16 lower-case hex) and drawn again
  while it equals an `id` in the file under the lock; the entry `{ id, location, value_mac }` is appended.
- **move:** the old location must still have an entry whose `id` and `value_mac` equal those read before the prompt, and
  the new location none, else `the rules changed while rule move ran; nothing was recorded. Run it again.`; only the
  entry's `location` is replaced.
- The written file must pass `Validate` (the core checks its own output; a failure is an internal error, nothing
  renamed).

### D14. `extract rule move attach-setting <old> <new>`

D8's steps with these changes: both locations pass `LocationReason`; `old == new` (ordinal) refuses before anything is
read: `rule move needs two different locations; to confirm a location's value again, use rule add.`; after step 1's
checks, **before the vault and the prompt**, the current rules file is read (`ReadTrusted` and `Validate`) and the old
location must have an entry (`<old location> has no attach entry; nothing was recorded.`) and the new none (`<new
location> has an attach entry already; remove it first or use rule add there. Nothing was recorded.`); steps 2-5 run on
the **new** location; then D11's MAC check against the old entry; then D13's move and D11's lines.

### D15. Usage

`RuleUsage` (`ExtractCommand.cs:668-670`) gains `| sudo <prefix> extract rule add attach-setting <location> | sudo
<prefix> extract rule move attach-setting <old location> <new location>` before the help sentence; `HelpUsage` (`:17-18`)
gains `| extract rule move attach-setting <old> <new>`. Both need the owner's sanction for one test (see "Existing
tests"); without it, leave `RuleUsage` as it is and say so in the commit.

## Tasks

Tasks 1-5 are fill-time attach (testable alone: tests write entries into `FakeRulesFileSystem` with MACs from
`AttachMac.Compute` over `RecordVaultTestSupport.VaultKey`); tasks 6-10 are `rule add|move`. If review shows the two
should be separate briefs, the seam is between Task 5 and Task 6.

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

### Task 6: `ITerminal.ReadAnswer`

Files: `TswapCli/ITerminal.cs`, `TswapCli/ControllingTerminal.cs`; tests `TswapTests/ControllingTerminalAnswerTests.cs`
(new, [Linux]: pty rows send SIGCONT to the test process as `ReadSecret_Resume_DiscardsWhatWasTypedBeforeTheStop` does,
`ControllingTerminalPtyTests.cs:91-108`), `TswapTests/FakeTerminal.cs` (a scripted `ReadAnswer`).

Write the tests, run them and quote the failures, then write the code (D9). Each row opens its own `openpty` pair,
opens the terminal side with `UnixTty.OpenPath(path, calls, foreground)`, and reads what the code wrote from the master.

| Test | Input | Expected |
|---|---|---|
| `Line` | type `bearer\r` | `Line` with `bearer`; written: the prompt, then `1b 5b 3f 32 30 30 34 68`, later `1b 5b 3f 32 30 30 34 6c`; echo off during the read; settings put back (flags equal before and after) |
| `PasteMarkers_Returned` | type `1b 5b 32 30 30 7e` `x` `1b 5b 32 30 31 7e` `\r` | `Line` holding those bytes (the caller refuses) |
| `EndOfInput` | Ctrl+D (`04`) at line start | `EndOfInput`; paste off written |
| `NotForeground_Before` | `foreground` seam false | `NotForeground`; nothing written to the master; no `tcsetattr` call |
| `TakenOver_Cont` | after the mode is set, `kill(getpid(), SIGCONT)` | `TakenOver` at once (no further typing), no `ResumedText`, paste off written, settings restored |
| `TakenOver_ForegroundAfter` | seam true before, false after the line | `TakenOver`, the line zeroed (a buffer seam observes it) |
| `SettingsFail` | `tcgetattr` seam fails | `EndOfInput`, nothing read |
| `ReadSecret_Unchanged` | every `ControllingTerminalPtyTests` row | green unchanged |
| `Signal_PasteOff` [Linux, end-to-end] | the built binary's `extract rule add` on a `setsid` pty (Task 10's harness) at the prompt, SIGTERM to it | the master shows the paste-off sequence after the on sequence; exit by the signal |

The SIGINT, SIGQUIT and SIGHUP handlers are pinned by a unit row over the handler list (each registered, each writes the
paste-off bytes through a recording writer), since those signals end the process.

Break-it-once: write `ResumedText` and resume in the SIGCONT handler → `TakenOver_Cont` fails (the read waits); drop the
`finally`'s paste-off → `EndOfInput` fails.

### Task 7: the checks

Files: `TswapCli/AttachRuleChecks.cs` (new, with `IProcessTable` and the Linux table), `TswapCli/CliHost.cs` (the Debug
switch); tests `TswapTests/Extract/AttachRuleChecksTests.cs` (new; the table rows over a fake `IProcessTable`; the real
table read only for processes the test started).

Write the tests, run them and quote the failures, then write the code (D10).

| Test | Seams | Expected |
|---|---|---|
| `Order` | each check made to fail in turn, the earlier ones passing | the refusal of the first failing check; later seams never asked |
| `Windows` | platform Windows | `WindowsRefusal`; `ctx.Terminal`, `ctx.Storage` and every check seam never asked |
| `MacOs` | platform Mac | the macOS text; nothing else asked |
| `R5_User`, `R5_Mount` | `FakeNamespaceCalls` foreign user; proved user, mount `0xF0000002` | the user refusal; `MountRefusal` |
| `RootShell` | `RequireSudo` passes, `SudoEscalated` false | `SudoUserRefusal` |
| `Tiocsti` | bytes `0a30`, `31 0a`, `30`, `30 0a 30 0a`, `20 30 0a`, null; and `30 0a` | each refuses with `TiocstiRefusal` except `30 0a` |
| `NoTerminal` | `ctx.Terminal` returns null | `NoTerminalRefusal` |
| `Background_Early` | `FakeTerminal.InForeground` false | the foreground text; no process read |
| `Chain_EachMarker` | own chain `[self → 900 → 1]`, one row each: `TMUX=` (empty), `TMUX` (no `=`), `STY=x`, `ZELLIJ=0`, `TERM_PROGRAM=vscode`, `TERM_PROGRAM=VSCode`, `TERMINAL_EMULATOR=JetBrains-JediTerm`, a second `TERM_PROGRAM=vscode` after `TERM_PROGRAM=x`, comm `tmux: server`, `SCREEN`, `zellij`, `dtach`, `abduco` | `MultiplexerRefusal` |
| `Chain_SessionOnly` | the marker only in the session leader's ancestor (the `env_reset` and `use_pty` case: own chain clean) | refused |
| `Chain_Clean` | `TERM_PROGRAM=gnome-terminal`, `TMUXX=1`, `XTMUX=1`, comm `bash` | passes |
| `Chain_Unreadable` | `Read` null for one ancestor; `/proc/self/stat` pid differs from the process id; a loop of 257 | `ChainUnreadableRefusal` each |
| `Chain_NoValueKept` | a seam environment holding a stored value | not in any output; arrays zeroed after the check |
| `RealTable_OwnChild` [Linux] | the real table over a `sleep` child the test starts with `TMUX=t` in its environment | `Read(child)` finds the name; its parent is the test process |
| `DebugSwitch_ReleaseHasNone` | a source test over `TswapCli/*.cs` | every occurrence of `TSWAP_TEST_ATTACH_CHECKS` lies between an `#if DEBUG` and its `#endif` |

Break-it-once: compare `TERM_PROGRAM` only on the first entry → the second-entry row fails; skip the session chain →
`Chain_SessionOnly` fails.

### Task 8: the location read and the suggestion

Files: `TswapCli/AttachLocationRead.cs` (new), `TswapCore/Extract/SettingShapes.cs` (`LocationVerdict`),
`ExtractScan.cs` (`RepositoryWords`); tests `TswapTests/Extract/AttachLocationReadTests.cs` (new, [Linux]: real files
in a temp folder owned by the test user, the invoking uid seam set to that user; no root needed).

Write the tests, run them and quote the failures, then write the code (D12).

| Test | Location | Expected |
|---|---|---|
| `Reads_Once` | a good file; a facts wrapper that counts `OpenRead` | one read; a second `OpenRead` throws |
| `Fifo_NoHang` | a FIFO at the path | refused before any open (the `open` seam never called), no hang |
| `Folder`, `Symlink`, `HardLinked`, `Oversized`, `OtherOwner` (invoking uid seam = another uid) | | each refused with its text |
| `NotItsRealPath` | `<file>` through a folder link | refused (realpath) |
| `ParentSwapped` | an `open` seam that swaps a parent folder for a link between `statx` and `open` | refused by the descriptor's real path |
| `HelmTemplate`, `ConfigLike`, `ExcludedPath` | | refused, naming the reason |
| `Marker` | `token_url: ""  # tswap: x` | the marker text |
| `NotInFile`, `NotSettingKey`, `NoShape` | | each text |
| `NeverSuggest_Vault` | the value stored in the vault; one containing a stored value; an F hit (a planned value equal); a key holding a stored value | the never-suggest text each, before any prompt |
| `ValidateValue` | a shape-passing value `ValidateValue` refuses (a seam: no real shape can) | the field-value text |
| `RepositoryWordsIgnored` | a K hit only through `.tswap/detection.json` | `not-a-setting-key`; the repository file never opened (a facts seam records opens) |
| `NoValueInText` | every row | no value in any refusal |

Break-it-once: drop the descriptor `readlink` check → `ParentSwapped` fails; allow a second `OpenRead` → `Reads_Once`
fails.

### Task 9: `rule add attach-setting`

Files: `TswapCli/Commands/ExtractAttachRule.cs` (new), `ExtractCommand.cs` (`Rule`, `RuleUsage`, `NotInThisVersion`
removed), `TswapCore/Extract/DetectionRulesFile.cs` (`ChangeAttach`), `TswapCli/ExtractReportTemplates.cs`
(`ExceptionLines`); tests `TswapTests/Extract/AttachRuleAddTests.cs` (new; in process: `FakeTerminal` with scripted
`ReadAnswer` outcomes, `FakeRulesFileSystem`, every D10 seam passing unless the row says, a `FleetMachine` vault).

Write the tests, run them and quote the failures, then write the code (D8, D11, D13).

| Test | Setup | Expected |
|---|---|---|
| `Adds` | a good location, answer = the value | exit 0; the rules file holds `{ id, location, value_mac }` with D1's MAC under the vault key; stdout the added line; the terminal the record line naming the target's key path; the value nowhere on stdout or stderr |
| `Prompt_Exact` | | the five prompt lines, before the read; nothing about the value written before the answer |
| `Cancel` | `EndOfInput`; empty line | exit 1, cancel text, nothing written |
| `Pasted` | a line with `1b 5b 32 30 30 7e`; a line with `09`; with `7f` | the pasted text, nothing written |
| `Mismatch` | another value; a planted value (the file changed before the read, answer the expected one) | the mismatch text, no hint of either value, nothing written |
| `Nfc` | answer bytes are ASCII, file value ASCII | equal (NFC on both) |
| `NotForeground`, `TakenOver` | those outcomes | their texts, nothing written |
| `ReAdd_Same` | `Adds` twice | second: no write (the file's bytes and mtime-free content unchanged), the "already holds" note, exit 0, no record line |
| `ReAdd_New` | `Adds`, then the file's value and answer changed | same `id`, new `value_mac` |
| `IdRedrawn` | `RandomId` seam returns an existing `id` then a fresh one | the fresh one |
| `Concurrent` | the `decide` callback sees an entry at this location added after the prompt (a `FakeRulesFileSystem` seam) | that entry's `id` kept |
| `NoTarget` | a location with no target | the record line ends `beside no secret yet (it attaches once one is there).` |
| `TargetPath_Safe` | a target key path holding LF and ESC (C# escapes) | one escaped line |
| `Unfingerprinted` | a record without fingerprints | the `FingerprintTexts.Refusal` text, before any read |
| `NoStdinRead` | `ctx.Console` input `bearer\n` (a pipe) and no terminal answer (cancel) | nothing written: stdin never read |
| `UserFolderUntouched` | run as the test user with the vault opened once before (as a user's vault has been) | every file under the config folder byte-identical, none new; a change is a stop and report (never a narrowed assertion) |
| `ThenRunAttaches` | `Adds`, then a real `extract` | attached (Task 3's `Attaches`) |
| `ThenValueChanged` | `Adds`, then the file's value changed, then a real run | `value-changed`, stored, suggested |
| `ReKeyed` | `Adds`, then the run against another vault | `value-changed`; `rule add` again keeps the `id` and the run attaches |
| `TakeBack` | the design's scenario: a run stored the value as `S`; `rule add` refuses (marker); `get`, put back, `delete S`, `rule add`, run | attached; field label `extract:<id>` |

Break-it-once: compare before NFC on one side only → `Nfc` with an NFD-shaped seam value fails; write before the
mismatch check → `Mismatch` fails (a file written).

### Task 10: `rule move attach-setting`, the end-to-end rows

Files: `TswapCli/Commands/ExtractAttachRule.cs`; tests `TswapTests/Extract/AttachRuleMoveTests.cs` (new),
`TswapTests/EndToEndTests.cs` (two rows).

Write the tests, run them and quote the failures, then write the code (D14).

| Test | Setup | Expected |
|---|---|---|
| `Moves` | an entry at L1; the clone moved to L2; answer = the value | same `id` and `value_mac`, `location` L2; the next run attaches with the same label |
| `Same` | `move L L` | refused before anything is read |
| `NoOld`, `NewTaken` | | refused before the vault opens and before any prompt |
| `MacMismatch` | the file's value at L2 changed and typed (matching the file, not the MAC) | the MAC text, nothing written |
| `Concurrent_Removed` | the old entry removed under the lock (seam) | the "rules changed" text, nothing written |
| `EchoPipe` | stdin `v\n`, terminal cancel | nothing written |
| `Background` [Linux, end-to-end] | the built binary in a `setsid` session on a pty (as `EnrolOnPty`), bash with `set -m`, `tswap extract rule add attach-setting <L> & wait`, env `TSWAP_TEST_KEY`, `TSWAP_TEST_SUDO_BYPASS=1`, `TSWAP_TEST_ATTACH_CHECKS=1` | exit 1, the foreground text, no prompt text on the master |
| `Foreground_Prompts` [Linux, end-to-end] | the same in the foreground, an initialised test vault and a good file; the test types the value after the prompt shows | exit 0, the record line on the master, the rules file (a `TSWAP_TEST_ATTACH_CHECKS` location under the test folder) holds the entry |

Break-it-once: drop the early foreground check and the read's before-check → `Background` fails (the prompt appears).

### Task 11: the invariant (I8) and the JSON hand-over note

File: `TswapTests/Extract/ExtractRealRunInvariantTests.cs`. The generator gains, for `i % 20 == 9` (20 cases), a setting
beside a target with an entry: half with the right MAC (attached), a quarter with a wrong one (`value-changed`), a quarter
whose target record holds the field under another label (`field-kept`, reverted). Invariants added: **I8** every K hit
is stored with a marker unless an applied entry attaches it; every attached value's span is byte-identical and the value
is in no record; no field is written but through an entry; no suggested value meets a never-suggest cause. Floors:
`attached` ≥ 8, `value-changed` ≥ 4, `field-kept` ≥ 4. Write it, run it, quote the failures. Break-it-once: let an
attached item also be stored → I8 fails.

### Task 12: docs (last)

Files: `docs/commands.md` (the `extract` sections: attach in a real run, `value-changed`, the notes, `rule add|move
attach-setting` with every check and its remedy, what can't be detected, the record line, the generated command block),
`docs/security-model.md` (the attach paragraph: the operator's terminal condition and its residuals, the online test,
the MAC), `AGENTS.md` (the command list: `extract rule add|move attach-setting` under sudo), `TswapTests/Docs/
us-spellings-allowed.txt` if needed. Remove "not in this version" (`docs/commands.md:1262-1264`, `:1338`). The test:
the existing doc-link, command-reference and spelling tests pass. No security advisory or CVE id.

## Platforms

CI runs the unit suite on Linux, macOS and Windows. Rows are marked [Unix], [Linux], [Windows] as stated; the rest run
everywhere.

- **Linux:** everything. Pty rows and the real process table only on Linux.
- **macOS:** fill-time attach works (rules are applied on the file checks, design "Platforms"): Task 3's `Attaches_MacOs`.
  `rule add|move` refuse with the TIOCSTI text before anything is opened. `ReadAnswer` compiles but isn't called; its
  pty rows are [Linux] (the self-pipe uses `pipe2`, Linux-only).
- **Windows:** no operator rules file, so no entry applies and none can be made: `rule add|move` refuse with
  `WindowsRefusal` before the terminal, the vault or any file is touched (`Order`'s `Windows` row and `Windows_NoAttach`
  run in Windows CI). A real run stores every setting as a secret and prints the "not applied here" rule line. This is the
  owner's Windows compromise: it works, it is tested, and it attaches nothing.
- Line endings, paths and case rules as B3a's "Platforms" section.

## JSON: what the second to merge adds

B4b (D9) leaves attach for JSON to whichever of B3b and B4b merges second. Attaching works on items and key paths, never
on the file text, so the code is format-agnostic except in two places. **If B3b merges second**, B3b's last task (after
Task 12, before the full run) adds; **if B4b merges second**, B4b adds after merging B3b:

1. **The marker check at `rule add`** (D12 step 7) also recognises a JSON marker at the location: the scalar's value
   matching `Exclusions.JsonMarker` with `json` among its words, as `Markers` does (`SettingShapes.cs:302-306`).
2. **Rows:** `Attaches_Json` (an entry at `<real path>/app.json#auth.token_url@1` with the right MAC: attached, the
   value's bytes unchanged, the field written), `ValueChanged_Json`, `MarkerTarget_Json` (a `"# tswap: s1:json"` sibling),
   `RuleAdd_Json` (Task 9's `Adds` on a JSON file, incl. a key holding `.` written `auth\.token_url`), and the I8 rows in
   B4b's JSON invariant generator.
3. **B4b's `AttachEntries_StillRefused`** (B4b's Task 4 table) is deleted, like B3a's `AttachEntries_Refused` below
   (needs the same sanction).

Nothing else differs: `Verdicts`, the MAC, the field plan and the report read items, not text.

## Existing tests

**Needing the owner's sanction** (B3a's brief removes D1.6 "until B3b" and sanctions no B3b test change; the commit that
makes each change names it as "owner-sanctioned <date>"):

1. `ExtractRealRunTests.AttachEntries_Refused` (`:144-158`): deleted; the refusal it pins is removed (D3). Task 3's
   `Attaches` replaces it.
2. `ExtractRealRunTests.AttachEntries_DryRunReports` (`:160-175`): its assertion `Assert.DoesNotContain(
   ExtractScan.AttachNotInThisVersion, run.Err)` is removed (the constant no longer exists); its other assertions stay.
3. `ExtractRuleCommandTests.RuleAddAttachSetting_RefusesInThisVersion` (`:471-485`): deleted; Tasks 9 and 10 replace it.
4. `ExtractRuleCommandTests.Usage` (`:173-175`), the expected usage text of five refusal rows: gains D15's two forms.
   Without a sanction, D15's `RuleUsage` change is dropped instead.

**Input only (controller ruling requested, as for B3a's `StderrTemplatesTests`):**

5. `ExtractRuleCommandTests.ExceptionRowList` (`:178-200`): rows `not-in-this-version-add` and `-move` (`:185-186`)
   removed; one row per new refusal of D10-D14 added. The drift test's assertion (every template produced, none extra) is
   unchanged.
6. `StderrTemplatesTests.ExceptionLines_EachProduced_NoneExtra`: the producer block for `AttachNotInThisVersion`
   (`StderrTemplatesTests.cs:188-195`) removed; producers for the new exception texts come through row 5.

**Setup, not assertions:** fixtures that need an attach key get `RecordVaultTestSupport.VaultKey`. Every other assertion
stays; any other that would change is a stop and report.

## File ownership

| File | B3b |
|---|---|
| `TswapCore/Keyring/RecordKeyDerivation.cs` | `DeriveAttachKey` |
| `TswapCore/Extract/AttachMac.cs`, `AttachFields.cs` | new |
| `TswapCore/Extract/ExtractVault.cs`, `ExtractScan.cs`, `SettingShapes.cs`, `ExtractFields.cs`, `Detection.cs` (`ItemAction`), `DetectionRulesFile.cs` (`ChangeAttach`) | edits |
| `TswapCore/Fields/FieldEdits.cs` | `FieldEdit.Who` (D4) |
| `TswapCli/ITerminal.cs`, `ControllingTerminal.cs` | D9 |
| `TswapCli/AttachRuleChecks.cs`, `AttachLocationRead.cs`, `Commands/ExtractAttachRule.cs` | new |
| `TswapCli/Commands/ExtractCommand.cs`, `ExtractWrite.cs`, `ExtractVaultView.cs`, `ExtractReportTemplates.cs`, `CliJson.cs`, `CliHost.cs` | edits |
| `docs/commands.md`, `docs/security-model.md`, `AGENTS.md` | Task 12 |
| `TswapTests/…` | the new files above; the changes under "Existing tests" |

B4b, in flight, edits `ExtractScan.cs`, `ExtractCommand.cs` and `ExtractReportTemplates.cs` too: the later of the two
merges `origin/main` first and resolves there; neither changes the other's rules.

## Out of scope

- Automatic attach (#513); non-K setting keys; new setting words or shapes.
- The terminal residuals the design lists under "What it can't detect" (a sandbox's or an MCP layer's job).
- B4b's JSON plan (only the attach rows above, by whichever merges second); B5a, B5b, B7.
- Hardening `rule list` or `rule remove attach-setting` (unchanged: no vault, no terminal).

## Checks for the controller

Manual, after the build, on the spare test machine (Linux 6.17 or later, outside any container, real sudo; never the
owner's keys):

1. `sysctl dev.tty.legacy_tiocsti=1`: `rule add` refuses with the remedy; at `0` it proceeds.
2. Inside tmux, screen and a VS Code terminal (`sudo` with its default `env_reset` and `use_pty`): refused.
3. A paste in GNOME Terminal and kitty at the prompt: refused, the terminal usable afterwards.
4. Ctrl+Z then `fg` during the prompt: the take-over text, the terminal usable, bracketed paste off.
5. `sudo tswap extract rule add … &` and `sudo timeout 30 tswap extract rule add …`: the foreground text.
6. `echo v | sudo tswap extract rule add …`: nothing written.
7. A successful add, then a real run attaches; a changed value gives `value-changed`; `rule move` after `mv` of the clone.

## Questions for the owner

1. **Sanction** for "Existing tests" items 1-4 (item 4 only if the usage should show the new forms).
2. **One brief or two:** fill-time attach (Tasks 1-5, 11) and `rule add|move` (Tasks 6-10) are two subsystems with one
   dependency (the MAC and the verdict function). The rules say to split such a brief; this one is drafted whole as
   dispatched, with the seam marked at Task 5/6. Split now, or on review if rounds pass about five?
3. **Several targets, one dropped** (D5.6): B3b keeps a value attached while any attachment survives, rather than
   converting it and dropping the rest. The design speaks of one target; confirm.

## Amendment history

- 2026-12-08: first draft, expanding B3a's outline against the design and B3a as built at 25792a4.
