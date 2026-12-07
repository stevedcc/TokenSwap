# Brief B3a: `tswap extract` stores YAML secrets and rewrites them as markers (#171)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.4.0, which ships B3 and B4 (JSON) together: every interface below that names YAML is shaped so B4 adds
JSON beside it, not a second path. **B3 is split** (see "The split"): this brief is B3a, the store and the rewrite;
B3b, operator-attached settings, is outlined at the end and drafted after B3a merges.

**Base.** B3a is built after T73 (PR #520, `brief/t73` at fa3c0c1), T72b (PR #521, `brief/t72b` at 2bad4b1) and B6
(`brief/b6`, `check --plaintext`, draft cd68019; the design: "any time, before B3") have all merged, on `origin/main` at that point; branch `brief/b3`. Code citations are at main 5d8f389 for files neither PR
touches, at T72b 2bad4b1 for `TswapCore/Extract/`, `TswapCli/Commands/ExtractCommand.cs`, `TswapCli/ExtractReportTemplates.cs`
and `TswapCli/CliJson.cs`, and at T73 fa3c0c1 for `TswapCore/Markers/`, `TswapCore/VaultWriter.cs` and the value commands.
If a citation no longer holds after the merges, the merged code wins; say so in the task's commit message.

Read first, in this order:

- AGENTS.md and CLAUDE.md;
- the design, `docs/design/2026-12-171-bootstrap-design.md` (main, ruled through round 17): "The command" (exit codes,
  the agent rule, `--dry-run`, `--json`), "Process hardening", "Detection" item F and the precedence table, "Key
  scalars", "Parsing", "The marker vocabulary", "`plain-type`", the refusal table and `k8s-data`, "Ingest", "The
  rewrite", "Leftovers", "Threat model", the B3 row of "Briefs", and "Tests" (I1-I8);
- issue #518 (design amendments the briefs made). B3a follows each: the owner's redaction decision (values with a hit
  redact by containment at any length, no-hit values only as a whole token), T72b's `account_key` and dotted-quad
  host, T73's widened resolvers and number-shape rule, and "cross-check T72b's and T73's resolvers in whichever lands
  second" (B3a does it, Task 5);
- `docs/briefs/t72b-extract-detect.md` (D1, D6, D7, D11, D12), `docs/briefs/t73-marker-metadata.md` (D4, D7, D9) and
  `docs/briefs/b6-check-plaintext.md` (Task 1: `SecretMatcher.Matches` and `MatchedSpan`), on their branches;
- the code: `TswapCore/Extract/ExtractScan.cs`, `Detection.cs`, `OutputRedaction.cs`, `ExtractInputs.cs`,
  `SettingShapes.cs`, `ExtractNaming.cs`, `ValueShapes.cs`, `PlainScalarTypes.cs`; `TswapCli/Commands/ExtractCommand.cs`,
  `TswapCli/ExtractReportTemplates.cs`, `TswapCli/CliJson.cs`; `TswapCore/Markers/MarkerFill.cs`, `MarkerSyntax.cs`,
  `YamlTypes.cs`; `TswapCli/Commands/ToCommentCommand.cs` (`:27-33`, the metadata-only open this brief copies),
  `TswapCli/Commands/FingerprintRedaction.cs` (`:19-28`), `TswapCli/Commands/IngestCommand.cs`,
  `TswapCli/ValueCommandFields.cs` (`Stage`), `TswapCore/VaultWriter.cs` (`Find` `:59`, `SetValue` `:104`, `SetFields`
  `:127`, `Commit` `:321`), `TswapCore/VaultView.cs` (`LoadAll` `:47`, `Fields` `:107`, `BuildIndex` `:143`),
  `TswapCore/Fingerprints/FingerprintIndex.cs` (`FingerprintHit` `:9`, `IsShortValue` `:72`, `Scan`),
  `TswapCore/Fingerprints/TokenBoundary.cs`, `TswapCore/Fields/FieldSecretCheck.cs` (`Refusal` `:34`),
  `TswapCore/Fields/FieldRules.cs`, `TswapCli/FieldWhoSource.cs`, `TswapCore/FileOwnership.cs` (`WriteAtomic` `:159-186`),
  `TswapCore/Prompt.cs` (`:149-163`);
- the tests: `TswapTests/Extract/` (T72b's `ScanFixture` in `ExtractCommandTests.cs:15-63`, `ExtractInvariantTests.cs`),
  `TswapTests/Markers/MarkerFillInvariantTests.cs`, `TswapTests/RecordVaultTestSupport.cs` (`InitRecordVault`),
  `TswapTests/FleetMachine.cs`, `TswapTests/EvilValues.cs`, `TswapTests/VaultFreeCommandTests.cs`,
  `TswapTests/ClassicVaultRefusalTests.cs`.

The standard rules hold:

- one commit per task, in the order given; **test first, every task**: write the task's tests, run them and quote the
  failures in your notes, then write the code. A test that pins behaviour that already holds passes as soon as it is
  written; its break-it-once mutation is then the evidence;
- a break-it-once check per key test: name in the commit message which line you changed and which test failed;
- `./runtests.sh --unit` after each task, the full `./runtests.sh` at the end;
- no hardware suites, `ykman`, `sudo`, real YubiKeys, FIDO2 keys, TPMs or Secure Enclaves, and never
  `~/.config/tswap`; test vaults only (`TSWAP_TEST_KEY`, `InitRecordVault`);
- commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` and name their paths
  (`git commit -F msg -- <paths>`); no push, merge or rebase;
- stop and report when the brief can't be built as written;
- **no existing test's assertion changes** except those named in "Existing tests". If any other T72b or T73 assertion
  would change because a B3a rule applies (`elsewhere`, the trial fill, F, the vault's names), stop and report the test
  and the row; don't edit it;
- no message, report line, `--json` field, exception text, test failure text or log holds a value from a scanned file
  or the vault, or any form of one, beyond the design's disclosures and T72b D7's stated residuals;
- tests use a fixed clock (`FleetMachine.Clock`) and no sleeps.

## What is wrong (evidence)

After T72b and T73, `tswap extract` finds secrets and reports them, and the fill engine can write `plain` and `single`
values back exactly, but nothing stores a value or changes a file:

- every extract run is a dry run: without `--dry-run` it refuses (`ExtractCommand.cs:94-95`, `DryRunOnly`);
- the scan never opens the vault (`ExtractCommand.cs:24`, `NeedsVault => false`; `ExtractScan.Run`, `:98-189`, takes no
  vault), so every name is shown as new, no value is recognised as already stored, rule F (design, "Detection") doesn't
  exist (`Detection.cs:5-18` has no F flag), and key segments holding a stored value are printed;
- hardening runs at the start (`ExtractCommand.cs:96`): fine for a run with no vault, but a run that unlocks must harden
  after the unlock (design, "Process hardening", `PeerIdentity.cs:84-97`);
- a `data:` value of a Kubernetes Secret is reported `k8s-data` with the move-it-out advice (`ExtractScan.cs:276`), and
  nothing decodes it;
- `MarkerFill.Fill` fills **every** marker of a file and refuses the whole file on any malformed one or any
  marker-shaped text elsewhere (`MarkerFill.cs:76-127`), so it can't be extract's trial fill or verification (c),
  which must fill only the markers this run inserted (design, "The rewrite" 3(c));
- `DirectoryOwnerMatcher.WriteAtomic` keeps the mode but not the group (`FileOwnership.cs:178-181`);
- the skill text still says agents may read config files freely (`Prompt.cs:163`), with no rule about extract's runs.

A user adopting tswap is still left with `sudo tswap add` per value, or the agent reading the file (#171).

## The split (design rule: "split along dependency lines")

The design's B3 row covers two subsystems with one dependency between them:

| Brief | Provides | Consumes | When |
|---|---|---|---|
| B6 | `SecretMatcher.Matches(content)` → `MatchedSpan(Start, End, Token, Kind)`: the spans `redact` replaces, short values as whole tokens; `check --plaintext` | | before B3a |
| **B3a** (this brief) | the vault in extract (open, unlock order, hardening after it); vault dedupe and names; F; key redaction by stored values; `k8s-data` decoding; fields (`consumers`, `kind`, `plain-type`); the trial fill, the rewrite, `elsewhere`, verification; the vault write and the file write; leftovers and exit 3; the dry run with the vault; the agent rule | T72b, T73, B6 (`Matches`, D8) | after all three merge |
| **B3b** (outline below) | operator-attached settings: `K_attach` and `value_mac`; the fill-time checks, `attached`/`value-changed`, field names, the `extract:<id>` label, ownership, the trial write, `notes`; `rule add\|move attach-setting` with the terminal, signal, process-chain and foreground checks and the stopped read | B3a (its vault write, the planned values, the fields path) | after B3a merges |
| B4 | JSON planning and rewrite, attach included | B3a, B3b | after B3b |

B3a alone is a complete, safe feature: every K hit, a setting-shaped one included, is stored with a marker, which is
the design's v1 outcome wherever no attach entry applies. Until B3b, B3a's real run refuses a run whose applied
operator rules file holds an `attach_settings` entry (D1), so no entry's location is ever converted by a build that
can't honour it. 0.4.0 is tagged only after B4, so no release carries either refusal.

## Design decisions

Decisions the design left open, or that tighten it toward fail-closed, are marked **(B3a)**.

### D1. The command, in order

`HelpUsage` becomes `extract [--dry-run] [--json] [--prefix P] <file-or-folder ...> | extract rule list | extract rule
<add|remove> <kind> <text>` (unchanged). Description unchanged. `NeedsVault` **true** (the vault is opened by every scan;
`extract rule …` never touches `ctx.Storage`, so it still resolves no config folder: `VaultFreeCommandTests`'s
`ExtractRuleList_WithoutAHomeFolder_ResolvesNoConfigFolder` keeps passing). The whole of `Execute` stays inside T72b
D12's catch.

A scan, real or dry, in this order. Each refusal exits 1 with nothing on stdout and no file written:

1. `args[0] == "rule"`: T72b D9, unchanged (`rule add attach-setting` and `rule move` keep `NotInThisVersion` until
   B3b).
2. Privilege (T72b D1.2), unchanged.
3. Options (T72b D1.3), unchanged. The `DryRunOnly` refusal (T72b D1.4) stays here until Task 7 removes it.
4. **The vault, metadata only** **(B3a: before R5, so a refusal of the vault comes before any rules-file access)**:
   `ctx.Storage.LoadConfig()`, `ctx.Unlock(config)`, `ctx.OpenVault(key)`, `FingerprintKeys.Derive(key)`, then
   `FingerprintRedaction.Matcher(ctx, view, keys, "extract", changesFile: !dryRun)`, exactly as `tocomment` does
   (`ToCommentCommand.cs:27-33`). That refuses a vault with unfingerprinted records, pointing to `sudo tswap vault
   reindex`. A dry run that can't open the vault fails as `tocomment --dry-run` does. This is the run's only agent or
   broker connection.
5. **Hardening, right after the unlock** (design, "Process hardening"): `ExtractCommand.Harden` (T72b's seam), before any
   input is read. It now runs after step 4 in a dry run too, since a B3a dry run unlocks.
6. R5 and the operator rules file (T72b D8, D9), unchanged. **(B3a)** A real run whose operator rules are `applied` and
   hold one or more `attach_settings` entries refuses here: `TswapException(AttachNotInThisVersion)`,
   `'tswap extract' can't honour attach-setting entries in this version, so it won't convert their locations. Run it
   with --dry-run, or remove the entries (sudo tswap extract rule remove attach-setting '<location>').` A dry run
   reports them as T72b does.
7. Inputs, judgement, names, settings (T72b, with D2-D5 here), then the plan (D6-D8).
8. **(B3a)** A real run in which any **read** input is JSON refuses: `TswapException(JsonNotInThisVersion)`,
   `'tswap extract' rewrites YAML files only in this version; run it on YAML files, or with --dry-run to see what it
   would do to <n> JSON file(s).` Nothing has been written yet. B4 removes this step.
9. A real run only: the vault write (D9), then the file writes (D10).
10. The report (D11) and the exit code (D12).

Every input is still read and judged before any output on stdout.

### D2. The vault in the scan: `IExtractVault`

`TswapCore/Extract/ExtractVault.cs` (new):

```csharp
public enum VaultMatchKind { Current, Previous, SetAside }

/// <summary>A stored secret whose value equals a scalar's exactly. ToString prints the kind only.</summary>
public sealed record VaultMatch(string Name, VaultMatchKind Kind, bool Burned);

/// <summary>What extract asks of the vault: metadata only, no value decrypted. ToString prints counts only.</summary>
public interface IExtractVault
{
    /// <summary>The stored secret whose value equals <paramref name="value"/> exactly: among FingerprintHits with Start 0,
    /// Length value.Length and Kind Plain, a current value before a previous one, then the ordinally first name. Null when none.</summary>
    VaultMatch? Find(string value);

    /// <summary>True when <paramref name="text"/> holds any variant of any stored value (any hit of FingerprintIndex.Scan).</summary>
    bool ContainsStored(string text);

    /// <summary>The live secrets' names (burned included, deleted excluded).</summary>
    IReadOnlySet<string> LiveNames { get; }

    /// <summary>A live secret's fields (VaultView.Fields), or null.</summary>
    FieldSet? Fields(string name);

    /// <summary>The stored values' index, for FieldSecretCheck.</summary>
    FingerprintIndex Index { get; }

    /// <summary>The vault's matcher (FingerprintRedaction.Matcher's), for the elsewhere scan through B6's Matches.</summary>
    SecretMatcher Matcher { get; }
}

public static class ExtractVault
{
    /// <summary>No names, no values: T72b's scan-level tests run against it.</summary>
    public static IExtractVault Empty { get; }
}
```

- `TswapCli/ExtractVaultView.cs` (new) implements it over the `VaultView`, the `FingerprintKeys` and the
  `SecretMatcher`'s index of D1.4. A set-aside hit is a hit whose name ends in `SecretsDb.DiscardedSuffix` (as
  `ToCommentCommand.cs:176-178` reads it).
- `ExtractRequest` gains `public IExtractVault Vault { get; init; } = ExtractVault.Empty;`. The command always passes
  the real one.
- `Find` uses `VariantKind.Plain` only, so dedupe is ordinal equality, the design's rule. A value equal to a stored
  value only after NFC is not "already stored": it is stored as its own secret.

### D3. Dedupe and names against the vault

Applied in `ExtractScan.Run`'s naming loop (`ExtractScan.cs:153-183`), per stored item in file order, after the
within-run lookup:

1. **The same value earlier in this run:** T72b's rule, `reused: run`.
2. **`Vault.Find(value)`**:
   - `Current`: the item takes that name, `reused: vault`; the marker names it;
   - `Previous`: the item takes that name, `reused: previous`; the marker is `NAME:previous`;
   - `SetAside`: the item is left in place, **not stored**, reason `not-storable` (as `tocomment`), no name;
   - `Burned` on `Current` or `Previous`: reused as above, with the burned text in the report (D11).
3. Otherwise a new name (T72b D7), where the collision check (`taken`) starts with `Vault.LiveNames`: a name the
   vault holds for another value gets `-2`, `-3`, ….
4. A key item (T72b D4) stored by its value follows the same rules.

A reused name's later items in the run take it too (`reused: run` for them, as the first item's name is now in
`names`).

### D4. Rule F, and redaction by stored values

- **`RuleHits.F = 128`** (new flag). A **value scalar** gets F when its whole decoded value, non-empty, either
  `Vault.Find`s a `Current` or `Previous` match, or equals (ordinal) the value of an item this run stores (a second pass
  over the file's scalars after the first judgement, so the planned set is complete; one more pass is never needed,
  since an F hit adds no new value). A `SetAside` match is not F: its item is `not-storable` anyway, and a scalar equal
  to one with no other hit stays silent here and is found by `elsewhere` (D8).
- `Detection.CellOf` gains F's column, the V column's cells: `excluded-shape` under every exclusion row, `converted`
  under none (design, precedence table). The compound rule is unchanged: the strongest cell wins.
- **Keys** (design, "Key scalars"): `Detection.JudgeKey` adds F (the same two sources); an F hit on a key is an item
  left in place, reason `key`, stored when its exact value is known, as a V hit is.
- **Redaction** (design ruling R2, "when it contains a stored value (B3)"): `OutputRedaction`'s constructor gains
  `Func<string, bool>? containsStored` (null: none). `Matches(component)` is also true when
  `containsStored(component)` holds for the component's raw text or either of D7's decoded copies (percent-decoded,
  format characters removed). The command passes `Vault.ContainsStored`. **(B3a)** A stored value is matched by
  containment at any length, like an S member (the owner's #518 rule for values with a hit), and only in the spellings
  the vault fingerprints (`SecretVariants`: plain, white space stripped, base64, base64url, NFC and NFD). Stated
  residual, added to T72b D7's list: a key holding a stored value in another case or in `NameForm` (`Hunter2` for a
  stored `hunter2`) prints, because tswap has no plaintext of a stored value to fold; the cost of S-style matching is
  that a short stored value redacts every key holding it (`v1` beside a stored `1`).
- **Never-suggest** (design, "The never-suggest causes", from B3 on all of them): `SettingShapes.NeverSuggest` gains,
  beside its vault-free causes, an F hit (through the flag) and `FieldSecretCheck.Refusal(Vault.Index, null, …)` on the
  value. The redacted-segment cause already covers a key holding a stored value, through `Matches`.

### D5. `k8s-data`: decoded or as written

For an item left in place with reason `k8s-data` (`data:` under a `kind: Secret` document; T72b D6), the **stored value**
is decided once:

- **Decoded:** `ExtractScan.StrictBase64Utf8(value)` (`:254-267`, which already refuses white space, a length not a
  multiple of 4, characters outside the standard alphabet, and invalid UTF-8) returns text **that the vault accepts
  as a value**: non-empty, at most `Validation.MaxIngestedLength` characters, and no U+0000 **(B3a: `import`'s NUL rule,
  `ImportCommand.cs:111-118`)**. The decoded text is stored. Advice: `Move this key to stringData: and write a marker
  there by hand (key: ""  # tswap: NAME); tswap stored the decoded value.`
- **As written:** otherwise the scalar's text is stored as it is. Advice: `Its stored value is the base64 text, not the
  secret itself: keep it under data:, and don't fill it into stringData:. Move it out by hand.`

Both replace the move-it-out advice for `k8s-data` items; the reason sentence (`It is base64 under data: in a
Kubernetes Secret.`) stays. Dedupe (D3) and F (D4) use the stored value, so a decoded value already in the vault is
reused, and a `stringData:` value equal to a decoded `data:` value is one secret. The `data:` text itself is never
compared as the decoded value. An F hit of an `excluded-shape` `data:` value follows the same decoding (design: "Its
storage follows the `k8s-data` decoding rule").

### D6. Fields: `consumers`, `kind`, `plain-type`

Each planned record carries field edits, written with the value (new) or as a metadata write (reused):

- **`consumers`**, one line per stored occurrence: `file:<repo>/<path>#<key path>`, where `<repo>` is the work tree
  root's folder name, `<path>` the file relative to it with `/` separators, and `<key path>` the item's rendered key
  path text (T72b D7, `[key]` for a redacted segment; `(comment)` never occurs, since comments are never stored).
  Outside a work tree: `file:<absolute real path>#<key path>`, `/` separators on every OS. The lines of a record: the
  existing field's lines (for a reused secret), then this run's in file order; a line equal, after
  `FieldRules.NormaliseValue`, to one already there is not added. A line that would take the field over
  `FieldRules.MaxValueLength`, or that `FieldSecretCheck.Refusal(Vault.Index, <this run's planned values' index>, name,
  "consumers", value)` refuses, is skipped, with a note `consumers-skipped` (`{ code, path, line, keyPath, document,
  duplicate, name }`; text: `  · line <n>  <x>: not recorded in <x>'s consumers field (too long, or it holds a stored
  value)`). A note never changes the exit code.
- **`kind`**, new secrets only, from a **built-in** rule, the first that applies **(B3a: the order)**: `private-key`
  (PEM), `connection-string` (a connection string, or a URL with a password in its user info), `token` (a JWT or a
  built-in vendor prefix), `password` (the item's last key has a built-in word of `password`, `passwd`, `pwd`,
  `pass`, `passphrase`, `passcode`). New helpers: `ValueShapes.BuiltInKind(string value) → string?` and
  `KeyWords.IsPasswordWord(IReadOnlyList<string> lastKeyWords) → bool`. An operator prefix or word never sets it.
- **`plain-type`**, for a `plain` occurrence (D7): `YamlTypes.PlainTypeOf(value)`.
  - A new secret gets it.
  - A reused secret without a live `plain-type` gets it. One whose `plain-type` differs leaves this occurrence in
    place, reason `type-conflict` (it is already stored).
  - For a `Previous` reuse, the occurrence's type is checked against the secret's `plain-type` the same way.
- **Who:** `FieldWhoSource.Current(ctx, "extract")`, so every field extract writes carries the `--by` label `extract`
  **(B3a)**.
- **Caps** **(B3a)**: before the vault write, each record's own edits go through a trial `FieldEdits.Apply(before, edits,
  who, () => Stamp.Zero, name)` (pure, caps on). On a cap refusal the `consumers` lines are dropped, last first, each
  with `consumers-skipped`, until it passes. If it still fails with no `consumers` line left, the run stops with exit
  1 before anything is written: `'<name>' has too many fields for extract to record its plain-type or kind; nothing was
  written. Remove a field from it ('tswap field unset <name> <field>') and run extract again.` The exception text never
  holds `FieldEdits`' own message.

### D7. The plan: placeholders, markers and the trial fill

`TswapCore/Extract/ExtractPlan.cs` (new, internal; YAML only in B3a, B4 adds JSON beside it). For each read YAML file
with at least one converted item:

- **The marker** of a converted item: `MarkerSyntax.Format(name, suffix, words)` where `suffix` is `previous` for a
  `Previous` reuse and null otherwise, and `words` is `["plain"]` for an original `Plain` style, `["single"]` for
  `SingleQuoted`, and none for `DoubleQuoted` (design, "The marker vocabulary"; T73's grammar).
- **The edit:** the scalar's span `[Start, End)` in `YamlText` becomes `""`, and `  # tswap: <marker>` is inserted right
  after that `""`. Whatever followed the span on its line (spaces, a comment) follows the marker, so `key: value  #
  old` becomes `key: ""  # tswap: NAME:plain  # old`. A multi-line quoted or plain scalar collapses onto the key's line
  the same way.
- **The planned lookup** `PlannedLookup : ISecretLookup` (internal): `Contains(name)` for every name the plan writes a
  marker for; `ResolveToken(NAME)` the item's stored value, `ResolveToken(NAME:previous)` the same value for a
  `Previous` reuse (`HasPreviousValue` true only then); `FieldValue(name, "plain-type")` the plain-type the record will
  hold after this run (D6); `IsBurnedToken` false.
- **`MarkerFill.FillInserted(string content, IReadOnlySet<int> markerStarts, ISecretLookup lookup) → string`** (new,
  internal, in `MarkerFill.cs`): T73's `Fill` (`:76-279`) restricted to the markers whose comment starts at an offset in
  `markerStarts`. Step 2 skips every other comment; step 3's safety net runs only on the lines of those markers; no
  warning is written; it throws `TswapException` where `Fill` would. `Fill` itself is unchanged.
- **The trial fill** (design, "The rewrite" 1) **(B3a: whole first)**: the file's rewrite with every candidate
  conversion is filled with `FillInserted` over all inserted markers. If that passes, every candidate stays converted.
  If it throws, each candidate is tried alone (a rewrite with only its edit); each one that throws becomes
  `style-not-exact` (`ambiguous-number` is T72b's and never reaches here), and the whole trial runs again without them,
  until it passes. A candidate left in place this way is still stored. No exception text is kept.
- **What the plan returns:** `ExtractScanResult` gains `Records` and `Rewrites`:

  ```csharp
  /// <summary>A record this run writes. ToString prints the name and the edit names, never a value.</summary>
  public sealed record PlannedRecord(string Name, bool IsNew, IReadOnlyList<FieldEdit> Edits) { internal string? Value { get; init; } }
  /// <summary>One conversion: the span's text (never printed) and the inserted marker's offset in the rewritten text.</summary>
  public sealed record PlannedEdit(int Start, int End, int MarkerStart, string Marker) { internal string Removed { get; init; } = ""; }
  /// <summary>A file's rewrite. ToString prints the path's kind and counts only.</summary>
  public sealed record PlannedRewrite(ScannedFile File, string Rewritten, IReadOnlyList<PlannedEdit> Edits);
  ```

  Each `ToString` override prints no value and no text from the file but the edit's offsets.
- **Resolvers (#518 cross-check):** `PlainScalarTypes.IsNullOrBool`, `IsTyped` and `IsLeadingZeroInteger` are
  re-implemented over `YamlTypes.Resolve12`/`Resolve11` and T73's leading-zero pattern, so extract's exclusions and the
  fill resolve with one table. A test pins that T72b's former answers are unchanged over the spec examples and
  `EvilValues`.

### D8. The `elsewhere` scan

`TswapCore/Extract/ElsewhereScan.cs` (new, internal; YAML files in B3a). After the plan, per read YAML file:

- **The matchers (B6's interface, no new matcher):** the vault's `SecretMatcher` from D1.4 (exposed by
  `IExtractVault.Matcher`, which D2 adds beside `Index`), and a `SecretMatcher` over this run's planned values,
  fingerprinted in process under a random key as `Redact.WithMatcher` does (`Redact.cs:79-97`), the key zeroed after
  use. Both are asked only through B6's `SecretMatcher.Matches(text)`, which returns the spans `redact` would replace
  (`MatchedSpan(Start, End, Token, Kind)`), already resolving overlaps and matching short values only as whole tokens.
- **Where:** the file's raw `YamlText`, every decoded scalar (keys and values) and every comment's text. A hit in a
  decoded scalar or a comment maps to that token's span; a hit in the raw text maps to the token it lies in, or, when it
  crosses tokens, to its own range.
- **How:** every `MatchedSpan` of either matcher. The short-value rule (`ShortValueMatching.WholeToken`,
  `TokenBoundary.IsDelimited`) is `Matches`' own; B3a adds none.
- **Skipped:** every span the plan converts or leaves in place with a reason (key items included), and each marker's
  own span `# tswap: …` in a comment.
- **One item per span**, left in place, reason `elsewhere`, naming the matched secret (the span's `Token` without a
  `:previous` or `:discarded` suffix: a planned name, or the vault's; the ordinally first when several). On a span that already has a suspicious item, the `elsewhere` item replaces it. A
  hit of a set-aside value names the secret without its suffix.
- `elsewhere` items are counted as left in place (stored: the value already has a name), exit 3.

### D9. Verification and the vault write

**Verify** (design, "The rewrite" 3), per planned file, in memory, after the trial and `elsewhere`:

- (a) undoing each edit (the inserted marker removed, the span's text put back) gives `YamlText` exactly, compared by
  characters;
- (b) `YamlScalarReader` reads the rewritten text, and its scalars pair one to one with the original's, in order, with
  equal `Document`, `Path`, `IsKey`, `Position`, `Tag`, `Anchor` and `DuplicateKey`; every unconverted scalar has the
  same `Value` and `Style`; every converted one is an empty `DoubleQuoted` value. Its comments are the original's plus
  exactly one per inserted marker;
- (c) `FillInserted` over the whole rewritten text, with the planned lookup, gives a text whose scalars, read again,
  equal the original's in `Value`, `Style`, `Tag` and `Anchor`, and, for a `plain` one, in `YamlTypes.PlainTypeOf`.

Any failure is an internal error: `TswapException(VerifyFailed(displayPath))`, `extract's plan for <path> didn't
verify, so nothing was written (a tswap bug). Please report it at https://github.com/stevedcc/TokenSwap/issues without
the file: it holds secrets.`, exit 1, before the vault write. The path goes through `Validation.TerminalSafeLine`.

**The vault write** (design, "The rewrite" 4), a real run only, before any file is written, in one
`ctx.OpenVaultForWrite(key)` writer:

- a new secret: `writer.Find(name)` must still be null, else exit 1, `A secret named '<name>' appeared while extract
  ran; nothing was written. Run extract again.` (extract never overwrites a value); then `writer.SetValue(name, value,
  created: ctx.Time.GetUtcNow().UtcDateTime, fields: edits, who: who)`;
- a reused secret with edits: `writer.SetFields(name, edits, who)`;
- then one `writer.Commit()`. Its stale-write guard is the concurrent-run guard; any exception from it, or from staging,
  ends the run with exit 1 and no file written. A rerun finds what was committed by fingerprint (D3).
- Every byte array tswap owns for a value is zeroed after use (`VaultWriter` already zeroes its own,
  `VaultWriter.cs:345`).

### D10. The file write

`TswapCli/ExtractWrite.cs` (new). Per planned file, in report order, a real run only, after the vault write:

1. **Unchanged since the read:** `InputEntry` gains `ReadDigest(long Length, byte[] Sha256)`, taken from the bytes
   `ExtractInputs.ReadFile` read (before they are zeroed). The file is read again through the same `IExtractFileFacts`;
   a different length or SHA-256 leaves it unwritten: file status `unchanged`, reason `changed`, and each of its
   converted items left in place with reason `changed`.
2. **The write:** the rewritten text in UTF-8, the BOM kept as read, through `DirectoryOwnerMatcher.WriteAtomic(path,
   bytes, keepMode: true, keepGroup: true)`. `keepGroup` (new parameter, default false, Unix only) gives the temporary
   file the original's group (`fchown(fd, -1, gid)` on the open temporary file) before the rename. When that fails,
   nothing is renamed, the temporary file is deleted, and the file is `write-failed` with the message `couldn't keep
   the group <group>; tswap can't rewrite this file while you aren't a member of it`, where `<group>` is the group's
   name from `getgrgid_r`, or its number when it has none.
3. Any other failure of the write is `write-failed` with `the write failed`. No exception message is printed.
4. **After the first file is written**, every exception is caught (design, exit 3): the remaining files are
   `write-failed`, the report is printed, and the run exits 3, never 1.

### D11. The report

The T72b report (D11 there) with these changes; every new line is a template in `ReportTemplates`, filled by `Fill`,
and listed in `ReportTemplates.Lines` (so T72b's invariant test reads them):

- **A real run** prints each item template without `: would convert`, `would be left in place` or `would be stored`:
  `  ✓ line <n>  <x> -> <x> (new)`, `(same value as earlier in this run)`, `(new; a capability URL)`;
  `  ⚠ line <n>  <x> -> <x>: plaintext secret left in place (stored). {0} {1}`; `  ⚠ line <n>  <x>: plaintext secret
  left in place, not stored: tswap can't store this value exactly. Move it out by hand, before anything else reads
  this file.`; `  ? line <n>  <x>: may be a secret; not stored. If it is one, store it with 'tswap ingest' and replace
  it by hand.` The dry run keeps T72b's texts.
- **Reuse from the vault**, both runs (a dry run appends `: would convert`):
  - `  ✓ line <n>  <x> -> <x> (already in the vault)`;
  - `  ✓ line <n>  <x> -> <x>:previous (already in the vault as the value before <x>'s last rotation)`;
  - for a burned secret, `(already in the vault, burned: rotate it)` and `(already in the vault as the value before
    <x>'s last rotation, burned: rotate it)`.
- **New reason sentences:** `style-not-exact` `Its quoting or type can't be written back exactly.`; `type-conflict`
  `The secret it matches holds a value of another type for unquoted use.`; `elsewhere` `It is a stored value inside a
  comment, a key or a larger value, which a marker can't name.` (the `-> <x>` names the secret); `changed` `The file
  changed while extract ran, so it wasn't rewritten; run extract again.`; `write-failed` `The file couldn't be
  rewritten.` The advice for `elsewhere` and `write-failed` items is `MoveOut`; a `changed` item has none.
- **File lines:** `<x>: not rewritten (it changed while extract ran)` and `<x>: not rewritten ({0})` with D10's two
  texts, before that file's items.
- **Summary, real run:** `Summary: <n> converted (<n> new, <n> same value as earlier in this run{0}), <n> {1} left in
  place (<n> not stored), <n> {2} not stored, <n> {3} not read, <n> other {4} not read (extract reads YAML and JSON
  only).` **(B3a)** `{0}` is `, <n> already in the vault` when that count is above 0, and empty otherwise; the dry-run
  summary gets the same `{0}`, so a dry run with nothing from the vault prints exactly T72b's line.
- The git warning (T72b) prints in both runs; the dry-run line (`Nothing was changed: …`) only in a dry run; the R5 or
  ignored-rules line stays last.
- **`--json`:** `dryRun` is false in a real run; `reused` takes `vault` and `previous` too; `files[].reason` takes
  `changed` and `write-failed` on `unchanged` files; `items[].reason` the five new codes; `notes[].code`
  `consumers-skipped`, with `name`. **(B3a)** The summary keeps T72b's members: `new` counts converted items with
  `reused: new`, `reused` every other converted item (run, vault or previous).
- No line names a rule, except `capability-url` (T72b).

### D12. Exit codes

T72b's `ExitCode` (`ExtractCommand.cs:156-164`) unchanged in shape: 3 for any item left in place (the five new reasons
included), 2 for a suspicious item, a file not read, or rules ignored or unverified, else 0. A refusal before the first
file write is 1 (D1, D6, D9). A failure after it is 3 (D10). A dry run returns what a real run would, except D10's
`changed` and `write-failed`, which only a real run can meet.

### D13. The agent rule

`Prompt.cs`'s "Keeping secrets out of config files" section (`:149-163`) gains, after `:163`, the design's agent rule
(design, "The agent rule"), worded for the skill:

```
- `%CMD% extract <files or folders>` stores the secrets in YAML files and rewrites each as a `# tswap:` marker,
  inside tswap; you see names and line numbers, never a value. After a real run (not `--dry-run`) that exits 0 you
  may read the `.yaml`, `.yml`, `.json` and `.jsonc` files it read; it says nothing about other files. After any
  other outcome (exit 1, 2 or 3, or `--dry-run`), don't read any of the files you gave it until the user has checked
  them: they may still hold plaintext secrets. `%CMD% check --plaintext <path>` passing is necessary before then,
  not sufficient: it finds only values the vault holds.
```

The line at `:163` ("freely read config files") gains `that hold only markers`.

## Tasks

### Task 1: the vault in extract; dedupe and names

Files: `TswapCli/Commands/ExtractCommand.cs`, `TswapCli/ExtractVaultView.cs` (new), `TswapCore/Extract/ExtractVault.cs`
(new), `TswapCore/Extract/ExtractScan.cs`, `TswapCli/ExtractReportTemplates.cs`, `TswapCli/CliJson.cs`; tests
`TswapTests/Extract/ExtractVaultTests.cs` (new) and the fixture changes named in "Existing tests".

Write the tests, run them and quote the failures, then write the code (D1 steps 1-7 with the real run still refused
by T72b's `DryRunOnly` until Task 7, D2, D3, D11's reuse lines).

| Test | Setup | Expected |
|---|---|---|
| `Order_UnlockThenHardenThenRead` | a dry run; seams record `unlock` (a `FleetMachine` vault), `harden` (the `Harden` seam), `probe` (`FakeNamespaceCalls`), `read` (`BufferObserverForTests`) | `["unlock", "harden", "probe", "read"]` (Task 7 adds the real run's row) |
| `NonDumpableOnlyAfterTheUnlock` | the `Harden` seam asserts the unlock seam has run | passes; with hardening moved before the unlock (break-it-once) it fails |
| `UnfingerprintedVault_Refuses_BeforeAnyRead` | a record planted without fingerprints | exit 1, stderr has `FingerprintTexts.Refusal`'s `vault reindex`, `read` never recorded, stdout empty |
| `ADryRunThatCantUnlock_Fails` | no vault initialised | exit 1, no read |
| `Reuse_Current` | vault holds `db-pass` = `hunter2`; `a.yaml` `password: hunter2` | item `reused: vault`, name `db-pass`, line `(already in the vault): would convert` |
| `Reuse_Previous` | `db-pass` rotated from `hunter2` | name shown `db-pass:previous`, `reused: previous` |
| `Reuse_Burned` | `db-pass` burned | `(already in the vault, burned: rotate it)` |
| `Reuse_SetAside` | a merge set `hunter2` aside on `db-pass` | `left-in-place`, `not-storable`, no name |
| `Reuse_NfcOnly_IsNew` | vault `é` as U+0065 U+0301 (NFD), file NFC `é…` | new name |
| `Names_CollideWithVaultNames` | vault holds `a-password` = other; `a.yaml` `password: x` | name `a-password-2` |
| `Names_DeletedNameIsFree` | `a-password` deleted | name `a-password` |
| `Reuse_ThenRunReuse` | two items equal a vault value | first `vault`, second `run`, same name |
| `Summary_VaultCountOnlyWhenAboveZero` | with and without a vault match | the `, <n> already in the vault` clause appears only with one |
| `Json_ReusedValues` | the above | `reused` ∈ {`new`,`run`,`vault`,`previous`}; summary `reused` counts run + vault + previous |
| `NoValueInOutput` | every row above | I4 (the T72b invariant test's matcher) over stdout, stderr and `--json` |

Break-it-once: drop `Vault.LiveNames` from `taken` → `Names_CollideWithVaultNames` fails; use any `VariantKind` in
`Find` → `Reuse_NfcOnly_IsNew` fails.

### Task 2: F and redaction by stored values

Files: `TswapCore/Extract/Detection.cs`, `ExtractScan.cs`, `OutputRedaction.cs`, `SettingShapes.cs`; tests
`TswapTests/Extract/RuleFTests.cs` (new).

Write the tests, run them and quote the failures, then write the code (D4).

| Test | Input (vault holds `stored` = `Zq9-storedvalue`) | Expected |
|---|---|---|
| `F_Vault_HarmlessKey` | `note: Zq9-storedvalue` | converted, `reused: vault` |
| `F_Planned_HarmlessKey` | `password: p4ss-run-value` and `note: p4ss-run-value` | both converted, one name, second `run` |
| `F_UnderEachExclusion` | `existing_x: Zq9-storedvalue` (built-in exclusion), and the value under a key in the operator's `exclude_keys` (rules seam) | `excluded-shape`, stored, exit 3 |
| `F_UnderValueExclusion` | `note: ${X}`, with the vault holding `${X}` | `excluded-shape` (V's column) |
| `F_Key` | a key `Zq9-storedvalue: 1` | key item, `key`, `[key]` in the output |
| `F_NotForSetAside` | a set-aside `abc-set-aside-1` under `note:` | no F item; Task 6 gives it `elsewhere` |
| `Redact_KeyContainingStored` | `aZq9-storedvalueb: {password: x}` | key path `[key].password`; name `a-key-password` |
| `Redact_StoredBase64InKey` | key holds base64 of the stored value | `[key]` |
| `Redact_Residual_OtherCase` | key `ZQ9-STOREDVALUE-x` | printed as is (the stated residual; the test names it) |
| `NeverSuggest_VaultF` | `token_url: https://auth.example.com/token` stored as a secret | stored, not in `possiblySettings` |
| `NeverSuggest_VaultContainment` | `token_type: bearer-Zq9-storedvalue` | not suggested |
| `F_Generated` | T72b's `EvilValues` corpus as vault values, each under `note:` in a generated file | each converted with `reused: vault`, I4 holds |

Break-it-once: remove F from `CellOf`'s operator-exclusion row → `F_UnderEachExclusion` fails; drop `containsStored`
→ `Redact_KeyContainingStored` fails.

### Task 3: `k8s-data` decoding

Files: `TswapCore/Extract/ExtractScan.cs` (the stored value of a `k8s-data` item), `TswapCli/ExtractReportTemplates.cs`;
tests in `TswapTests/Extract/K8sDataTests.cs` (new).

Write the tests, run them and quote the failures, then write the code (D5). Each row is a `kind: Secret` document with
`data: {k: <value>}`; "stored" is the planned record's value (`ExtractScanResult.Records`, D7), read in the test through
`InternalsVisibleTo`.

| Test | `data.k` | Stored | Advice |
|---|---|---|---|
| `Text` | `aHVudGVyMg==` | `hunter2` | decoded |
| `CrLfAndTab` | base64 of `a\r\n\tb` | decoded | decoded |
| `Binary` | `/w==` | `/w==` | as written |
| `Nul` | base64 of `a\0b` | as written | as written |
| `Unpadded` | `aHVudGVyMg` | as written | as written |
| `WhiteSpace` | `aHVu dGVyMg==` | as written | as written |
| `Url` | `aHVudGVy_w==` | as written | as written |
| `OverCap` | a base64 text over 65 536 characters | `not-storable` (T72b's rule on the written text, unchanged) | move it out |
| `DecodedAlreadyInVault` | `aHVudGVyMg==`, vault holds `hunter2` | reused | decoded |
| `StringDataEqualsDecoded` | `stringData: {x: hunter2}` beside `data: {k: aHVudGVyMg==}` | one secret | — |
| `UnderExcludedKey` | `data: {existing_k: aHVudGVyMg==}` | `excluded-shape`, decoded stored | — |

Break-it-once: skip the NUL check → `Nul` fails.

### Task 4: fields

Files: `TswapCore/Extract/ExtractScan.cs` (or `ExtractFields.cs`, new), `ValueShapes.cs`, `KeyWords.cs`; tests
`TswapTests/Extract/ExtractFieldsTests.cs` (new).

Write the tests, run them and quote the failures, then write the code (D6). Fields are asserted on the planned records
before Task 7 and on the records after it.

| Test | Input | Expected fields |
|---|---|---|
| `Consumers_InWorkTree` | `repo/app/values.yaml` `db.password: x` | `consumers` = `file:repo/app/values.yaml#db.password` |
| `Consumers_OutsideWorkTree` | no `.git` | `file:/<real path>/values.yaml#db.password` |
| `Consumers_RedactedKey` | key `x-hunter2-y: {password: hunter2}` | `#[key].password` |
| `Consumers_TwoOccurrences` | the value in two files | two lines, file order |
| `Consumers_Rerun_AddsNothing` | the same file again (fresh copy of the original) | unchanged field |
| `Consumers_ExistingLinesKept` | reused secret with a line `k8s:ns/s#k` | that line, then the new one |
| `Consumers_OverCap` | an existing field of 4090 characters | line skipped, note `consumers-skipped`, exit unchanged |
| `Consumers_HoldsStoredValue` | the file's folder name equals a stored value | line skipped, note |
| `Kind_EachBuiltIn` | PEM, `postgres://u:p@h/d`, `Server=x;Password=y`, a JWT, `ghp_…`, `passphrase: x` | `private-key`, `connection-string`, `connection-string`, `token`, `token`, `password` |
| `Kind_Order` | a JWT under `password:` | `token` |
| `Kind_None` | `api_token: x`, an operator prefix | unset |
| `Kind_NotOnReuse` | reused secret | `kind` unchanged |
| `PlainType_New` | `pin: 1234`, `pw: hunter2`, `t: 1_000` | `int/int`, `str/str`, `str/int` |
| `PlainType_NotForQuoted` | `pw: "x"` | none |
| `PlainType_ReuseWithout` | reused secret without the field | set |
| `PlainType_ReuseConflict` | vault `pin-a` = `1234` with `plain-type=str/str` (set by `field set`); file `pin: 1234` (`int/int`) | `type-conflict`, left in place, `pin-a` unchanged |
| `Who_LabelIsExtract` | any | `field history` shows `--by extract` |
| `Caps_DropConsumersFirst` | reused secret at 64 live fields, one free byte left | `consumers` dropped with notes; `plain-type` written |
| `Caps_StillFails_Exit1` | reused secret at 64 live fields, needs `plain-type` | exit 1, D6's text, nothing written, no `FieldEdits` message |

Break-it-once: compare `consumers` lines without NFC → `Consumers_Rerun_AddsNothing` with an NFD path fails; swap
`token` and `password` in the order → `Kind_Order` fails.

### Task 5: the plan, the trial fill and verification

Files: `TswapCore/Extract/ExtractPlan.cs` (new), `TswapCore/Markers/MarkerFill.cs` (`FillInserted`),
`TswapCore/Extract/PlainScalarTypes.cs` (over `YamlTypes`); tests `TswapTests/Extract/ExtractPlanTests.cs`,
`TswapTests/Markers/FillInsertedTests.cs` (new).

Write the tests, run them and quote the failures, then write the code (D7, D9's verification). These are pure tests on
text: no vault write, no file write.

| Test | Original | Rewritten / outcome |
|---|---|---|
| `Double` | `a: "x\ty"⏎` | `a: ""  # tswap: N⏎` |
| `Single` | `a: 'it''s'⏎` | `a: ""  # tswap: N:single⏎` |
| `Plain` | `a: hunter2  # c⏎` | `a: ""  # tswap: N:plain  # c⏎`, plain-type `str/str` |
| `PlainInt` | `pin: 1234⏎` | `:plain`, `int/int` |
| `Previous` | reuse `Previous` | `# tswap: N:previous:plain` |
| `MultiLineDouble` | `a: "x⏎  y"⏎b: 1⏎` | `a: ""  # tswap: N⏎b: 1⏎` |
| `MultiLinePlain` | `a: x⏎  y⏎` | `a: ""  # tswap: N:plain⏎` |
| `ExplicitKey` | `? k⏎: v⏎` | converted, verifies |
| `CrLf_Bom` | `﻿a: x\r\n` | BOM and `\r\n` kept |
| `SingleWithBreak` | `a: 'x⏎⏎  y'⏎` | `style-not-exact`, span unchanged, stored |
| `PlainMerge` | `password: <<⏎` | `style-not-exact` (T73 refuses `merge`) |
| `NumberShapedStr` | `password: 1,000⏎` (`str/str`, number-shaped) | `style-not-exact` |
| `OneFailsOthersConvert` | three items, the middle one `SingleWithBreak` | first and third converted |
| `ExistingMarkerUntouched` | a valid marker line and a new secret | old line's bytes unchanged, new one converted |
| `MalformedExistingMarker` | `x: ""  # tswap: n:bogus` and a new secret | new one converted, no internal error, old line unchanged |
| `FillInserted_IgnoresOtherMarkers` | a file with marker-shaped text in another value | fills only the inserted marker |
| `FillInserted_SafetyNetOnItsLines` | marker-shaped text on the inserted marker's line | throws |
| `Verify_A_Fails` | a plan whose edit list is corrupted by a test seam | internal error, exit 1 at the command, nothing written |
| `Verify_B_Fails` | a seam that changes an untouched scalar's style | internal error |
| `Verify_C_Fails` | a planned lookup that returns another value | internal error |
| `VerifyFailed_Message` | any | `VerifyFailed`'s text, the path terminal-safe, no value, no parser text |
| `Resolvers_Agree` | YAML 1.2.2 and 1.1 spec examples, `EvilValues`, T73's extra values | `PlainScalarTypes`' answers equal before and after |

Break-it-once: in `FillInserted`, stop filtering comments by `markerStarts` → `MalformedExistingMarker` fails; let the
trial keep a failing candidate → `SingleWithBreak` fails at verification.

### Task 6: `elsewhere`

Files: `TswapCore/Extract/ElsewhereScan.cs` (new), `ExtractScan.cs`, `TswapCli/ExtractReportTemplates.cs`; tests
`TswapTests/Extract/ElsewhereTests.cs` (new).

Write the tests, run them and quote the failures, then write the code (D8).

| Test | Input | Expected |
|---|---|---|
| `InComment` | `password: hunter2-long⏎# was hunter2-long⏎` | line 2 `(comment)`, `elsewhere`, name of line 1's secret |
| `InLargerValue` | `cmd: "login hunter2-long now"` beside `password: hunter2-long` | `elsewhere` on `cmd` |
| `InKey` | key `hunter2-long-x: 1` beside the password | `elsewhere` on the key (not a key hit) |
| `EscapedSpelling` | `note: "hunter2-long"` | `elsewhere` (decoded scalar) |
| `SingleQuoteDoubled` | value `it's-a-secret!` and `note: 'say it''s-a-secret!'` | `elsewhere` |
| `VaultValue` | vault holds `Zq9-storedvalue`; `# Zq9-storedvalue` | `elsewhere`, the vault's name |
| `Short_WholeTokenOnly` | `pin: 1234` and `port: 8012`, `# 1234` | no item on `port`; an item on the comment |
| `BeatsSuspicious` | a comment both suspicious (V) and holding a planned value | one `elsewhere` item |
| `SkipsHandledSpans` | the converted span itself; a `block` item's span | no `elsewhere` there |
| `MarkerSpanSkipped` | an existing marker whose name equals a planned value | no item |
| `CapabilityUrlWithStoredValue` | a C URL holding a stored value | converted, no `elsewhere` (design test row) |
| `SetAsideValue` | a set-aside value under `note:` | `elsewhere`, the secret's name |
| `Exit3` | any `elsewhere` | exit 3 |

Break-it-once: scan with `FingerprintIndex.Scan` instead of `Matches` (no whole-token rule) → `Short_WholeTokenOnly`
fails; stop skipping converted spans → `SkipsHandledSpans` fails.

### Task 7: the real run

Files: `TswapCli/Commands/ExtractCommand.cs` (D1 steps 6, 8, 9; `DryRunOnly` removed), `TswapCli/ExtractWrite.cs`
(new), `TswapCore/FileOwnership.cs` (`keepGroup`, the group name), `TswapCore/Extract/ExtractInputs.cs`
(`ReadDigest`), `TswapCli/ExtractReportTemplates.cs`, `TswapCli/CliJson.cs`; tests
`TswapTests/Extract/ExtractRealRunTests.cs` (new), `TswapTests/FileOwnershipTests.cs` (rows added).

Write the tests, run them and quote the failures, then write the code (D1, D9, D10, D11, D12).

| Test | Setup | Expected |
|---|---|---|
| `Converts_AndFillsBack` | `charts/app/values-prod.yaml` with K, V, C, plain, single and double values | exit 0; the file holds markers and no value; `MarkerFill.Fill` of it, against the vault, gives the original's scalars (value, style, type); `Order_UnlockThenHardenThenRead`'s real-run row holds |
| `Rerun_IsIdempotent` | run twice | second run exit 0, file bytes unchanged, no new records, `consumers` unchanged |
| `Rerun_AfterACopy` | restore the original from a copy, run again | every value reused (`vault`), markers identical |
| `JsonInput_Refused` | a `.json` beside YAML | exit 1, `JsonNotInThisVersion`, nothing written (files and vault) |
| `AttachEntries_Refused` | applied rules with an `attach_settings` entry (rules seam) | exit 1, `AttachNotInThisVersion`, nothing read |
| `AttachEntries_DryRunReports` | same, `--dry-run` | T72b's `would attach` lines, exit as computed |
| `ChangedDuringRun` | `BufferObserverForTests` rewrites the file after its read | `not rewritten (it changed …)`, items `changed`, exit 3, vault written |
| `GroupKept` | the file's group is one of the user's supplementary groups (skip with a message when the user has none) | group unchanged after the write |
| `GroupNotMember` | a `keepGroup` seam whose `fchown` fails with `EPERM` | `write-failed` with D10's text naming the group, temp file gone, original unchanged |
| `ModeKept` | mode 0640 | 0640 after |
| `NoBackup` | any | the folder holds only the original names afterwards |
| `FailureAfterFirstWrite` | a seam that throws on the second file's write | first file rewritten, second `write-failed`, report printed, exit 3 |
| `VaultWriteFails` | a seam on `Commit` that throws | exit 1, no file written; a rerun then converts |
| `NameAppeared` | a seam creates the planned name between plan and stage | exit 1, D9's text, nothing written |
| `TwoRunsAtOnce` | the second run's commit meets the stale-write guard (a seam runs another `extract` before `Commit`) | one run exits 0, the other 1 with no file written |
| `Exit3_LeftInPlace` | a `block` value | stored, unchanged span, exit 3 |
| `DryRun_SameExit` | every row's dry run | the real run's exit code (except D10's two) and nothing written |
| `CrashTemporary` | a `values.yaml.0123456789ab.tmp` left beside the input | listed as a crash temporary on the next walk |
| `GitWarning` | a work tree | the warning; none outside one |
| `JsonDryRunFalse` | `--json` real run | `dryRun: false` |

Break-it-once: skip the digest check → `ChangedDuringRun` fails; catch the second write's exception as exit 1 →
`FailureAfterFirstWrite` fails.

### Task 8: the generated invariant test for real runs

File: `TswapTests/Extract/ExtractRealRunInvariantTests.cs` (new).

A deterministic generator (a fixed seed, no clock) crosses the design's shapes ("Tests": styles, positions, properties,
comments and marker-shaped comments, LF and CRLF, BOM, one or three documents, duplicate keys, V-shaped keys, `data:`
and `stringData:` in a `kind: Secret`), with values from `EvilValues`, every allowed `plain-type` (`1234`, `1e5`,
`1_000`, `2001-12-14`, letter-led text), the refused ones (`0123`, `yes`, `~`, `<<`, `=`), short values occurring
elsewhere, values repeated in an escaped spelling (`@`, `\/`, `''`), a file with an earlier marker and one with a
malformed marker, and the precedence table's cells for F (value, operator and built-in exclusions). Each case runs a
real `extract` on a fresh `FleetMachine` vault, half of them with some values already stored, then asserts:

- **I1** every detected value is converted, or left in place with exactly one reason;
- **I2** undoing the markers and placeholders gives the original bytes;
- **I3** `MarkerFill.Fill` over the written file (all its markers) gives the original scalars: value, style, tag,
  anchor, and for `plain` the type under both schemas, unless the file held a malformed marker of its own (then
  `FillInserted` with the run's markers);
- **I4** no form of any value appears in stdout, stderr or `--json` (T72b's matcher, every `VariantKind`, JSON and
  YAML escapings); no rule name except `capability-url`;
- **I5** every left-in-place value is in the vault (`get` through the sudo bypass) or is `not-storable`, and its span
  is unchanged;
- **I6** the exit code follows the counts (D12);
- **I7** no raw redacted key segment appears in output, a name or a `consumers` line.

Floors: each style and position is converted or left in place at least 5 times; every reason of the refusal table that
B3a can produce (`not-storable`, `excluded-shape`, `k8s-data`, `marker-text`, `ambiguous-number`, `flow`, `position`,
`block`, `key`, `style-not-exact`, `type-conflict`, `elsewhere`) at least once; `reused` `new`, `run`, `vault` and
`previous` each at least once. A counter at zero fails. Also, in this file, the failure paths not already covered:
malformed YAML with an evil value at the error position (no value in output, not read), the depth cap, the same file
named twice and a folder plus a file in it (planned once).

Write it, run it and quote the failures (it fails on any defect the earlier tasks left; fix in the task's code, never
by loosening the generator). Break-it-once: let `ExtractPlan` write `:plain` for a single-quoted original → I3 fails
(style); stop `elsewhere` skipping handled spans → I1 fails (a value with two outcomes).

### Task 9: the agent rule and the docs (last)

Files: `TswapCore/Prompt.cs`, `docs/commands.md` (the `extract` section and "Finding secrets in config files"),
`docs/security-model.md` (the extract paragraphs), `AGENTS.md` (the command lists: `extract` with no sudo, and the code
organisation line), `TswapTests/Docs/us-spellings-allowed.txt` if a new word needs it.

Write the test, run it and quote the failure, then write the text (D13).

| Test | Expected |
|---|---|
| `Prompt_HasTheAgentRule` | `tswap prompt` contains D13's sentences (real run, exit 0, per file; every other outcome keeps the agent away) |
| the existing doc-link and spelling tests | pass |

The docs say: a real run stores and rewrites YAML (JSON from B4), what reuse looks like, the five new reasons, the
`extract` label on its fields, that a dry run now unlocks the vault, the two interim refusals (JSON, attach entries) as
"this version", and the git-history warning. No security advisory or CVE id.

## Existing tests

- **Owner-sanctioned (dispatch, 2026-12-07):** `VaultFreeCommandTests.NeedsVaultMarker_IsFalseExactlyForTheVaultFreeCommands`
  goes back to main's list, `["completion", "installscript", "prompt", "prompt-hash", "version", "yubikey"]` (T72b
  added `extract`; B3a sets `NeedsVault` true). Its sibling `EveryVaultFreeCommand_WorksWithoutAHomeFolder` loses T72b's
  `extract` exclusion, which no longer matches any vault-free command (a test input, not an assertion).
- **Owner-sanctioned (owner decision, 2026-12-07)**, each following from the design's B3 row. The commit that makes each
  change names it in its message as "owner-sanctioned 2026-12-07":
  - `ExtractCommandTests.WithoutDryRun_RefusesInThisVersion` is deleted: the refusal it pins is removed by D1.
    `ExtractRealRunTests.Converts_AndFillsBack` replaces it.
  - `VaultFreeCommandTests.Extract_WithoutAHomeFolder_ReadsNoConfigFolder`: a dry run now opens the vault (design,
    "`--dry-run`": "From B3 on it opens the vault's metadata"), so without a home folder it fails. Its assertion
    becomes exit 1 with the config-folder refusal, and nothing read (`BufferObserverForTests` never called).
  - `ExtractCommandTests.NothingWritten`: its second assertion (the config folder unchanged) is narrowed to exclude the
    T61 seen-state files (`seen-records-*.json`, `seen-keyring-*`), **only if** the vault open writes them; any other
    change stops the build.
  - `ExtractInvariantTests.FixedValues` (T72b) gains `vault`, `previous`, `style-not-exact`, `type-conflict`,
    `elsewhere`, `consumers-skipped`, which a dry run can now print.
- **Setup, not assertions:** T72b's `ScanFixture` constructor initialises a record vault
  (`RecordVaultTestSupport.InitRecordVault(Machine)`) and sets `Machine.Clock` to a fixed time; the same in
  `ExtractInvariantTests`' and `SettingShapesTests`' command-level fixtures. `ClassicVaultRefusalTests.ArgsFor` gains
  `"extract" => [command, "--dry-run", Path.Combine(scratch, "file.yaml")]`, so the classic-vault theory (which now
  includes `extract`, `NeedsVault` being true) reaches the store.
- `MarkerFill.Fill` and every T73 test are unchanged (`FillInserted` is a new method).

## File ownership

| File | B3a |
|---|---|
| `TswapCli/Commands/ExtractCommand.cs`, `TswapCli/ExtractReportTemplates.cs`, `TswapCli/CliJson.cs` (extract records) | edits |
| `TswapCli/ExtractVaultView.cs`, `TswapCli/ExtractWrite.cs` | new |
| `TswapCore/Extract/ExtractVault.cs`, `ExtractPlan.cs`, `ElsewhereScan.cs` | new |
| `TswapCore/Extract/ExtractScan.cs`, `Detection.cs`, `OutputRedaction.cs`, `SettingShapes.cs`, `ExtractInputs.cs`, `ValueShapes.cs`, `KeyWords.cs`, `PlainScalarTypes.cs` | edits |
| `TswapCore/Markers/MarkerFill.cs` | adds `FillInserted` only |
| `TswapCore/FileOwnership.cs` | adds `keepGroup` only |
| `TswapCore/Prompt.cs`, `docs/commands.md`, `docs/security-model.md`, `AGENTS.md` | Task 9 |
| `TswapTests/Extract/*` (new files above; fixture changes named above), `TswapTests/Markers/FillInsertedTests.cs`, `TswapTests/VaultFreeCommandTests.cs`, `TswapTests/ClassicVaultRefusalTests.cs`, `TswapTests/FileOwnershipTests.cs` | as named |

Nothing else changes. B6 owns `SecretMatcher.cs`; B3a only calls `Matches`. `Prompt.cs`: B3a adds the extract rule
(D13), after B6 merges.

## Out of scope

- B3b: everything about `attach_settings` beyond D1's interim refusal: `K_attach`, `value_mac`, attaching, `notes`
  other than `consumers-skipped`, `rule add|move attach-setting`, the terminal work.
- B4: the JSON plan, trial fill, `elsewhere` and rewrite. A B3a dry run judges JSON files as T72b does, plus D2-D6.
- B5a (block scalars) and B5b (node positions): `block`, `position` and `flow` stay left in place.
- B6's own work (`check --plaintext`, `Matches`) and B7 (`tocomment` on the parser).
- Rotating extracted secrets, git history, an operator mode of extract.

## Checks for the controller

Manual, after the build (no automated test can do these):

1. A real run over a copy of a real chart folder (not the owner's live repository), with the vault unlocked through the
   agent: the report, then `tswap run helm template … -f {{@values.yaml}}` renders the same manifests as the original.
2. A file whose group is a shared group the user belongs to: group and mode kept.
3. On Windows: a real run keeps the file's ACL (`File.Replace`) and attributes.
4. `tswap prompt` read as an agent would: the agent rule reads clearly.

## Design ambiguities (for the controller)

1. **B6 before B3.** B6 (`brief/b6`, draft) must merge first: D8 uses its `SecretMatcher.Matches`, and D13's skill text
   cites `check --plaintext`. If B6's interface changes in its review, D8 follows it.
2. **JSON between B3 and B4.** The design gives B3 YAML and B4 JSON but says nothing of a real run on JSON in between;
   D1.8 refuses it (exit 1, nothing written).
3. **Attach entries between B3a and B3b.** D1.6 refuses a real run with applied entries, rather than converting their
   locations, which would need the take-back steps later.
4. **Stored values in keys.** "When it contains a stored value" is read as containment at any length (D4), with the
   case and `NameForm` residual, since tswap has no stored plaintext.
5. **Own-field caps** (D6), the `kind` order (D6), the `extract` label (D6) and the whole-first trial (D7) are B3a
   decisions the design left open.
6. **Test changes** listed under "Existing tests": sanctioned by the owner on 2026-12-07.

## Outline: B3b, operator-attached settings (drafted after B3a merges)

Consumes B3a's vault open, planned values and records, field writes and report. Provides the design's B3 row items not
in B3a. Tasks, in dependency order (about 8; if review shows two subsystems, split again at task 5, fill-time attach
first, `rule add|move` second):

1. **`K_attach` and `value_mac`:** `RecordKeyDerivation.DeriveAttachKey(K_v)` = HKDF(`K_v`, info
   `"tswap-extract-attach-v1"`, 32 bytes, no salt); `AttachMac.Compute(key, id, nfcValue)` = HMAC-SHA256 over
   `UTF-8(id) || 0x00 || UTF-8(NFC value)`, lowercase hex; compared with `FixedTimeEquals`. extract derives it at its
   unlock. Tests: the framing, another vault key gives another MAC, the rules file never holds the value or its
   unkeyed SHA-256.
2. **Fill-time attach:** an applied entry acts only when every condition of "Suggested, exactly" holds on the value in
   the file, with B3a's full never-suggest set, and the MAC matches; else `attach-refused` with the first reason
   (`not-in-file`, `not-a-setting-key`, `never-suggest`, `no-shape`, `no-target`, `value-changed`). An attached value is
   not converted or stored; its span stays (I2, I5 don't apply). The dry run never checks the MAC (T72b's `would
   attach`). B3a's D1.6 refusal is removed.
3. **The field write:** the target rule (stem, all targets), field names (`ToLowerInvariant`, `[a-z0-9_-]`, 64, the
   `setting-` prefix), the label `extract:<id>`, ownership on the pre-run record (this label set, another label or a
   delete marker kept with `field-kept`, first-come with `field-name-collision`), the trial write (own checks with
   `field-skipped-name|value|label|secret`, then a trial `FieldEdits.Apply` dropping attachments in reverse order with
   `field-skipped-cap`), no exception message printed; a dropped attachment is converted, never left in place.
4. **The report:** `attached` and `value-changed` items, every `notes` code, `--json` additions.
5. **`ITerminal.ReadAnswer`** (new member) returning `TerminalAnswer { Line(byte[]), EndOfInput, Stopped }`: the
   `ControllingTerminal.UnixTty` read with bracketed paste on (`ESC[?2004h`, raw), off on every exit path and in the
   SIGINT, SIGTERM, SIGQUIT, SIGHUP and SIGCONT handlers, SIGTSTP left alone (`ControllingTerminal.cs:160-167`); on
   SIGCONT no `ResumedText`, the saved settings restored, and the read woken through a self-pipe it polls beside the
   terminal, so it returns `Stopped` at the resume. `ReadSecret` keeps #295's behaviour.
6. **`rule add attach-setting`:** the checks in the design's order (Linux only; both R5 proofs; `SudoEscalated`;
   `/proc/sys/dev/tty/legacy_tiocsti` is `0`; a controlling terminal; no `TMUX`/`STY`/`ZELLIJ`/`TERM_PROGRAM=vscode`/
   `TERMINAL_EMULATOR=JetBrains-JediTerm` and no `tmux|screen|SCREEN|zellij|dtach|abduco` `comm` over both process
   chains, an unreadable `environ` or `comm` refusing, nothing read printed or kept); the read-only vault open
   (unfingerprinted refused); the one hardened read (`fstatat` without following links, then `O_RDONLY | O_NOFOLLOW |
   O_NONBLOCK | O_NOCTTY | O_CLOEXEC`, the descriptor's device, inode and `/proc/self/fd` real path checked, extract's
   admission checks, T72's reader once); the suggestion with the vault and `FieldRules.ValidateValue`; the marker
   location's own refusal; the foreground before the prompt; the prompt; the typed value (no paste markers, printable
   ASCII only, NFC, byte compare); the foreground and `Stopped` after; the write under the lock with the `id` kept or
   drawn (a seam for the random source); the record line after the write, every line through `TerminalSafeLine`.
7. **`rule move attach-setting`:** the old entry looked up before the prompt and again under the lock, steps 1-5 on the
   new location, the MAC check, `rule move L L` refused.
8. **Tests and docs:** the design's `attach_settings` test rows. **How the terminal is tested:**
   - in process, on a pseudo-terminal (`openpty`, the slave opened with `ControllingTerminal.UnixTty.OpenPath`, as
     `ControllingTerminalPtyTests` does): the bracketed-paste sequences in order on every exit path, an answer wrapped in
     `ESC[200~`/`ESC[201~` or holding a control byte refused, `Stopped` after `kill(getpid(), SIGCONT)` during the read
     with no `ResumedText`, the termios restored;
   - in process with seams for everything else (`legacy_tiocsti` reader, the process-chain reader, the namespace probe,
     `SudoEscalated`, the foreground query `tcgetpgrp(fd) == getpgrp()`, the random source, a test reader that fails on
     a second read): every refusal and its text, the order, nothing written on any refusal, the record line only after
     the write, stdout and stderr free of the value;
   - end to end, the built binary in a `setsid` session on a pty (as `EndToEndTests.EnrolOnPty`), with
     `TSWAP_TEST_SUDO_BYPASS` and the seams through a Debug-only test switch: started in the background (`&` in the
     session's shell), it refuses with the foreground text before any prompt.
   - **Controller's manual checks** (real sudo, a Linux 6.17 or later host outside any container; the spare test
     machine, never the owner's keys): `sysctl dev.tty.legacy_tiocsti=1` refuses; inside tmux, screen and a VS Code
     terminal it refuses; a paste in GNOME Terminal and kitty refuses; Ctrl+Z then `fg` during the prompt refuses with
     the take-over text and leaves the terminal usable; `echo v | sudo tswap extract rule add …` writes nothing; a
     successful add, then a real run attaches, then a changed value gives `value-changed`.

## Amendment history

- 2026-12-07: first draft (B3 split into B3a, drafted here, and B3b, outlined).
- 2026-12-07: owner sanctions for the four existing-test changes, recorded under "Existing tests"; the controller
  accepted the B3a/B3b split, both interim refusals (D1.6, D1.8) and the other B3a decisions as stated.
