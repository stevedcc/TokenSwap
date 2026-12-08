# Brief B3a: `tswap extract` stores YAML secrets and rewrites them as markers (#171)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.4.0, which ships B3 and B4 (JSON) together: every interface below that names YAML is shaped so B4 adds
JSON beside it, not a second path. **B3 is split** (see "The split"): this brief is B3a, the store and the rewrite;
B3b, operator-attached settings, is outlined at the end and drafted after B3a merges.

**Base.** T73 and T72b are merged (main cb6bc68 holds both). B3a is **implemented only after B6** (`brief/b6`,
`check --plaintext`, brief frozen at 9786b3e, being implemented now) has merged (controller, GLM r4 I-1): the
implementer merges `origin/main` into `brief/b3` first and re-checks B6's interfaces as built (`SecretMatcher.Matches`,
`MatchedSpan`, `RedactName`, `check --plaintext --json`'s `scanned`) against D8, D11 and D13; a difference is a stop
and report. Branch `brief/b3`. Code citations are at main 5d8f389 for files neither PR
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
  `:127`, `Commit` `:323`, `ZeroValues` `:342`, `:363`), `TswapCore/VaultView.cs` (`LoadAll` `:47`, `Fields` `:107`, `BuildIndex` `:143`),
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
- `DirectoryOwnerMatcher.WriteAtomic` keeps the mode but not the group (`FileOwnership.cs:178-181`), and on Windows
  calls `File.Replace` with no backup name, whose failures 1176 and 1177 leave the target missing, after which its
  `catch` deletes the temporary file too (`:171-189`): fine for none of a user's files (D10);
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
   `FingerprintRedaction.Matcher(ctx, view, keys, "extract", changesFile: !dryRun)` and
   `ConflictWarnings.Summary(ctx, view.LoadAll(FormatTwoRecords.Skip).Records, matcher.RedactName)`, as `tocomment` does
   (`ToCommentCommand.cs:27-33`; GLM M6). That refuses a vault with unfingerprinted records, pointing to `sudo tswap vault
   reindex`. A dry run that can't open the vault fails as `tocomment --dry-run` does. This is the run's only agent or
   broker connection.
5. **Hardening, right after the unlock** (design, "Process hardening"): `ExtractCommand.Harden` (T72b's seam), before any
   input is read. It now runs after step 4 in a dry run too, since a B3a dry run unlocks.
6. R5 and the operator rules file (T72b D8, D9), unchanged. **(B3a)** A real run whose operator rules are `applied` and
   hold one or more `attach_settings` entries refuses here, inside `ExtractScan.Run` right after the rules load
   (`ExtractRequest` gains `bool RealRun`; GLM M3): `TswapException(AttachNotInThisVersion)`, `'tswap extract' can't
   honour attach-setting entries in this version, so it won't convert their locations. Run it with --dry-run, or remove
   each entry with sudo tswap extract rule remove attach-setting <location> (tswap extract rule list shows them).` The
   text is fixed prose naming no location, so no quoting question arises (MiMo F9). A dry run reports them as T72b
   does.
7. Inputs are found and read (T72b D2).
8. **(B3a)** A real run in which any **read** input is JSON refuses, in `ExtractScan.Run` right after `Collect` and
   before any judgement (GLM M3): `TswapException(JsonNotInThisVersion)`, `'tswap extract' rewrites YAML files only in
   this version; run it on YAML files, or with --dry-run to see what it would do to <n> JSON file(s).` Nothing has been
   written yet. B4 removes this step.
9. Judgement, the run-wide F pass, names, settings (T72b, with D2-D6 here), then the plan (D7-D9).
10. **The report, rendered before anything is written** (GLM C1): the whole report (text or `--json`) is rendered in
    memory as a real run would print it if every file write succeeds. A failure here is T72b's internal error, exit 1,
    nothing written.
11. A real run only: the vault write (D9), then the file writes (D10), then the report is rendered again with the
    write outcomes (`changed`, `write-failed`) and printed. A dry run prints step 10's report.
12. The exit code (D12).

**After the vault commit** (GLM C1, MiMo F3): from the moment `writer.Commit()` returns, any exception that escapes
D10's per-file catch (an `OperationCanceledException` from a file write, or any exception from disposing the writer,
the second rendering or writing stdout: a full disk, a closed pipe; controller ruling on MiMo r4 F1), is caught in `ExtractCommand` itself, never
by T72b's wrapper: the run exits 3, never 1, and writes one fixed line to stderr, best effort: `PartialLine` =
`extract stopped after it stored <n> secret(s) and rewrote <m> of <k> file(s); the rewritten files now hold markers.
Don't read the files you gave it until each is checked with tswap check --plaintext.` The three holes are numbers and
the rest is fixed prose (MiMo r2 M-2). Then, only when the failure was not in writing stdout, no report line has been
printed, **and every planned file was actually rewritten** (none skipped as `changed`, none `write-failed`), step 10's
report is printed after that line, best effort; otherwise no report is printed, since step 10's report would claim
writes that didn't happen (MiMo r2 M-6, GLM r2 M2; strict reading, controller ruling on MiMo r3 I-1). Ctrl+C's SIGINT
ends the process with its default action, raising no exception; that is the killed case below.
The catch also covers disposing the vault writer and view (`VaultWriter.Dispose` ends the write session and can throw;
GLM r2 M1), so their `using` scopes close inside it. T72b's `InternalError` text ("nothing was changed") is never used
after the commit. A process killed after the commit prints nothing; the agent rule (D13) treats that as "any other
outcome".

**The vault's own lines are held** (controller ruling on GLM r5 C-1): extract applies B6's D8a as built (B6 brief
9786b3e, D8a and D11; B3a depends on that code and doesn't restate it). A `HeldOutput` scope opens before step 4's
`ctx.Unlock`; the vault is opened with `ctx.OpenVault(key, held)` and the store's direct lines go through
`RecordVaultStore.HoldWarnings(held, held.Hold)`. The hold stays open **through the vault write** (`OpenVaultForWrite`,
staging, `Commit()` and the writer's `Dispose`), since the store prints there too. Once the matcher exists, held items
are flushed in order, each text line as `Validation.TerminalSafeLine(matcher.RedactName(line))` and each conflict
through `ConflictWarnings.ForSecret(ctx, record, matcher.RedactName)`, at the points B6 flushes (before stdout's
report, and in the command's `finally`); when the matcher was never built, none is printed and B6's fixed withheld
line takes their place. An exception before the matcher exists follows B6's pre-matcher rule (a reachable
`TswapException` as today, any other as a fixed text with its type name only); one after it, B6's post-matcher rule
(`RedactName` over its message), except where D9 and D1 give extract's own texts. Row `HeldVaultLines` (Task 1).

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
- `ExtractRequest` gains `public IExtractVault Vault { get; init; } = ExtractVault.Empty;` and `public bool RealRun {
  get; init; }`. The command always passes the real vault.
- **(B3a)** `ExtractScan.Run` with `RealRun` true and `Vault` equal to `ExtractVault.Empty` throws
  `InvalidOperationException` (T72b's internal error, exit 1, nothing written): a real run's exit 0 depends on the vault
  being wired (GLM r2 M9).
- **The planning snapshot** (GLM I1): `IExtractVault` also gives `Stamp? WriteStamp(string name)`, the record's
  `RecordMetadata.Write` as the view read it (null for no live record). D9 compares it at staging.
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
  `Vault.Find`s a `Current` or `Previous` match, or equals (ordinal) the value of an item this run stores . **Run-wide** (GLM M1, MiMo F2): the F pass runs after every read
  file's first judgement, over every file's scalars, so `extract a.yaml b.yaml` and `extract b.yaml a.yaml` give the
  same outcomes; one more pass is never needed, since an F hit adds no new value. Names are assigned after it. A `SetAside` match is not F: its item is `not-storable` anyway, and a scalar equal
  to one with no other hit stays silent here and is found by `elsewhere` (D8).
- T72b's capability cause (`Detection.cs:98-99`) also requires no F hit, so a C value that is also a stored or planned
  value prints no `capability-url` (GLM M1).
- `Detection.CellOf` gains F's column, the V column's cells: `excluded-shape` under every exclusion row, `converted`
  under none (design, precedence table). The compound rule is unchanged: the strongest cell wins.
- **Keys** (design, "Key scalars"): `Detection.JudgeKey` adds F (the same two sources); an F hit on a key is an item
  left in place, reason `key`, stored when its exact value is known, as a V hit is.
- **Redaction** (design ruling R2, "when it contains a stored value (B3)"): `OutputRedaction`'s constructor gains
  `Func<string, bool>? containsStored` (null: none). `Matches(component)` is also true when
  `containsStored(component)` holds for the component's raw text or either of T72b D7's decoded copies
  (percent-decoded, format characters removed; MiMo F4). The command passes `Vault.ContainsStored`. **(B3a)** A stored value is matched by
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
  as a value**: non-empty, at most `Validation.MaxIngestedLength` characters, and no U+0000. **(B3a, a fail-closed
  deviation; GLM M11, MiMo F10)** The design says "the rule `ingest` applies", and `ingest` doesn't refuse NUL; B3a
  adds `import`'s NUL rule (`ImportCommand.cs:111-118`) for the decoded text only, because a decoded value with NUL is
  binary in practice. Other YAML values with an escaped `\0` are stored as T72b judges them, unchanged. The decoded text is stored. Advice: `Move this key to stringData: and write a marker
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

- **`consumers`**, one line per converted or left-in-place item that carries the record's name (value and key items
  alike); an `elsewhere` item adds none, as it names a value stored for another occurrence (GLM r2 M6): `file:<repo>/<path>#<key path>`, where `<repo>` is the work tree
  root's folder name, `<path>` the file relative to it with `/` separators, and `<key path>` the item's rendered key
  path text (T72b D7, `[key]` for a redacted segment; `(comment)` never occurs, since comments are never stored).
  Outside a work tree: `file:<absolute real path>#<key path>`, `/` separators on every OS. The lines of a record: the
  existing field's lines (for a reused secret), then this run's in file order; a line equal, after
  `FieldRules.NormaliseValue`, to one already there is not added. Each line is checked on its own and skipped with a note when
  any of three causes applies (GLM I5): it would take the field over `FieldRules.MaxValueLength`;
  `FieldRules.ValidateValue` refuses it (a control, format or private-use character from a folder name or key);
  `FieldSecretCheck.Refusal(Vault.Index, <this run's planned values' index>, name, "consumers", value)` refuses it. The
  note is `consumers-skipped` (`{ code, path, line, keyPath, document, duplicate, name }`; text: `  · line <n>  <x>:
  not recorded in <x>'s consumers field (too long, a character a field can't hold, or a stored value in it)`, the
  first hole the item's rendered key path and the second the record's name, never the line itself; MiMo r5 M-8). A note
  never changes the exit code.
- **`kind`**, new secrets only, from a **built-in** rule, the first that applies **(B3a: the order; and a deviation,
  GLM M8: the design says "the matched K word"; B3a looks at the last key's words, where a K word matches except
  through a pair name, so a pair-name K hit gets no `password` kind, the safe direction)**: `private-key`
  (PEM), `connection-string` (a connection string, or a URL with a password in its user info), `token` (a JWT or a
  built-in vendor prefix), `password` (the item's last key has a built-in word of `password`, `passwd`, `pwd`,
  `pass`, `passphrase`, `passcode`). New helpers: `ValueShapes.BuiltInKind(string value) → string?` and
  `KeyWords.IsPasswordWord(IReadOnlyList<string> lastKeyWords) → bool`. An operator prefix or word never sets it.
- **`plain-type`**, for a `plain` occurrence (D7): `YamlTypes.PlainTypeOf(value)`.
  - **Not recordable** (GLM r2 I2): when `YamlTypes.TryParsePlainType` refuses that pair (`str/merge` for `<<`,
    `str/value` for `=`; `null` and `bool` never get here, being value exclusions), the occurrence is left in place,
    `style-not-exact`, stored (its value is still stored, as a new secret with no `plain-type` or through reuse), decided
    here from the text before the trial, with no `plain-type` edit. The design's refusal table names `<<` this way.
  - A new secret gets it.
  - A reused secret without a live `plain-type` gets it. One whose `plain-type` differs leaves this occurrence in
    place, reason `type-conflict` (it is already stored).
  - For a `Previous` reuse, the occurrence's type is checked against the secret's `plain-type` the same way. A
    `Previous` reuse of a secret without `plain-type` records the **previous** value's type, which `:previous:plain`
    needs; extract can't see the current value's type (metadata only), so a later `NAME:plain` marker of the current
    value may then be refused by the fill, loudly, never filled wrong (MiMo r2 M-5; stated consequence).
  - **One run with both** (controller ruling on MiMo r3 M-3): when one run holds a `plain` occurrence of a name's
    current value and one of its previous value, and the record has no `plain-type`, the **current** occurrence's type
    is recorded, whatever the file order. A previous occurrence whose own `PlainTypeOf` differs from it is left in place
    with `type-conflict`, decided here before the trial, so the first run and every rerun (where the recorded type is
    then stored) give the same reason (controller ruling on GLM r4 M-2); one whose type equals it goes through the trial
    as usual. The planned lookup holds one `plain-type` per name, so the plan is the same in every order.
- **Who:** `FieldWhoSource.Current(ctx, "extract")`, so every field extract writes carries the `--by` label `extract`
  **(B3a)**.
- **Caps** **(B3a)**: before the vault write, each record's own edits go through a trial `FieldEdits.Apply(before, edits,
  who, () => Stamp.Zero, name)` (pure, caps on), and again at staging (D9). On a cap refusal the `consumers` lines are
  dropped, last first, each with `consumers-skipped`, until it passes (at most one try per line and one more: `Apply`'s
  caps only grow with edits). If it still fails with no `consumers` line left, `kind` is dropped (new secrets only). If
  it still fails, `plain-type` is dropped and every `plain` occurrence of that secret in the run is left in place,
  reason `style-not-exact` (its type can't be recorded, so `:plain` can't fill), stored already (GLM M2: one full record
  no longer stops the run). No exception text of `FieldEdits` is kept or printed.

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
  internal, in `MarkerFill.cs`): T73's `Fill` (`:76-234`; GLM M12) restricted to the markers whose comment starts at an
  offset in `markerStarts`. Step 2 skips every other comment; step 3's safety net runs only on the lines of those
  markers; no warning is written. **Its refusals are typed** (GLM I2, MiMo F1): the three style refusals
  (`PlainRefusal`, `SingleRefusal`, `StructureRefusal`, `MarkerFill.cs:58-68`, reached in steps 5 and 7) throw
  `MarkerStyleException` (new, a `TswapException` subclass); every other failure (the size refusal, a marker parse
  refusal, the safety net, "must follow an empty quoted value", "Secret … not found", and `Fill`'s two `plain-type`
  refusals, which after D6's rule can only come from a planning bug) throws what `Fill` throws. `Fill`'s behaviour is
  unchanged; the two may share one core extracted from `Fill` (a behaviour-preserving extraction, with every T73 test
  green before and after it), so the engines can't drift (GLM r2 section 6). **Rejected in part, GLM r2 I2:** typing the
  two `plain-type` refusals as style refusals would report a planning bug as a quoting problem, which round 1's I2
  ruled out; D6's rule removes the case instead.
- **The trial fill** (design, "The rewrite" 1) **(B3a: whole first, bounded)**, per file:
  1. If the rewrite with every candidate is longer than `MarkerFill.MaxLength`, every candidate in that file is left
     in place, `style-not-exact`, stored, and steps 2-4 are skipped (GLM M9). Their line uses its own sentence,
     `TooLongSentence` = `Written back with markers, the file would be over 4 MiB, the largest file tswap fills.` (MiMo r4 F2);
     the `--json` reason stays `style-not-exact`.
  2. `FillInserted` over all inserted markers. If it passes, every candidate stays converted.
  3. If it throws `MarkerStyleException`, each candidate is tried alone (a rewrite with only its edit). Each that throws
     `MarkerStyleException` alone becomes `style-not-exact`, stored.
  4. The whole trial runs **once more** without them. If it still throws, if step 3 found no culprit, or if any trial
     threw anything but `MarkerStyleException`, the run stops with `VerifyFailed` (D9): a planning bug, never reported
     as a quoting problem. So a file costs at most two whole fills and one fill per candidate. No exception text is
     kept.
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
  fill resolve with one table. These answers use only 1.2's null, bool, int and float and 1.1's null and bool; T73's
  widenings (the 1.1 float fraction, timestamps, the zone group, the number-shape rule) touch none of them, so a test
  pins that T72b's former answers are unchanged over the YAML 1.2.2 and 1.1 spec examples, T73's extra values and
  `EvilValues` (MiMo F8). A difference there is a defect, not an intended change.

### D8. The `elsewhere` scan

`TswapCore/Extract/ElsewhereScan.cs` (new, internal; YAML files in B3a). After the plan, per read YAML file:

- **The matchers (B6's interface, no new matcher):** the vault's `SecretMatcher` from D1.4 (exposed by
  `IExtractVault.Matcher`, which D2 adds beside `Index`), and a `SecretMatcher` over this run's planned values,
  fingerprinted in process under a random key as `Redact.WithMatcher` does (`Redact.cs:79-97`). That index serves D6's
  `FieldSecretCheck`, this scan and staging's recomputed edits (D9), so the key is zeroed after staging, never before
  (GLM r2 M11, GLM r3 minor 1). Both are asked only through B6's `SecretMatcher.Matches(text)`, which returns the spans `redact` would replace
  (`MatchedSpan(Start, End, Token, Kind)`), already resolving overlaps and matching short values only as whole tokens.
- **Where** (MiMo r2 C-1: every spelling D4 calls secret-bearing is looked for here too): the file's raw `YamlText`,
  every decoded scalar (keys and values), and every comment's text; then **each of those three kinds of text again in
  T72b D7's decoded copies** (`ValueShapes.Copies(text).Skip(1)`: percent-decoded once, format characters removed, the
  copies D4's `containsStored` judges); and, as B6's D2 does, each decoded scalar value holding a space, tab, CR or LF
  once more with those four removed (the white-space-stripped variant of a folded value). A hit in a copy maps back to
  the text it came from through the copy's offset map (`DecodedCopy.Original`, `ValueShapes.cs:13-32`). A hit in a
  decoded scalar or a comment maps to that token's span; a hit in the raw text maps to the token it lies in, or, when it
  crosses tokens, to the token holding its first character, or the first token after it when that character is in none
  (GLM r2 M4), or, when no token follows, **the last token of the file** (controller ruling on MiMo r3 M-2: a hit
  past the last token lies in a `---`, a `...`, a directive or trailing white space). The item takes that token's line
  and key path (`(comment)` for a comment). In a file with no scalar and no comment at all, a hit is reported at line 1
  with key path `(root)`. Raw text is never printed. **When the token a raw hit maps to already has an item**
  (controller ruling on GLM r4 M-1): that item stands; the hit adds a separate `elsewhere` item at the same line and
  key path, unless the token's own item is a conversion of the same value (the same secret), in which case it adds
  nothing.
- **Copies are not composed** (GLM r3 minor 8, stated residual): a percent-decoded copy is not also stripped of format
  characters or white space, and a white-space-stripped scalar is not percent-decoded, so `hunter2%2D` followed by a
  U+200C and `long`, or percent-encoding inside a folded scalar, is not found. D4's `containsStored` has the same limit,
  so D8 still covers every spelling D4 redacts. A copy equal to its source is skipped.
  JSON's undecodable strings (B6 D6) don't arise: B3a scans YAML only, and a YAML scalar's `Value` is never null.
- **How:** every `MatchedSpan` of either matcher. The short-value rule (`ShortValueMatching.WholeToken`,
  `TokenBoundary.IsDelimited`) is `Matches`' own; B3a adds none.
- **Skipped:** every hit that lies inside or overlaps a span the plan converts or leaves in place with a reason (key
  items included), and each marker's own span `# tswap: …` in a comment (GLM M4).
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
  same `Value` and `Style`; every converted one is an empty `DoubleQuoted` value. **Edited lines, by text** (GLM r2 I3;
  one comment token runs to the line's end, so a marker and an old comment on one line are one token, and the spacing
  before the old comment is whatever the file had): each edited line of the rewritten text equals, exactly, the
  original's text from its line start to the span's start, then `""`, then `  # tswap: `, then the marker, then the
  original's text from the span's end to the end of the span's last line. In block context a line holds at most one
  converted value (flow collections are left in place, T72b), so at most one edit touches a line; a plan with two on one
  line is `VerifyFailed` (GLM r3 minor 11). **Other comments:** every comment that
  starts on a line no edit touches pairs one to one, in order, with the original's, with the same text;
- (c) `FillInserted` over the whole rewritten text, with the planned lookup, gives a text whose scalars, read again,
  equal the original's in `Value`, `Style`, `Tag` and `Anchor`, and, for a `plain` one, in `YamlTypes.PlainTypeOf`.

Any failure is an internal error: `TswapException(VerifyFailed(displayPath))`, `extract's plan for <path> didn't
verify, so nothing was written (a tswap bug). Please report it at https://github.com/stevedcc/TokenSwap/issues without
the file: it holds secrets.`, exit 1, before the vault write. The path goes through `Validation.TerminalSafeLine`.

**The vault write** (design, "The rewrite" 4), a real run only, before any file is written, in one
`ctx.OpenVaultForWrite(key)` writer:

- **the planning window** (GLM I1; tombstones, MiMo r2 I-1, GLM r2 I1): for a **new** name, `writer.Find(name)` must be
  null (a deleted name's tombstone is null there, as `ImportCommand.cs:107` relies on, so a name freed by deletion
  works); for a **reused** name, `writer.Record(name)` must be a live record whose `Write` equals `Vault.WriteStamp(name)`.
  Otherwise exit 1, nothing written: `The vault changed while extract ran ('<name>'); nothing was written. Run extract
  again.` This covers a secret created under a planned name (extract never overwrites a value), a reused secret deleted,
  rotated or given a field since the unlock. From here the writer's own stale-write guard (`GenerationGuard`, against the writer's open) covers
  the window to the commit;
- the field edits are computed again from `writer.Fields(name)` (equal to the planned set, by the check above) and run
  through D6's caps trial once more; an outcome different from the plan's can't happen after the check and is an
  internal error (`VerifyFailed`'s text, exit 1, nothing written; GLM r2 M3);
- a new secret: `writer.SetValue(name, value, created: ctx.Time.GetUtcNow().UtcDateTime, fields: edits, who: who)`;
- a reused secret with edits: `writer.SetFields(name, edits, who)`;
- then one `writer.Commit()`. Any exception from staging or from it ends the run with exit 1, no file written, and
  its own text, never T72b's "nothing was changed" (MiMo r2 M-1); two texts (controller ruling on MiMo r3 M-5):
  - before `Commit` is called (staging): `VaultStageFailed` = `extract couldn't prepare the vault write, so nothing was
    stored and no file was changed. Run extract again.`;
  - from `Commit`: `VaultWriteFailed` = `extract couldn't write the vault, so no file was changed. Secrets it wrote
    before the failure may stay stored; run extract again and it reuses them.`
  - A `TswapException` from the writer (the stale-write guard, an unreadable record, a rollback refusal, `SeenFloor`)
    carries the vault's own text: that text is printed on stderr first, passed through the vault matcher's
    `RedactName` (B6) and `Validation.TerminalSafeLine`, then the matching line above (GLM r3 minor 10). Any other
    exception prints only the line above.
  - An `OperationCanceledException` thrown inside staging or `Commit()` is caught here like any other: exit 1 and the
    matching text, never the after-commit path, since `Commit()` hasn't returned (controller ruling on GLM r4 I-2).
  A commit that fails part-way leaves the records it wrote; a rerun finds them by fingerprint (D3) and reuses them.
- The writer is reached through `IExtractVaultWriter : IDisposable` (new, in `TswapCli/ExtractWrite.cs`: `Find`,
  `Record`, `Fields`, `SetValue`, `SetFields`, `Commit`, `Dispose`, over `VaultWriter`, which is sealed), so tests can
  make any call throw, `Dispose` included (GLM M3; MiMo r3 M-1, GLM r3 minor 6).
- Every byte array tswap owns for a value is zeroed after use (`VaultWriter` already zeroes its own,
  `ZeroValues`, `VaultWriter.cs:342`, `:363`; MiMo r2 M-3).

### D10. The file write

`TswapCli/ExtractWrite.cs` (new). Per planned file, in report order, a real run only, after the vault write and after
the vault writer and view are disposed (GLM r4 M-8: a failing `Dispose` is then caught before any file is touched or
any report rendered):

1. **Unchanged since the read:** `InputEntry` gains `ReadDigest(long Length, byte[] Sha256)`, taken from the bytes
   `ExtractInputs.ReadFile` read (before they are zeroed). The file is read again through the same `IExtractFileFacts`,
   reading at most `ExtractInputs.MaxFileBytes + 1` bytes as the first read does (GLM r4 M-4); a different length, a
   larger file or a different SHA-256 leaves it unwritten: file status `unchanged`, reason `changed`, and each of its
   converted items left in place with reason `changed`. The re-read's buffer is zeroed after the digest. A re-read that
   fails (the file deleted, unreadable, any exception but `OperationCanceledException`) is `write-failed`.
2. **The write:** the rewritten text's UTF-8 bytes (the BOM kept as read) go to the entry's **real path**
   (`InputEntry.RealPath`) through **`DirectoryOwnerMatcher.ReplaceUserFile(path, bytes)`** (new, in `FileOwnership.cs`,
   below). The byte array is zeroed in a `finally` around the call, so also when an `OperationCanceledException`
   escapes it: it holds every value left in place (GLM r4 M-3, GLM r5 M-9; the string it came from can't be zeroed, like
   every parser string).
3. **`ReplaceUserFile`, the one rule for both platforms** (controller ruling on GLM r4 C-1): **the temporary file is
   deleted only when the target is confirmed present and no backup of it exists; otherwise nothing is deleted, and the
   outcome says where every copy is.** It returns a `ReplaceOutcome` (`Replaced`, `Unchanged`, `OriginalAtBackup`,
   `Unknown`) carrying the temporary and backup paths and a `TemporaryLeft` flag (a delete of the temporary that was
   allowed but failed: the copy is reported, nothing else is deleted; GLM r5 I-2, MiMo r5 M-3); it never throws for a failed replace (any exception from a step
   is caught there and turned into an outcome; `OperationCanceledException` is not caught).
   - **Names.** The temporary file is `<name>.<12 upper-case hex>.tmp` beside the target (as today's crash
     temporaries), created exclusive, 0600 on Unix. On Windows it is created with an owner-only DACL, inheritance
     protected, built as `WindowsPrivateFolder.TryCreate` (`TswapCli/FilledFiles.cs:313`) builds its current-user-only
     folder's ACL but for a file (a `FileSecurity` granting the current user only, passed at creation), so the values left in
     place are no wider readable than on Unix until `File.Replace` merges the original's DACL onto it (GLM r5 M-5, MiMo
     r5 M-6). On Windows the backup is another name of the same pattern; `ReplaceFileW` gives it the replaced file's
     protection. A rerun's walk lists whichever is left as a crash temporary (`IsCrashTemporary`) and never reads it
     (see "Crash leftovers" below). The names are 17 characters longer than the target's, so a name near the file
     system's limit fails as `Unchanged` (`the write failed`) on every run, never a loss (GLM r5 M-8).
   - **Unix:** write and `fsync` the temporary file; compare its `fstat` gid with the original's and call
     `fchown(fd, -1, gid)` **only when they differ** (MiMo r3 M-4); then `fchmod` to the original's mode, **after** the
     chown, since a chown clears set-id bits; then `fstat` again and require the mode to be exactly the original's
     (Linux's `chmod` silently drops `S_ISGID` for a group the process isn't in; GLM r4 M-5); then `rename` over the
     target, and `fsync` the folder. `fstat` and `fchown` use the entry points and `struct stat` layouts `UnixOwnership`
     already uses for `lstat`, the 64-bit-inode ones on macOS (`FileOwnership.cs:500-506`, `:574-578`; GLM r4 M-11).
     A failed gid change (`EPERM`) gives `Unchanged` with the group text; a mode that didn't stick, `Unchanged` with the
     mode text; any other failure before the rename, `Unchanged`. A failed `rename` leaves the target as it was by
     POSIX; the temporary file is still deleted only after `lstat` confirms the target present, else the outcome is
     `Unknown` and the temporary file is kept. **After a successful `rename`** the outcome is `Replaced` whatever
     follows: a failed folder `fsync` (a write-and-search-only folder fails it every time) doesn't change it, since the
     data was `fsync`ed before the rename (GLM r5 M-3, MiMo r5 M-2).
   - **Windows:** verified in the .NET source (`System.Private.CoreLib/src/System/IO/FileSystem.Windows.cs`,
     `ReplaceFile`): `File.Replace(src, dest, backup)` passes `dwReplaceFlags` 0 to `ReplaceFileW`
     (`REPLACEFILE_IGNORE_MERGE_ERRORS` only with `ignoreMetadataErrors: true`). Win32's `ReplaceFileW` documentation
     gives, with flags 0: `ERROR_UNABLE_TO_REMOVE_REPLACED` (1175), both files keep their names;
     `ERROR_UNABLE_TO_MOVE_REPLACEMENT` (1176), with a backup name both keep their names, **without one the replaced file
     no longer exists**; `ERROR_UNABLE_TO_MOVE_REPLACEMENT_2` (1177), the replacement keeps its name and **the replaced
     file exists only under the backup name**; any other error, both keep their names and no backup exists.
     (GLM r4 C-1 named 1176-1178; the codes are 1175-1177.) So `ReplaceUserFile` always passes a backup name:
     `File.Replace(tmp, target, backup)`, which keeps the ACL, attributes and the other items the Win32 remarks list.
     - On success it deletes the backup. If that delete fails, the outcome is `Replaced` with the backup path kept: the
       file is rewritten, but the backup still holds the original's plaintext (below).
     - On failure it probes `target`, `tmp` and `backup` with a **three-state probe** (GLM r5 M-2, MiMo r5 M-4):
       `File.GetAttributes` returning is present, `FileNotFoundException` or `DirectoryNotFoundException` is absent,
       any other exception is unknown (`File.Exists` can't be used: it answers false for "can't tell"). Then: target
       present, temporary absent and backup present → the replace finished: `Replaced` with the backup kept (GLM r5
       M-11); target present and no backup → `Unchanged`, and the temporary file is deleted; target present and a
       backup present otherwise, or any probe unknown → `Unknown`, nothing deleted; target absent and the backup
       present → `OriginalAtBackup`, nothing deleted; target and backup both absent → `Unknown`, nothing deleted.
   - **`WriteAtomic` is untouched** **(B3a: the smaller safe change)**: it serves the vault's own files, `config.json`,
     the broker config and the seen-state files (`Storage.cs`, `BrokerConfigFile.cs`, `LegacyKeySweeper.cs`,
     `SeenState.cs`, `RecordVaultStore*.cs`, `DurableFileWriter.cs`, `RememberedYubiKeySlots.cs`, `InitCommand.cs`,
     `VaultCommand.Move.cs`, `RecordMigration.cs`, `CommandContext.cs`), and their tests (`DurableFileWriterTests`,
     `SeenStateTests` and the suites that write vaults) must stay green unchanged. Its Windows path has the same 1176/1177
     defect for those callers; that is a pre-existing defect the controller files separately, not fixed here.
4. **The outcome's report.** `Replaced` is the file rewritten; with a kept backup, a file line
   `<x>: rewritten, but tswap couldn't delete <x>, which still holds the original with its secrets: delete it.` and the
   run exits at least 3 (plaintext left beside it). `Unchanged` is `write-failed` with one of `the write failed`,
   `tswap can't set this file's group back to <group>, so it didn't rewrite it`, or `tswap can't keep this file's
   mode, so it didn't rewrite it`. `OriginalAtBackup` is `write-failed` with `Windows couldn't finish replacing it: the
   original is now <x> and the rewritten copy <x>. Rename <x> back to <x>; tswap deleted neither.` `Unknown` is
   `write-failed` with `the replace failed and tswap couldn't tell which copy is where; it deleted nothing. Check <x>,
   <x> and <x>.` (the target, the temporary and the backup paths, the last only on Windows). Every path and `<group>`
   passes `Validation.TerminalSafeLine`; `<group>` is `UnixGroups.Name(gid)` (new, beside `UnixOwnership`:
   `getgrgid_r`, null when none) or the number, and the group name also passes through the vault matcher's
   `RedactName` first (MiMo r5 I-2: a system-supplied name could spell a stored value). No exception message is printed.
   Each such file's items are left in place with reason `write-failed`. A `TemporaryLeft` outcome adds the file line
   `<x>: tswap couldn't delete its temporary copy <x>, which holds this file's values left in place: delete it by
   hand.`, whatever the other outcome. Each text is a `ReportTemplates` line, listed in `ReportTemplates.Lines`.
   - **`--json`** (GLM r5 I-1, MiMo r5 M-7): each outcome other than a plain `Replaced` or `Unchanged` adds a note
     `{ code, path, copies }`, `copies` holding `target`, `temporary` and `backup` paths as they apply (paths are T72b's
     exempt class; each through `Validation.TerminalSafeLine` as every JSON path is). Codes: `backup-left`,
     `original-at-backup`, `replace-unknown`, `temporary-left`, `group-not-kept`, `mode-not-kept` (the last two with
     no `copies`; the group's name is not in the JSON). A note never changes the exit code; the items' `write-failed`
     already makes it 3.
   - **Crash leftovers** (MiMo r5 I-1, GLM r5 M-10): a process killed between the replace and the backup delete leaves
     the backup, the original's complete plaintext, under the crash-temporary pattern; one killed before the rename or
     replace leaves the temporary, which holds every value left in place. The next walk lists either with T72b's
     `crash-temporary` line, which B3a words as `<x>: not read (a temporary file a crashed tswap write left; it may hold
     a file's original plaintext secrets: check it, then delete it by hand)`, naming the path (the display path, as
     every not-read line does). Task 9's docs say the same.
5. **Exceptions in this loop** (controller ruling on MiMo r4 F1, GLM r4 I-2): every exception **other than
   `OperationCanceledException`** is caught per file: that file is `write-failed` with `the write failed` (an
   exception here can only come from extract's own code around the call, since `ReplaceUserFile` turns its own failures
   into outcomes; GLM r5 M-4, MiMo r5 M-5), the loop goes on to the next file, and the run continues to the second
   rendering (exit 3). An `OperationCanceledException` stops the loop: this file and every later one are
   `write-failed`, and it reaches D1's after-commit catch (`PartialLine`, exit 3).

### D11. The report

The T72b report (D11 there) with these changes; every new line is a template in `ReportTemplates`, filled by `Fill`,
and listed in `ReportTemplates.Lines` (so T72b's invariant test reads them):

- **A real run** prints each item template without `: would convert`, `would be left in place` or `would be stored`:
  `  ✓ line <n>  <x> -> <x> (new)`, `(same value as earlier in this run)`, `(new; a capability URL)`;
  `  ⚠ line <n>  <x> -> <x>: plaintext secret left in place (stored). {0} {1}`; `  ⚠ line <n>  <x>: plaintext secret
  left in place, not stored: tswap can't store this value exactly. Move it out by hand, before anything else reads
  this file.`; `  ? line <n>  <x>: may be a secret; not stored. If it is one, store it with 'tswap ingest' and replace
  it by hand.` The dry run keeps T72b's texts.
- **Vault names** (GLM r4 I-1, B6's `RedactName`): every name that comes from the vault (a reused name, an
  `elsewhere` item's secret, the set-aside secret, the planning-window text's name) is rendered through
  `OutputRedaction` from `matcher.RedactName(name)` (B6 Task 1), so a name that spells a stored value prints redacted;
  `ConflictWarnings.Summary` gets `matcher.RedactName` as B6 gives it. Names this run makes are built from redacted key
  paths already (T72b D7).
- **Reuse from the vault**, both runs (a dry run appends `: would convert`):
  - `  ✓ line <n>  <x> -> <x> (already in the vault)`;
  - `  ✓ line <n>  <x> -> <x>:previous (already in the vault as the value before <x>'s last rotation)`;
  - for a burned secret, `(already in the vault, burned: rotate it)` and `(already in the vault as the value before
    <x>'s last rotation, burned: rotate it)`.
- **A set-aside value** (D3; MiMo r2 M-7): its reason stays `not-storable` (the design's code), but its line is its own:
  `  ⚠ line <n>  <x>: plaintext secret left in place: it is a value a merge set aside on <x> (see 'tswap conflicts
  <x>'). Move it out by hand, before anything else reads this file.` (a dry run: `would be left in place`). Its
  `--json` item carries `name`, the secret the value was set aside on, as an `elsewhere` item names its secret (GLM r3
  minor 9).
- **Advice** (GLM r2 M5): `type-conflict`, `style-not-exact`, and `excluded-shape` under a Kubernetes `data:` key get
  `MoveOut`, since a hand-written marker there would change the value's type or style or fill a decoded value where
  base64 is needed; the other reasons keep T72b's advice.
- **New reason sentences:** `style-not-exact` `Its quoting or type can't be written back exactly.`; `type-conflict`
  `The secret it matches holds a value of another type for unquoted use.`; `elsewhere` `It is a stored value inside a
  comment, a key or a larger value, which a marker can't name.` (the `-> <x>` names the secret); `changed` `The file
  changed while extract ran, so it wasn't rewritten; run extract again.`; `write-failed` `The file couldn't be
  rewritten.` The advice for `elsewhere` and `write-failed` items is `MoveOut`; a `changed` item has none.
- **File lines:** `<x>: not rewritten (it changed while extract ran)`; `<x>: not rewritten ({0})` with each of D10.4's
  `Unchanged`, `OriginalAtBackup` and `Unknown` texts; and D10.4's two lines for a rewritten file (`backup-left`,
  `TemporaryLeft`); before that file's items (GLM r5 M-1, MiMo r5 M-1).
- **Every name or text from the vault or the system goes through `RedactName`** (MiMo r5 I-2): vault names (above),
  the vault's held lines (D1), a writer `TswapException`'s text (D9) and the group name (D10.4). Paths stay T72b's
  exempt class. The full list of print sites is a frozen-brief requirement (below).
- **Summary, real run:** `Summary: <n> converted (<n> new, <n> same value as earlier in this run{0}), <n> {1} left in
  place (<n> not stored), <n> {2} not stored, <n> {3} not read, <n> other {4} not read (extract reads YAML and JSON
  only).` **(B3a)** `{0}` is `, <n> already in the vault` when that count is above 0, and empty otherwise; it counts
  converted items with `reused` `vault` or `previous` (MiMo F5). The dry-run summary gets the same `{0}`, so a dry run
  with nothing from the vault prints exactly T72b's line.
- **Line numbers** (GLM M10): a dry run reports each item at its line in the file as read. A real run reports the
  items of a rewritten file at their line in the file **as written**: the line as read less the line breaks earlier
  edits in that file removed (a collapsed multi-line scalar). Items of a file not rewritten keep their lines as read.
- The git warning (T72b) prints in both runs; the dry-run line (`Nothing was changed: …`) only in a dry run; the R5 or
  ignored-rules line stays last.
- **`--json`:** `dryRun` is false in a real run; `reused` takes `vault` and `previous` too; `files[].reason` takes
  `changed` and `write-failed` on `unchanged` files; `items[].reason` the five new codes; `notes[].code`
  `consumers-skipped`, with `name`. **(B3a)** The summary keeps T72b's members (the human line's numbers map as
  `new` = new, `reused` = same value as earlier in this run + already in the vault): `new` counts converted items with
  `reused: new`, `reused` every other converted item (run, vault or previous).
- No line names a rule, except `capability-url` (T72b).
- Every new exception or stderr text (`AttachNotInThisVersion`, `JsonNotInThisVersion`, `VerifyFailed`, the
  planning-window text, `VaultStageFailed`, `VaultWriteFailed`, `PartialLine`) is added to `ReportTemplates.ExceptionLines` or `StderrLines` with its holes,
  and `DryRunOnly` leaves `ExceptionLines` (GLM M7).

### D12. Exit codes

T72b's `ExitCode` (`ExtractCommand.cs:156-164`) unchanged in shape: 3 for any item left in place (the five new reasons
included), 2 for a suspicious item, a file not read, or rules ignored or unverified, else 0. A refusal before the
vault commit is 1 (D1, D9). Any failure after the commit is 3 (D1, D10). A dry run returns what a real run would, except D10's
`changed` and `write-failed`, which only a real run can meet.

### D13. The agent rule

`Prompt.cs`'s "Keeping secrets out of config files" section (`:149-163`) gains, after `:163`, the design's agent rule
(design, "The agent rule"), worded for the skill:

```
- `%CMD% extract <files or folders>` stores the secrets in YAML files and rewrites each as a `# tswap:` marker,
  inside tswap; you see names and line numbers, never a value. After a real run (not `--dry-run`) that exits 0 you
  may read the `.yaml`, `.yml`, `.json` and `.jsonc` files it read; it says nothing about other files. After any
  other outcome (exit 1, 2 or 3, or `--dry-run`), don't read any of the files you gave it until the user has checked
  them: they may still hold plaintext secrets. Check them with `%CMD% check --plaintext --json <path>`: it has passed
  only when it exits 0 and its JSON has a `scanned` member. That is necessary before then, not sufficient: it finds
  only values the vault holds.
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
| `HeldVaultLines` | a record whose name contains another secret's stored value (`admin-token` beside a stored `admin`) plus a conflict copy that makes the store print a copy note and `ForSecret`'s line; once with a working vault, once with a record made unreadable so the matcher is never built | first: the lines appear after the matcher exists, the name redacted, I4 over stderr; second: B6's withheld line only, no name |
| `ConflictSummary` | a record with a value a merge set aside | `ConflictWarnings.Summary`'s line on stderr, as `tocomment` prints it |
| `ReportRenderedBeforeWrite` | a `ReportTemplates` seam that throws while rendering (dry run) | exit 1, T72b's internal-error text, nothing read after the plan, nothing written |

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
| `F_RunWide_Order` | `a.yaml` `password: p4ss-run-value`, `b.yaml` `note: p4ss-run-value`; run as `a.yaml b.yaml` and as `b.yaml a.yaml` | the same items in both orders: both converted, one name |
| `F_CapabilityCause` | `note: https://ntfy.sh/our-team` where the vault holds that URL | converted, `reused: vault`, no `cause` |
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
| `Consumers_FormatCharacter` | the file in a folder named `a` + U+200D + `b` | that line skipped with the note; the value converted; exit as without it |
| `Who_LabelIsExtract` | any | `tswap field show NAME --history` shows `--by extract` |
| `Caps_DropConsumersFirst` | reused secret with 62 live fields whose encoding is within 200 bytes of `FieldRules.MaxEncodedBytes`, no `plain-type`, two new `consumers` lines | both `consumers` lines dropped with notes; `plain-type` written |
| `Caps_DropPlainType` | reused secret with 64 live fields (`MaxLiveFields`), no `plain-type`, a `plain` occurrence | that occurrence `style-not-exact`, stored already, the run goes on, exit 3, no `FieldEdits` message |
| `Caps_AtStaging` | the record gains fields between plan and stage (seam) | exit 1, the planning-window text, nothing written |

Break-it-once: compare `consumers` lines without NFC → `Consumers_Rerun_AddsNothing` with an NFD path fails; swap
`token` and `password` in the order → `Kind_Order` fails; drop the `ValidateValue` cause → `Consumers_FormatCharacter`
fails (exit 1 or the whole field refused).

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
| `CrLf_Bom` | `\uFEFFa: x\r\n` (a real BOM) | BOM and `\r\n` kept |
| `SingleWithBreak` | `a: 'x⏎⏎  y'⏎` | `style-not-exact`, span unchanged, stored |
| `PlainMerge` | `password: <<⏎` and `token: =⏎` | each `style-not-exact`, decided before the trial (D6), no `plain-type` edit, the value stored; `FillInserted` is never asked to fill them |
| `NumberShapedStr` | `password: 1,000⏎` (`str/str`, number-shaped) | `style-not-exact` |
| `Trial_NonStyleException` | a `FillInserted` seam throwing `Exception("Secret … not found")` | `VerifyFailed`, exit 1, nothing written; never `style-not-exact` |
| `Trial_NoCulprit` | a seam where the whole fill throws `MarkerStyleException` but every candidate passes alone | `VerifyFailed` after one pass, no loop (the test asserts the seam was called at most 2 + n times) |
| `Trial_TooLong` | a file whose rewrite exceeds `MarkerFill.MaxLength` (markers longer than the values they replace) | every candidate `style-not-exact`, stored |
| `CommentOnEditedLine` | `a: x  # c` | verification (b) passes; the line is `a: ""  # tswap: N:plain  # c` |
| `CommentOneSpace` | `a: x # c` | verification (b) passes; the line is `a: ""  # tswap: N:plain # c` |
| `CommentAfterTab` | `a: x\t# c` (a tab) | verification (b) passes; the tab kept before `# c` |
| `TrailingBlanks` | `a: x   ⏎` (three spaces) | verification (b) passes; the three spaces kept after the marker |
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
| `EscapedSpelling` | `note: "hunter2\u002Dlong"` (the escape written in the file) | `elsewhere` (decoded scalar) |
| `SingleQuoteDoubled` | value `it's-a-secret!` and `note: 'say it''s-a-secret!'` | `elsewhere` |
| `VaultValue` | vault holds `Zq9-storedvalue`; `# Zq9-storedvalue` | `elsewhere`, the vault's name |
| `Short_WholeTokenOnly` | `pin: 1234` and `port: 8012`, `# 1234` | no item on `port`; an item on the comment |
| `BeatsSuspicious` | a comment both suspicious (V) and holding a planned value | one `elsewhere` item |
| `SkipsHandledSpans` | the converted span itself; a `block` item's span | no `elsewhere` there |
| `MarkerSpanSkipped` | an existing marker whose name equals a planned value | no item |
| `CapabilityUrlWithStoredValue` | a C URL holding a stored value | converted, no `elsewhere` (design test row) |
| `SetAsideValue` | a set-aside value under `note:` | `elsewhere`, the secret's name |
| `Encoded_PercentInValue` | `password: hunter2-long` and `note: hunter2%2Dlong` | `elsewhere` on `note` (percent-decoded copy) |
| `Encoded_PercentInComment` | the same password and `# was hunter2%2Dlong` | `elsewhere` on the comment |
| `Encoded_PercentInKey` | the same password and a key `hunter2%2Dlong: 1` | `elsewhere` on the key, shown `[key]` |
| `Encoded_FormatCharacter` | the same password and `note: "hunter2\u200C-long"` (the escape written in the file) | `elsewhere` (format characters removed) |
| `Encoded_ShortPercent` | vault holds `ab12`; `note: x ab%312 y` | `elsewhere` (the decoded copy holds `ab12` as a whole token) |
| `FoldedValue` | `password: hunter2-long-value` and `note: >⏎  hunter2-long⏎  -value⏎` | `elsewhere` (white space removed) |
| `HitAfterLastToken` | the vault holds the value `...` (stored with `ingest`); the file is `a: 1⏎...⏎` (a document end marker after the last token) | one `elsewhere` item at line 1, key path `a` (the last token, the scalar `1`) |
| `HitInATokenlessFile` | the same vault; the file is `---⏎...⏎` | one item at line 1, key path `(root)` |
| `NoCopyEqualToSource` | a value with no `%` and no format character | each text scanned once (a seam counts `Matches` calls) |
| `CrossTokenHit` | a stored value spanning a key and its value (`ab: cd` with `ab: cd` stored) | one item at the key's line, the key's path |
| `InsideConvertedSpan` | vault holds `ab12`; `password: "xab12y-long-value"` | converted, no `elsewhere` item for the stored value inside it |
| `Exit3` | any `elsewhere` | exit 3 |

Break-it-once: scan with `FingerprintIndex.Scan` instead of `Matches` (no whole-token rule) → `Short_WholeTokenOnly`
fails; stop skipping converted spans → `SkipsHandledSpans` fails; skip the decoded copies → `Encoded_PercentInValue`
fails (exit 0 over a stored value).

### Task 7: the real run

Files: `TswapCli/Commands/ExtractCommand.cs` (D1 steps 6, 8, 10-12, the after-commit catch; `DryRunOnly` removed),
`TswapCli/ExtractWrite.cs` (new: the write and `IExtractVaultWriter`), `TswapCore/FileOwnership.cs`
(`ReplaceUserFile`, `ReplaceOutcome`, `UnixGroups`, with a seam for each system call so every outcome can be forced),
`TswapCli/ExtractFileFacts.cs` (the Windows link count, `FileId`), `TswapCore/Extract/ExtractInputs.cs` (`ReadDigest`,
`FileId` dedupe), `TswapCli/ExtractReportTemplates.cs`, `TswapCli/CliJson.cs`; tests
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
| `GroupKept` [Unix] | the file's group is one of the user's supplementary groups (skip with a message when the user has none) | group unchanged after the write |
| `GroupNotMember` [Unix] | a `ReplaceUserFile` seam reporting a different gid and an `fchown` that fails with `EPERM` | `write-failed` with D10's group text, the temporary file gone, the original unchanged |
| `ModeDidntStick` [Unix] | a seam whose second `fstat` reports the mode without `S_ISGID` | `write-failed` with the mode text, the temporary file gone, the original unchanged |
| `RenameFails_TargetPresent` [Unix] | a seam whose `rename` fails with `EIO`, the target present | `Unchanged`: `write-failed`, the temporary file deleted only after `lstat` found the target |
| `RenameFails_TargetGone` [Unix] | a seam whose `rename` fails and whose `lstat` of the target reports it absent | `Unknown`: nothing deleted, the text names the target and the temporary path, exit 3 |
| `Replace_1175` [Windows] | a `File.Replace` seam failing with 1175, both files keeping their names, no backup | `Unchanged`, the temporary file deleted, the original intact |
| `Replace_1176` [Windows] | a seam failing with 1176, both files keeping their names (a backup name was given) | `Unchanged`, the temporary file deleted |
| `Replace_1177` [Windows] | a seam failing with 1177: the target gone, the original at the backup name, the rewritten copy at the temporary name | `OriginalAtBackup`: nothing deleted; the text names the backup and the temporary file; both files still exist afterwards |
| `Replace_OtherError` [Windows] | a seam failing with `ERROR_INVALID_PARAMETER`, both keeping their names | `Unchanged`, the temporary file deleted |
| `Replace_ProbeThrows` [Windows] | a failure, then a probe seam whose `File.GetAttributes` throws `UnauthorizedAccessException` | `Unknown`, nothing deleted |
| `Replace_BackupLeft` [Windows] | success, then a backup delete that fails | the file rewritten, the "couldn't delete <x>" line, exit 3 |
| `Replace_RealBackupDeleted` [Windows] | a real successful replace | no file but the target is left; the target holds the rewritten bytes |
| `RewrittenBytesZeroed` | a seam observing the array passed to `ReplaceUserFile` | all zero after the call, on success, on each failure outcome and when the seam throws `OperationCanceledException` |
| `TemporaryNotDeleted` | a delete seam that fails for the temporary on an `Unchanged` outcome | the `TemporaryLeft` line naming the temporary; nothing else deleted; JSON note `temporary-left` with `copies.temporary` |
| `Replace_FinishedDespiteError` [Windows] | a seam failing after the replace finished (target present, temporary gone, backup present) | `Replaced` with the backup kept: the backup line, exit 3 |
| `RenameThenFsyncFails` [Unix] | a folder `fsync` seam that fails after a successful `rename` | `Replaced`, the file counted as rewritten |
| `OutcomeNotes_Json` | each of the outcome seams above with `--json` | one note per outcome with its code and copy paths; `group-not-kept` and `mode-not-kept` without `copies`; I4 over the JSON |
| `GroupNameRedacted` [Unix] | a group seam whose name equals a stored value, with `EPERM` | the group text with the name redacted |
| `WindowsTempAcl` [Windows] | the temporary file during the write (a seam pauses after creation) | its DACL has the current user only, inheritance protected |
| `CrashTemporaryText` | a crash temporary beside an input | the B3a wording naming the path |
| `ReReadOverCap` | `BufferObserverForTests` grows the file past 4 MiB after its read | `changed`, the re-read stops at `MaxFileBytes + 1` |
| `CaseSpellings_PlannedOnce` [Windows], [macOS] | `values.yaml` named as `values.yaml` and `Values.yaml` | planned once, one item per value, exit as for one file |
| `SameFileIdOtherPath` | a `FileId` seam giving two different files the same ID | both planned (the paths differ ignoring case) |
| `RawHit_OnATokenWithAnItem` | a stored value `...` and a file `a: !!str hunter2-long⏎...⏎` whose `a` is a `position` item | the `position` item stands; one more `elsewhere` item at the same line |
| `RawHit_OnItsOwnConversion` | a raw hit mapped to a token converted with the same value | no extra item |
| `ModeKept` [Unix] | mode 0640 | 0640 after |
| `WindowsAttributes` [Windows] | the file has `Hidden` set | still set after the write (`File.Replace`) |
| `ReReadFails` | `BufferObserverForTests` deletes the file after its read | `write-failed`, exit 3, vault written |
| `WritesTheRealPath` [Unix] | the input named through a folder symlink above it | the target file rewritten, the link kept |
| `StdoutFails_AfterCommit` | a console whose `Out` throws `IOException` on its first write | exit 3; stderr holds `PartialLine` with the stored, rewritten and total counts; files rewritten, vault written |
| `SecondRenderFails_AfterCommit` | a `ReportTemplates` seam that throws on the second rendering only, every write having succeeded | exit 3, `PartialLine`, then step 10's report |
| `SecondRenderFails_AfterAFailedWrite` | the same seam, with one file `write-failed` | exit 3, `PartialLine`, no report |
| `SecondRenderFails_AfterAChangedFile` | the same seam, with one file skipped as `changed` (`BufferObserverForTests` rewrites it after its read) and every write that ran succeeding | exit 3, `PartialLine`, no report |
| `CancelAfterCommit` | a seam that throws `OperationCanceledException` in the first file write | exit 3, `PartialLine`, no report; every file `write-failed` |
| `PreviousAndCurrent_OneRun` | vault `s` rotated from `1234` to `abcd`, no `plain-type`; `a.yaml` `x: 1234` then `y: abcd`, and the same file with the two lines swapped; then a rerun of each | both orders and both reruns: `plain-type` `str/str` recorded; `y` converted (`s:plain`); `x` `type-conflict`, stored |
| `GroupAlreadyRight` [Unix] | a `ReplaceUserFile` seam whose `fstat` reports the temporary file already in the original's group (as a setgid folder or macOS gives it; GLM r4 M-7: an unprivileged test can't build such a folder) | rewritten, `fchown` never called (the seam counts calls) |
| `SetGidModeKept` [Unix] | a file of mode 2750 in a group the user belongs to | mode 2750 and the group kept; swapping `fchown` after the chmod fails this row |
| `StageFails_Text` | an `IExtractVaultWriter` whose `SetValue` throws | exit 1, `VaultStageFailed`, nothing stored, no file written |
| `WriterRefusal_PassesThrough` | the stale-write guard's `TswapException` from `Commit` | its text, then `VaultWriteFailed`; exit 1 |
| `ConcurrentFieldChange` | a seam runs `tswap field set S consumers=x` after the unlock and before `OpenVaultForWrite` | exit 1, the planning-window text, nothing written; `S`'s field still `x` |
| `CommitFailsPartWay` | an `IExtractVaultWriter` seam that writes the first record and then throws | exit 1, no file written; a rerun reuses the written record (`vault`) and converts every value |
| `RenameFails_ThenRerun` | the `rename` seam fails for one file, the target present | that file `write-failed`, exit 3; a rerun converts it, reusing the stored values |
| `NoBackup` | any | the folder holds only the original names afterwards |
| `FailureAfterFirstWrite` | a seam that throws on the second file's write | first file rewritten, second `write-failed`, report printed, exit 3 |
| `VaultWriteFails` | a seam on `Commit` that throws | exit 1, no file written; a rerun then converts |
| `NameAppeared` | a seam creates the planned name between plan and stage | exit 1, the planning-window text, nothing written |
| `DeletedName_RealRun` | the vault had `a-password` and deleted it (a tombstone); `a.yaml` `password: x` | exit 0, a new secret `a-password` holding `x`, the file converted; a second run exit 0 |
| `ReusedDeleted_InWindow` | a seam deletes a reused secret after the unlock and before `OpenVaultForWrite` | exit 1, the planning-window text, nothing written |
| `VaultWriteFailed_Text` | the `Commit` seam throws an `IOException` | stderr holds `VaultWriteFailed` only, never "nothing was changed" |
| `DisposeThrows_AfterCommit` | an `IExtractVaultWriter` whose `Dispose` throws after a successful commit | exit 3, `PartialLine` with 0 files rewritten, no file touched, no report |
| `CancelInCommit` | an `IExtractVaultWriter` whose `Commit` throws `OperationCanceledException` | exit 1, `VaultWriteFailed`, no file written |
| `HardLink_NotRead` [Windows] | an input with a second hard link (`CreateHardLink`) | not read, `hard-link`, exit 2, nothing written (as on Unix) |
| `TwoRunsAtOnce` | the second run's commit meets the stale-write guard (a seam runs another `extract` before `Commit`) | one run exits 0, the other 1 with no file written |
| `Exit3_LeftInPlace` | a `block` value | stored, unchanged span, exit 3 |
| `DryRun_SameExit` | every row's dry run | the real run's exit code (except D10's two) and nothing written |
| `CrashTemporary` | a `values.yaml.0123456789AB.tmp` (upper-case hex, as `IsCrashTemporary` takes; GLM r2 M10) left beside the input | listed as a crash temporary on the next walk |
| `GitWarning` | a work tree | the warning; none outside one |
| `JsonDryRunFalse` | `--json` real run | `dryRun: false` |

Break-it-once: skip the digest check → `ChangedDuringRun` fails; catch the second write's exception as exit 1 →
`FailureAfterFirstWrite` fails; let the stdout exception reach T72b's wrapper → `StdoutFails_AfterCommit` fails (exit
1, "nothing was changed"); drop the write-stamp comparison → `ConcurrentFieldChange` fails (the field overwritten).

### Task 8: the generated invariant test for real runs

File: `TswapTests/Extract/ExtractRealRunInvariantTests.cs` (new).

A deterministic generator (a fixed seed, no clock) crosses the design's shapes ("Tests": styles, positions, properties,
comments and marker-shaped comments, LF and CRLF, BOM, one or three documents, duplicate keys, V-shaped keys, `data:`
and `stringData:` in a `kind: Secret`), with values from `EvilValues`, every allowed `plain-type` (`1234`, `1e5`,
`1_000`, `2001-12-14`, letter-led text), the refused ones (`0123`, `yes`, `~`, `<<`, `=`), short values occurring
elsewhere, values repeated in an escaped spelling (`\u0040`, `\/`, `''`), a file with an earlier marker and one with a
malformed marker, and the precedence table's cells for F (value, operator and built-in exclusions). Each case runs a
real `extract` on a fresh `FleetMachine` vault, then asserts the invariants below.

**The corpus and its plantings** (GLM I6; the numbers are the generator's, fixed by its seed): 400 cases, case `i` from
0. Before the run, the generator plants into the vault, through the commands the tests already use (`ingest`,
`rotate`, `field set`, and the set-aside helper of `FieldMergeTests`):
- `i % 2 == 1`: one of the case's values stored as a current value (200 cases: `reused: vault`);
- `i % 10 == 3`: one value stored, then rotated, so the file's value is the previous one (40 cases: `previous`);
- `i % 10 == 7`: a `plain` value stored with a `plain-type` of the other kind (`str/str` for a number, `int/int` for
  text) (40 cases: `type-conflict`);
- `i % 25 == 5`: a value set aside by a merge (16 cases: `not-storable` and `elsewhere`);
- `i % 25 == 15`: a K-key value of 65 537 characters (16 cases: `not-storable`).
Every case writes at least one repeated value (`run`) and one new one (`new`). **Each planting takes its own value of
the case** (MiMo r2 M-4): the `% 2` planting the case's first value, `% 10 == 3` its second, `% 10 == 7` its third (a
`plain` one), `% 25` its fourth; the generator gives every case at least four distinct values, so the counts above
hold for every seed, and a test asserts them before the run.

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

Floors (each has a producer above or in the shape list): each style and position is converted or left in place at
least 5 times; every reason of the refusal table that a run over unchanged files can produce (`not-storable`,
`excluded-shape`, `k8s-data`, `marker-text`, `ambiguous-number`, `flow`, `position`, `block`, `key`, `style-not-exact`,
`type-conflict`, `elsewhere`) at least once, and `type-conflict` and `previous` at least 30 times each; `reused` `new`,
`run`, `vault` and `previous` each at least once. A counter at zero fails. `changed` and `write-failed` need a file
changed or a write failing during the run and are pinned by Task 7, not here (MiMo F7). Also, in this file, the failure paths not already covered:
malformed YAML with an evil value at the error position (no value in output, not read), the depth cap, the same file
named twice and a folder plus a file in it (planned once).

Write it, run it and quote the failures (it fails on any defect the earlier tasks left; fix in the task's code, never
by loosening the generator). Break-it-once: let `ExtractPlan` write `:plain` for a single-quoted original → I3 fails
(style); stop `elsewhere` skipping handled spans → I1 fails (a value with two outcomes).

### Task 9: the agent rule and the docs (last)

Files: `TswapCore/Prompt.cs`, `docs/commands.md` (the `extract` section and "Finding secrets in config files"),
`docs/security-model.md` (the extract paragraphs), `AGENTS.md` (the command lists: `extract` with no sudo, and the code
organisation line), `docs/design/2026-12-171-bootstrap-design.md` ("The rewrite" 5: the group text and "needs the user
to be a member" replaced by D10's rule, the Windows backup, and "deletes nothing whose state is unknown"; GLM r4 M-10),
`TswapTests/Docs/us-spellings-allowed.txt` if a new word needs it.

Write the test, run it and quote the failure, then write the text (D13).

| Test | Expected |
|---|---|
| `Prompt_HasTheAgentRule` | `tswap prompt` contains D13's sentences (real run, exit 0, per file; every other outcome keeps the agent away) |
| the existing doc-link and spelling tests | pass |

The docs say: a real run stores and rewrites YAML (JSON from B4), what reuse looks like, the five new reasons, the
`extract` label on its fields, that a dry run now unlocks the vault, the two interim refusals (JSON, attach entries) as
"this version", the git-history warning, what each `write-failed` text means, that a **backup** it names holds the
original's plaintext and a **temporary** copy holds the rewritten text with every value left in place (GLM r5 M-10),
that a crash temporary the walk lists may hold either, that a sync client or virus scanner holding the file can make a
Windows replace fail (rerun; GLM r5 M-6, rejected as a retry: a retry would need a sleep), and, after a `PartialLine`, that `check --plaintext` finds stored values only, so
the full picture (suspicious and `not-storable` values) needs extract run again (GLM r4 M-9). No security advisory or
CVE id.

## Platforms

CI runs the unit suite on Linux, macOS and Windows; T72b and T73 both failed there the first time. Every test row runs
on all three unless it is marked **[Unix]** (`[UnixFact]`: skipped with a reason on Windows) or **[Windows]**
(`[WindowsFact]`). The rules each test follows:

- **Line endings.** Test files are written with explicit `\n` (or `\r\n` in the CRLF rows) through
  `File.WriteAllText` of a string built in code, never a raw multi-line literal whose line endings follow the checkout;
  expected report text is compared after `.Replace("\r\n", "\n")` on both sides, as T72b's
  `TheFixedFolder_TextReport` does. Rewritten files are compared byte for byte, so a file written with `\n` must come
  back with `\n` on Windows.
- **Paths.** Every fixture root is taken through `ExtractFileFacts.Instance.RealPath` (macOS `/var` is
  `/private/var`), as `ScanFixture` does. `consumers` lines use `/` on every OS; outside a work tree on Windows the line
  is `file:C:/…`, and `Consumers_OutsideWorkTree` builds its expectation from the real path with `\` replaced.
- **Case-insensitive file systems** (macOS's default APFS, Windows' NTFS): no row creates two files whose names differ
  only in case. Names and paths are compared ordinally, as T72b does.
- **Permissions and groups.** Mode and group rows are [Unix]. `ReadOnly`/`not-owner` inputs follow T72b's rows.
  Windows keeps ACLs and attributes through `File.Replace` with a backup name (`WindowsAttributes`, D10).
- **One file, two spellings** (GLM r4 M-6): on Windows `RealPath` is `Path.GetFullPath`, which keeps the spelling's
  case, and macOS's `realpath` can do the same on a case-insensitive volume, so `Values.yaml` and `values.yaml` would be
  planned twice and the second write would meet `changed`. **(B3a)** `IExtractFileFacts` gains `FileId(path)` (Unix:
  `st_dev` and `st_ino` from `lstat`; Windows: the volume serial number and file index from
  `GetFileInformationByHandle`, on the handle `LinkCount` opens), and `ExtractInputs` dedupes two inputs as one only
  when their `FileId`s are equal **and** their real paths are equal ignoring case (GLM r5 M-7: the 64-bit Windows file
  index may not be unique on ReFS, so the ID alone never merges two files); it also dedupes by equal real path as
  before; rows `CaseSpellings_PlannedOnce` [Windows] and [macOS].
- **Links.** Rows with symbolic links are [Unix] (creating one on Windows needs a privilege CI doesn't grant).
  **Hard links on Windows** (GLM r2 M8): T72b never asks `LinkCount` there (`ExtractInputs.cs:258`), so a real run
  would replace one link and leave the plaintext in the other. **(B3a)** `ExtractFileFacts.LinkCount` on Windows reads
  `nNumberOfLinks` through `GetFileInformationByHandle` on a handle opened without following a reparse point, and
  `ExtractInputs` asks it on every OS; a file with more than one link is `hard-link`, not read, as on Unix
  (`HardLink_NotRead`). The doc comments of `IExtractFileFacts.LinkCount` and `ExtractFileFacts` that say Windows is
  never asked are corrected (GLM r3 minor 12).
- **Signals and terminals:** none in B3a.
- The `Order_*` and seam rows run everywhere; `NonDumpableOnlyAfterTheUnlock` asserts the order through the `Harden`
  seam, never the real `prctl`.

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
- **Found in review round 1** (GLM I4, I7). The commit that makes each change names it as stated here:
  - **Owner-sanctioned (owner decision, 2026-12-07, round 2):** `ExtractCommandTests.TheFixedFolder_TextReport` and
    `TheFixedFolder_Json` (T72b, `:188-248`): the comment
    `# old: {Ghp}y` holds the planned value of `db.note` (its block value `{Ghp}⏎`, found through the white-space
    stripped variant, `Matches` matching values of 8 characters or more anywhere), so it becomes an `elsewhere` item:
    line 10 reads `  ⚠ line 10  (comment) -> app-values-db-note: plaintext secret would be left in place (would be
    stored). It is a stored value inside a comment, a key or a larger value, which a marker can't name. Move it out by
    hand, before anything else reads this file.`; the summary becomes `4 would be converted (3 new, 1 same value as
    earlier in this run), 4 plaintext secrets would be left in place (1 not stored), 1 suspicious value would not be
    stored, …`; in `_Json`, `items[6]` is `left-in-place` with reason `elsewhere` and name `app-values-db-note`, and the
    summary is `[4, 3, 1, 4, 1, 1, …]`. The exit code (3) is unchanged.
  - **Owner-sanctioned (owner decision, 2026-12-07, round 2):** `ExtractInvariantTests.Properties["notes"]` (T72b,
    `:410`) gains `name` (carried by `consumers-skipped`).
  - **Input only (controller, 2026-12-07):** `StderrTemplatesTests.ExceptionLines_EachProduced_NoneExtra` (T72b, `:139-171`): its producer list loses the
    `Dispatch("a.yaml")` row (the `DryRunOnly` refusal no longer exists) and gains one producer for each new exception
    text of D11 (`AttachNotInThisVersion`, `JsonNotInThisVersion`, `VerifyFailed`, the planning-window text,
    `VaultStageFailed`, `VaultWriteFailed`), each
    through a seam; its assertion (every template produced, none extra) is unchanged.
  - **Setup only (controller, 2026-12-07):** `NamespaceRealKernelTests` (T72b, `:52-121`, release-gating per #518): the adversarial rows run the binary as
    `extract --dry-run --json` with no vault, which from B3a fails at the unlock (exit 1, no report), and rows with a
    mapped uid could reach the real `~/.config/tswap`. `Adversarial` gains a throwaway vault: before the shell line it
    runs the binary's `init --tpm --no-password --no-recovery` with `TSWAP_TEST_KEY` (the test mode's simulated TPM)
    and `TSWAP_CONFIG_DIR=<its temp folder>/config`, and passes both variables to the run. Inside `unshare --user`
    without a map the folder's owner reads as the overflow uid, which equals the process's euid there, so the
    ownership checks pass; with `--map-current-user` the uid is the user's own. The assertions (`unverified`, the
    reason, exit ≥ 2, no `/etc/tswap` in the trace) are unchanged. If a row can't open the vault inside its namespace,
    stop and report it: the unlock order (D1.4 before R5) must not be changed to make it pass.
- **Owner-sanctioned (owner decision, 2026-12-07, round 5)** (GLM r5 I-1, MiMo r5 I-1): `ExtractInvariantTests.Properties`
  gains `copies` under `notes`; `FixedValues` gains the six outcome codes and the `copies` keys, covered by the
  2026-12-07 sanction "`FixedValues` gains B3's codes". The commit names each as "owner-sanctioned 2026-12-07". Any
  T72b test that
  asserts the `crash-temporary` reason's old text (none found by grep in the T72b tests at cb6bc68 beyond templates the
  test reads from `ReportTemplates`) changes with D10.4's wording. The implementer names each in its commit message;
  any other assertion that would change is a stop-and-report.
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
| `TswapCore/Extract/ExtractFields.cs` | new (D6) |
| `TswapCore/Extract/ExtractScan.cs`, `Detection.cs`, `OutputRedaction.cs`, `SettingShapes.cs`, `ExtractInputs.cs`, `ValueShapes.cs`, `KeyWords.cs`, `PlainScalarTypes.cs` | edits |
| `TswapCore/Markers/MarkerFill.cs` | adds `FillInserted` and `MarkerStyleException`; may extract a core shared with `Fill` (behaviour-preserving) |
| `TswapCli/ExtractFileFacts.cs` | the Windows `LinkCount`, `FileId` (both OSes) |
| `TswapCore/FileOwnership.cs` | adds `ReplaceUserFile`, `ReplaceOutcome` and `UnixGroups` only; `WriteAtomic` untouched |
| `TswapCore/Prompt.cs`, `docs/commands.md`, `docs/security-model.md`, `AGENTS.md` | Task 9 |
| `TswapTests/Extract/*` (new files above; fixture changes named above), `TswapTests/Markers/FillInsertedTests.cs`, `TswapTests/VaultFreeCommandTests.cs`, `TswapTests/ClassicVaultRefusalTests.cs`, `TswapTests/FileOwnershipTests.cs`, `TswapTests/Extract/StderrTemplatesTests.cs`, `TswapTests/Extract/NamespaceRealKernelTests.cs` | as named |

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
   D1.8 refuses a real run over any `.json` input, so a chart holding `values.schema.json` is run by naming its YAML
   files (GLM r3 note).
2. A file whose group is a shared group the user belongs to: group and mode kept.
3. On Windows: a real run keeps the file's ACL (`File.Replace`) and attributes.
4. `tswap prompt` read as an agent would: the agent rule reads clearly.

## Design ambiguities (for the controller)

1. **B6 before B3.** B6 (`brief/b6`, frozen at 9786b3e) must merge first: D8 uses its `SecretMatcher.Matches`, and D13's skill text
   cites `check --plaintext`. If B6's interface changes in its review, D8 follows it.
2. **JSON between B3 and B4.** The design gives B3 YAML and B4 JSON but says nothing of a real run on JSON in between;
   D1.8 refuses it (exit 1, nothing written).
3. **Attach entries between B3a and B3b.** D1.6 refuses a real run with applied entries, rather than converting their
   locations, which would need the take-back steps later.
4. **Stored values in keys.** "When it contains a stored value" is read as containment at any length (D4), with the
   case and `NameForm` residual, since tswap has no stored plaintext.
5. **Own-field caps** (D6), the `kind` order (D6), the `extract` label (D6) and the whole-first trial (D7) are B3a
   decisions the design left open.
6. **Test changes** listed under "Existing tests": four sanctioned by the owner on 2026-12-07; four more found in
   review round 1: two sanctioned by the owner on 2026-12-07 (round 2), and two ruled input or setup only by the
   controller.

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

## Frozen at round 5

The brief is frozen; the code review checks the rest. Open points, which the implementer treats as requirements and
reports on in the commit messages:

1. **Every print site, from `ctx.Unlock` to exit** (as B6's frozen requirement 1): grep every `WriteLine`, `Write` and
   `throw` reachable in the extract run, in `ExtractCommand.cs`, `ExtractWrite.cs`, `ExtractVaultView.cs`,
   `ExtractScan.cs` and the code it calls in `TswapCore/Extract/`, `FileOwnership.cs` (`ReplaceUserFile`,
   `UnixGroups`), `RecordVaultStore*.cs`, `SeenState.cs`, `VaultView.cs`, `VaultWriter.cs`, `FingerprintRedaction.cs`
   and `ConflictWarnings.cs`, and list how each is **held** (D1's hold), **exempt** (a fixed text, a count, a path, a
   hashed file name) or **redacted** (`OutputRedaction` or `RedactName`). A line or message that escapes all three is a
   stop-and-report.
2. **B6 as built:** merge `origin/main` after B6 merges, and check `SecretMatcher.Matches`, `MatchedSpan`,
   `RedactName`, `HeldOutput`, `RecordVaultStore.HoldWarnings`, `OpenVault(key, warnings)`,
   `ConflictWarnings.Summary`/`ForSecret`'s redact parameter and `check --plaintext --json`'s `scanned` against D1,
   D8, D11 and D13. A difference is a stop-and-report.
3. **Every row's Windows and macOS behaviour** as stated under "Platforms"; a row that can't run on an OS returns early
   only for the reasons the brief names.
4. **`ReplaceUserFile`'s outcome table** is implemented exactly; no path deletes a file but the temporary (target
   confirmed present, no backup) and the backup (after a successful replace).
5. **No existing assertion changes** except those named under "Existing tests".

## Amendment history

- 2026-12-07: first draft (B3 split into B3a, drafted here, and B3b, outlined).
- 2026-12-07: owner sanctions for the four existing-test changes, recorded under "Existing tests"; the controller
  accepted the B3a/B3b split, both interim refusals (D1.6, D1.8) and the other B3a decisions as stated.
- 2026-12-07, review round 1 (GLM: 1 Critical, 7 Important, 12 Minor; MiMo: 3 Important, 7 Minor). All adopted.
  - **After the commit, never exit 1** (GLM C1, MiMo F3): the report rendered before the first write, and every
    exception after the commit (writes, the second rendering, stdout) caught with exit 3 and `PartialLine`; rows for a
    failing stdout and a failing second rendering.
  - **The planning window** (GLM I1): the records' write stamps compared at staging, edits recomputed from the writer.
  - **A bounded, typed trial** (GLM I2, MiMo F1, GLM M9): only `MarkerStyleException` means `style-not-exact`; at most two
    whole fills; anything else is `VerifyFailed`.
  - **Verification (b) on comment text** (GLM I3).
  - **Tests that change** (GLM I4, I7): four more listed for the owner, with the exact new outputs and the real-kernel
    harness's throwaway vault.
  - **`consumers` lines refused by `ValidateValue`** are skipped (GLM I5).
  - **Floors with producers** (GLM I6, MiMo F7): a planted corpus with counts; `changed`/`write-failed` left to Task 7.
  - **F run-wide** (MiMo F2, GLM M1) and F in the capability cause (GLM M1).
  - **Minors:** caps drop `plain-type` to `style-not-exact` instead of exit 1, three note causes, the 64-field row,
    `field show --history` (GLM M2); `RealRun` and where the refusals sit, `ExtractFields.cs`, `IExtractVaultWriter`
    (GLM M3); overlapping spans skipped (GLM M4); re-read failure, the real path, Unix-only rows (GLM M5, MiMo F3);
    `ConflictWarnings`, the part-way commit and rename-then-rerun rows (GLM M6); `ExceptionLines` (GLM M7); the `kind`
    deviation named (GLM M8); line numbers of a real run (GLM M10); the NUL deviation named (GLM M11, MiMo F10);
    citations (GLM M12); T72b D7 named (MiMo F4); the summary mapping (MiMo F5); `UnixGroups` (MiMo F6); the resolver
    pin scoped (MiMo F8); the attach refusal as fixed prose (MiMo F9).
  - **Platforms:** a section stating each test's Windows and macOS behaviour (controller).
- 2026-12-07, review round 2 (MiMo: 1 Critical, 1 Important, 7 Minor; GLM: 3 Important, 11 Minor). Owner sanction of
  the two round-1 test changes and the controller's input/setup ruling on the other two, recorded under "Existing
  tests".
  - **Encoded spellings** (MiMo C-1): D8 also scans T72b D7's decoded copies and B6's white-space-stripped scalars, with
    rows for a value, a comment, a key, a format character, a short value and a folded value.
  - **Tombstones** (MiMo I-1, GLM I1): a new name is checked with `Find`, a reused one by its live record's stamp.
  - **Unrecordable plain types** (GLM I2): decided in D6 before the trial, `style-not-exact`. Typing the two
    `plain-type` fill refusals as style refusals is rejected: it would report a planning bug as a quoting problem.
  - **Edited lines compared whole** (GLM I3), with one-space, tab and trailing-blank rows.
  - **Minors adopted:** `VaultWriteFailed` (MiMo M-1); `PartialLine` fixed prose (MiMo M-2); `VaultWriter` citations
    (MiMo M-3); distinct planted values (MiMo M-4); the previous-reuse `plain-type` consequence (MiMo M-5); which report
    follows `PartialLine` (MiMo M-6, GLM M2); the set-aside line (MiMo M-7); disposal inside the catch (GLM M1); staging
    caps as an internal error (GLM M3); cross-token hits (GLM M4); `MoveOut` for three reasons (GLM M5); which items add
    `consumers` lines (GLM M6); `keepGroup` order, `EPERM`, `TerminalSafeLine` (GLM M7); Windows hard links (GLM M8);
    the `RealRun` guard (GLM M9); upper-case crash hex (GLM M10); the key's lifetime (GLM M11); a shared fill core
    allowed (GLM section 6). B6's note on `check --plaintext --json` (`scanned`) is in D13.
- 2026-12-07, review round 3 (GLM: ready, 12 Minor; MiMo: 1 Important, 5 Minor). Controller rulings applied:
  - **The report after `PartialLine`** (MiMo I-1): only when every planned file was rewritten, none `changed` or
    `write-failed`; row `SecondRenderFails_AfterAChangedFile`.
  - **`IExtractVaultWriter`** gains `Find` and `IDisposable` (MiMo M-1, GLM 6).
  - **A hit after the last token** maps to the last token; a file with no token reports at line 1, `(root)` (MiMo M-2).
  - **Current and previous in one run:** the current occurrence's type is recorded (MiMo M-3); row.
  - **`keepGroup`** compares the gid first and calls `fchown` only when it differs; the `EPERM` text says the group
    couldn't be set (MiMo M-4, GLM 3); rows `GroupAlreadyRight`, `SetGidModeKept` (GLM 7).
  - **Two vault-write texts**, staging and commit, with the writer's own `TswapException` text passed through first
    (MiMo M-5, GLM 10).
  - **GLM minors adopted:** the key zeroed after staging (1); the agent told to run `check --plaintext --json` (2); the
    re-read buffer zeroed (4); `OperationCanceledException` caught after the commit (5); copies not composed, stated as a
    residual, and copies equal to their source skipped (8); the set-aside item's `name` (9); one edit per line (11);
    citations and doc comments (12); the `values.schema.json` note in manual check 1.
- 2026-12-07, review round 4 (GLM: 1 Critical, 2 Important, 11 Minor; MiMo: 1 Important, 1 Minor). Controller rulings:
  - **Windows replace** (GLM C-1): verified in the .NET source that `File.Replace` passes flags 0, and in Win32's
    `ReplaceFileW` table that 1176 without a backup and 1177 leave the target missing (the codes are 1175-1177, not
    1176-1178). New `ReplaceUserFile`: always a backup name on Windows; the temporary file deleted only when the target is
    confirmed present and no backup exists; four outcomes with texts naming every copy; Unix rows for the same rule on
    `rename`. `WriteAtomic` is left untouched (its other callers' tests stay green); its defect is the controller's to file.
  - **`OperationCanceledException`** (MiMo F1, GLM I-2): caught per file except OCE, which stops the loop and reaches the
    after-commit catch; OCE inside `Commit()` is exit 1, `VaultWriteFailed`; rows.
  - **B6 first** (GLM I-1): implemented after B6 (frozen at 9786b3e) merges; main merged first; vault names through
    `RedactName`.
  - **GLM minors:** a raw hit on a token with an item (M-1); `type-conflict` on first run and rerun (M-2); the rewritten
    bytes zeroed (M-3); the re-read capped (M-4); the mode read back, set-id loss is `write-failed` (M-5); dedupe by
    file identity (M-6); `GroupAlreadyRight` through the seam (M-7); the writer disposed before the file writes (M-8);
    the docs on `check --plaintext` after `PartialLine` (M-9); the design's rewrite step 5 updated in Task 9 (M-10);
    macOS `fstat` layout (M-11). MiMo F2: `TooLongSentence`.
- 2026-12-07, review round 5, final (GLM: 1 Critical, 2 Important, 11 Minor; MiMo: 2 Important, 9 Minor). Frozen.
  - **The vault's lines held** (GLM C-1): B6's D8a applied as built, held through the vault write; row `HeldVaultLines`.
  - **`--json` outcomes** (GLM I-1, MiMo M-7): notes with codes and copy paths.
  - **A temporary that can't be deleted** (GLM I-2, MiMo M-3): `TemporaryLeft`, reported, nothing else deleted.
  - **Crash leftovers** (MiMo I-1): the crash-temporary line and the docs say it may hold plaintext.
  - **System names through `RedactName`** (MiMo I-2): the group name; the print-site list is frozen requirement 1.
  - **Minors adopted:** D11's file lines (GLM M-1, MiMo M-1); a three-state probe (GLM M-2, MiMo M-4); `Replaced` after a
    successful rename (GLM M-3, MiMo M-2); D10.5's caller-side failure (GLM M-4, MiMo M-5); an owner-only Windows
    temporary (GLM M-5, MiMo M-6); `FileId` with equal paths (GLM M-7); name length stated (GLM M-8); zeroing in a
    `finally` (GLM M-9, MiMo M-9); texts (GLM M-10); a finished replace reported as such (GLM M-11); the
    `consumers-skipped` holes (MiMo M-8). **Rejected:** GLM M-6's bounded retry (it needs a sleep); the docs note it.
- 2026-12-07: owner sanction of the round-5 test changes recorded under "Existing tests"; the freeze stands.
