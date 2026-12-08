# Brief B4b: `tswap extract` stores JSON secrets and rewrites them as markers (#171)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.4 (GitHub milestone "0.4"), which ships B3 and B4 together. The second half of the design's B4
(`docs/design/2026-12-171-bootstrap-design.md`, the Briefs table: "JSON planning and rewrite, operator-attached settings
included | B3 | after B3"), split on 2026-12-07 (controller): **B4a** (`docs/briefs/b4a-json-fill.md`) is the JSON fill
engine; **B4b**, this brief, is extract on JSON.

**Base: `origin/main` at 25792a4**, where B3a (PR #530, `docs/briefs/b3-extract-yaml.md`) and B4a (PR #529,
`docs/briefs/b4a-json-fill.md`) have merged, B6 before them. Every citation of code is at 25792a4 and was checked there
on 2026-12-08; decisions of B3a, B4a and B6 are cited by their briefs (`B3a D7`, `B4a D3`, `B6 D6`), and where a brief
and its code differ, "What B4b consumes" names what was built. If `origin/main` has moved on when you start, merge it
first; a citation that no longer holds is then the merged code's, said in the task's commit message, and a difference
in an interface listed under "What B4b consumes" is a stop and report.

Read first, in this order:

- AGENTS.md and CLAUDE.md;
- the design: "Inputs", "Parsing" (the JSON paragraph), "The marker vocabulary" (the JSON marker), "`plain-type`", the
  refusal table's JSON rows, "The rewrite", "Tests" ("The same invariant for JSON (B4)") and the Briefs table;
- issue #518 (amended 2026-12-07: "strict JSON" is one JSON text as `JsonScalarReader` reads it, JSONC allowed);
- **B3a's brief** (`docs/briefs/b3-extract-yaml.md`), all of it: B4b adds JSON beside every B3a interface and restates
  none of B3a's rules;
- **B4a's brief** (`docs/briefs/b4a-json-fill.md`), all of it (the fill, its texts, `Utf8Offsets`);
- B6's brief (`docs/briefs/b6-check-plaintext.md`), D2, D3 and D6 (JSON decoding, offsets, undecodable strings) and D11
  (`RedactName`);
- the code: `TswapCore/Extract/JsonScalarReader.cs` (all of it), `TswapCore/Extract/ExtractInputs.cs` (`InputEntry`
  `:60-78`, `ReadFile` `:314-387`, `ConfigExtensions` `:470-474`, `FormatOf` `:488-493`), `TswapCore/Extract/Detection.cs`
  (`Outcome` `:167-189`), `TswapCore/Extract/Exclusions.cs` (`JsonMarker` `:29-30`, `:57-59`), `TswapCore/Markers/YamlTypes.cs`,
  `TswapCore/Markers/MarkerSyntax.cs` (`Format`); B3a's `TswapCore/Extract/ExtractPlan.cs`, `ElsewhereScan.cs`,
  `ExtractFields.cs`, `ExtractScan.cs` (`Run`), `TswapCli/Commands/ExtractCommand.cs` (`LineOf`), `TswapCli/ExtractWrite.cs`,
  `TswapCli/ExtractReportTemplates.cs` and `TswapCore/Markers/MarkerFill.cs` (`FillInserted`, `MarkerStyleException`);
  B4a's `TswapCore/Markers/JsonMarkerFill.cs` and `TswapCore/Utf8Offsets.cs`;
- the tests: `TswapTests/Markers/Legacy033MarkerTests.cs` (`Classify` `:70`), `TswapTests/Extract/JsonScalarReaderTests.cs`,
  `TswapTests/Extract/DetectionTests.cs:300-330`; B3a's `TswapTests/Extract/ExtractPlanTests.cs`, `ElsewhereTests.cs`,
  `ExtractRealRunTests.cs`, `ExtractRealRunInvariantTests.cs` and `StderrTemplatesTests.cs`; B4a's
  `TswapTests/Markers/JsonMarkerFillTests.cs` and `JsonMarkerCommandTests.cs`.

The standard rules hold:

- one commit per task, in the order given; **test first, every task**: write the task's tests, run them and quote the
  failures in your notes, then write the code. A test that pins behaviour that already holds passes as soon as it is
  written; its break-it-once mutation is then the evidence;
- a break-it-once check per key test: name in the commit message which line you changed and which test failed;
- `./runtests.sh --unit` after each task, the full `./runtests.sh` at the end;
- no hardware suites, `ykman`, `sudo`, real YubiKeys, FIDO2 keys, TPMs or Secure Enclaves, and never `~/.config/tswap`;
  test vaults only (`TSWAP_TEST_KEY`, `RecordVaultTestSupport.InitRecordVault`);
- commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` and name their paths
  (`git commit -F msg -- <paths>`); no push, merge (beyond the merge of `origin/main` above) or rebase;
- stop and report when the brief can't be built as written;
- **no existing test's assertion changes** except those named in "Existing tests"; any other is a stop and report;
- no message, report line, `--json` field, exception text, test failure text or log holds a value from a scanned file or
  the vault, or any form of one, beyond the design's disclosures; whole-text comparisons use
  `Assert.True(equal, "<case name>")`, never an assertion that prints both texts;
- tests use a fixed clock (`FleetMachine.Clock`) and no sleeps;
- **escapes are written byte-exactly** (brief-writer rule, 2026-12-07): test sources that must hold a backslash escape,
  a BOM or any non-ASCII character are written with a script or C# escapes, never through an editor tool that may turn
  `\u0040` into `@`; before each commit run `git diff --cached -U0 | grep -nP '[^\x00-\x7F]'` and justify every hit in
  the commit message.

**Fixture notation.** In this brief a fixture is shown as the file's text. `\n` and `\r` are the bytes 0A and 0D.
`<BOM>` is the bytes EF BB BF. A `\uXXXX`, `\/` or `\"` **inside a JSON string** is what the file holds: the backslash
and the letters (C#: a verbatim or raw string literal, or `\\u0040` in a regular one), never the decoded character. A
character written `U+XXXX` outside a JSON string is that character, UTF-8 encoded. `GHP` stands for
`ghp_` followed by 36 of `A`-`Z0-9` (a V hit), `HL` for the value `hunter2-long-value` (18 characters).

## What is wrong (evidence)

After T73, T72b, B3a and B4a, a JSON file can be scanned and its markers filled, but extract stores none of its values
and changes nothing in it:

- **A real run refuses JSON.** B3a D1.8: `ExtractScan.Run` throws `ExtractScan.JsonNotInThisVersion(count)`
  (`ExtractScan.cs:150-152`) when a real run has read any JSON input (`:181-183`). Behind it, everything is YAML only:
  `ExtractPlan.IsCandidate` takes YAML items (`ExtractPlan.cs:72-74`) and `Build` plans over `YamlText` (`:88`), with
  YAML markers (`MarkerOf`, `:63-69`) and a YAML verification (`Verify`, `:178-297`); `ElsewhereScan.Run` scans YAML
  entries only (`ElsewhereScan.cs:32`); `ExtractFields.IsPlain` knows YAML plain scalars only (`ExtractFields.cs:79-81`).
- **The JSON text isn't kept.** `ExtractInputs.ReadFile` decodes every file strictly (`ExtractInputs.cs:361`) but keeps
  the text only for YAML (`InputEntry.YamlText`, `:367-371`); a JSON file's bytes go to the reader and are zeroed
  (`:372-381`) and its decoded text is dropped, so nothing can plan a rewrite of one.
- **JSON offsets are bytes.** `JsonScalarReader` gives `Start`/`End` as byte offsets of the input, BOM included
  (`ScannedModel.cs:76-77`, `JsonScalarReader.cs:28`, `:198`, `:222`), while B3a's plan edits text by character offset
  (B4a's `Utf8Offsets` maps them).
  For a value token, `[TokenStartIndex, BytesConsumed)` is exactly the token, quotes included (checked on .NET 11 with
  `{"k" : "v" , "n": 12 ,"a":[1, "x" ,],}`: `String start=7 consumed=10`, `Number start=18 consumed=20`).
- **A real run's report counts lines in the YAML text.** `ExtractCommand.LineOf` (`ExtractCommand.cs:391-404`) counts
  the line breaks of `file.Entry.YamlText ?? ""` up to each edit's `Start` (`Breaks`, `:407-416`). For a JSON rewrite
  that string is empty and the count indexes past its end, so with D1.8 gone alone a JSON real run would stop in T72b's
  internal error (exit 1, nothing written).


A user whose secrets sit in `appsettings.json` or a JSON values file still has no safe path in.

## What B4b consumes (B3a and B4a as built at 25792a4)

From B3a: `IExtractVault` (`Matcher`, `Index`, `Find`, `WriteStamp`), `ExtractRequest.Vault`/`RealRun` (B3a D2); dedupe
and names (D3); F and redaction by stored values (D4); `k8s-data` decoding (D5); fields, `ExtractFields.Plan`, `Carries`
and `IsPlain` (`ExtractFields.cs:74-81`), including the `plain` occurrence's `plain-type` and the caps (D6);
`ExtractPlan.Build(items, records, vault)` (`ExtractPlan.cs:81`), `IsCandidate`, `MarkerOf`, `PlannedRecord`,
`PlannedEdit(Start, End, MarkerStart, Marker)` with `Removed` and `BreaksRemoved`, `PlannedRewrite` (with `Items`),
`ExtractPlan.PlannedLookup`, the whole-first bounded trial, `ExtractPlan.TooLongSentence` and `ExtractItem.TooLong` (D7);
`MarkerFill.FillInserted(content, markerStarts, lookup)` (`internal`, `MarkerFill.cs:88-89`) and `MarkerStyleException`
(`public sealed`, `MarkerFill.cs:426`); `ElsewhereScan.Run(items, entries, files, vault, planned, redaction)`
(`ElsewhereScan.cs:26-27`) with B6's `SecretMatcher.Matches` and `ValueShapes.Copies` (D8); verification,
`ExtractPlan.VerifyFailed`/`VerifyFailedText`, the vault write (`ExtractWrite.WriteVault`) and `IExtractVaultWriter`
(D9); `InputEntry.Digest` (a `ReadDigest`, `ExtractInputs.cs:69`), `ExtractInputs.Reread`, `ExtractWrite.WriteFiles` and
`DirectoryOwnerMatcher.ReplaceUserFile` with its outcomes (D10); the report, `ExtractCommand.LineOf` and the held vault
lines (D1, D11); exit codes (D12); the agent rule's text (D13). The test seams B4b's rows use are B3a's:
`ExtractPlan.FillForTests`, `EditsForTests`, `RewrittenForTests` and `LookupForTests` (`ExtractPlan.cs:47-57`; one seam
each, for both formats), `ExtractCommand.ResultObserverForTests`, `ExtractInputs.BufferObserverForTests`,
`ExtractWrite.BeforeRereadForTests`, `WriteObserverForTests` and `WriterForTests`, and
`DirectoryOwnerMatcher.ReplaceCallsForTests`. Each is format-agnostic except where this brief says.

From B4a: `JsonMarkerFill` (`internal static`), its `Fill(content, db, warnings, fileName)` and its internal core
`Run(string content, ISecretLookup db, TextWriter warnings, string fileName, IReadOnlySet<int>? only)`
(`JsonMarkerFill.cs:53-165`), which with `only` set judges only the listed tokens and throws
`InvalidOperationException` for an offset that isn't a string token holding marker text (`:220-232`);
`JsonFillStyleException` (`internal sealed`, a `TswapException`, `:545`), thrown for the plain refusal, the string
refusal and the structure refusal only (`PlainRefusal`, `StringRefusal`, `:28-34`, and step 5, `:142-150`); the refusal
texts B4a D3 names (J1-J5, JW, JK, JM; in the code `JK` and `JM` are private helpers, `:22-26`, the rest inline); and
`Utf8Offsets.ToChars(string text, IReadOnlyList<int> sortedByteOffsets) -> int[]` (`internal`,
`TswapCore/Utf8Offsets.cs:16`; B4a D2).

## Design decisions

Decisions the design left open, or that tighten it toward fail-closed, are marked **(B4b)**.

### D1. Which files

- **extract reads and rewrites `.json` and `.jsonc`**, ignoring case, and nothing else of the JSON family (design,
  "Inputs"; `ExtractInputs.FormatOf`, `:488-493`, unchanged). `.json5`, `.jsonl`, `.ndjson` and `.json-seq` stay
  config-like files, not read, exit 2 (`ConfigExtensions`, `:470-474`, unchanged): JSON5 isn't what `Utf8JsonReader` reads, and a file of
  several JSON texts is one parse error for it (`{"a":1} {"b":2}` throws, checked on .NET 11). A `.json` file that holds
  JSON Lines is `parse-error`, not read, exit 2, as today.
- **The fill** takes the whole JSON family by name (B4a D1); B4b doesn't change that.
- **Comments and trailing commas** in a `.json` or a `.jsonc` file are kept byte for byte by the rewrite: only token
  spans change (D3). extract adds none, so a file is no less strict JSON than before.

### D2. The JSON marker extract writes

- **Which tokens convert.** A converted value item whose scalar is a JSON `String` gets the marker words `["json"]`; a
  JSON `Number` gets `["json", "plain"]` (design: "a JSON string; a JSON number | converted, `json`; `json:plain`").
  `ExtractPlan.MarkerOf` (`ExtractPlan.cs:63-69`) picks a YAML item's words by `Style`; a JSON item's `Style` is null
  (`ScannedModel.cs:14-19`), so it picks a JSON item's words by `JsonType` instead.
  `True`, `False` and `Null` are value exclusions and never items (`Exclusions.cs:47`). A property name is never
  converted (a key item, design "Key scalars").
- **The tail** is `MarkerSyntax.Format(name, suffix, words)` with B3a D7's suffix rule (`previous` for a `Previous`
  reuse), so the four forms are `NAME:json`, `NAME:json:plain`, `NAME:previous:json` and `NAME:previous:json:plain`.
- **The edit.** The scalar's span, the whole token (quotes and escapes of a string included), becomes the placeholder
  `"# tswap: <tail>"`: one space after the colon, no other text. Nothing is inserted anywhere else, so a minified line
  holding many converted values stays one line. A name is `[a-zA-Z0-9_-]` (`Validation.cs:131`; a new name is lower case, B3a D3, a reused one
  is the vault's), so the tail is ASCII and the placeholder needs no JSON escaping. **(B4b)** The plan checks every
  placeholder it builds with `internal static bool ExtractPlan.IsJsonPlaceholder(string placeholder)`: true only when
  the text is `"# tswap: ` (opening quote included), then one or more characters of `[:A-Za-z0-9_-]`, then `"`; a
  placeholder it refuses makes the file `VerifyFailed`. It is defence in depth: (b) and (c) refuse the same texts
  through the JSON parse and the fill, so the plan row `PlaceholderAscii` pins `VerifyFailed` jointly, and the direct
  `IsJsonPlaceholder_*` rows (Task 1) carry the check's own break-it-once.
- **Where.** Any value position: an object member, an array element (its key path ends in `[n]`, and K judges the last
  named key, `KeyWords.LastKey`, `KeyWords.cs:74-83`), or the document root. JSON has no position, flow or block refusal
  (`Detection.Outcome`'s YAML rows, `Detection.cs:179-188`, don't match `ScalarPosition.Json`).
- `PlannedEdit.MarkerStart` for JSON is the character offset of the placeholder's opening quote in the rewritten text
  **(B4b)**; it is what `JsonMarkerFill.FillInserted` takes (a YAML edit's `MarkerStart` is its comment's `#`,
  `ExtractPlan.cs:143`).
- **What older versions do with it** (design table "Colon-joined words"): every form carries `json`, which v0.3.3's
  `apply` refuses as `Unknown marker`. B4a D5 pins the four forms; Task 4 runs the frozen copy over every file it
  writes (I8).

### D3. Bytes, characters and the kept text

- **`InputEntry` gains `public string? JsonText { get; init; }`** **(B4b)**: the strictly decoded text of a JSON file
  that was read. `ReadFile` already decodes every file strictly before its reader (`text`, `ExtractInputs.cs:361`);
  the JSON branch (`:372-381`) keeps that same string on the entry it returns for a completed read, with no second
  decode (the string is a parser-side string, never zeroed, like `YamlText`; the byte arrays are still zeroed as today).
  `YamlText` stays null for JSON, so its YAML-only readers (`ScalarContext`, `ExtractScan.cs:353`; `SettingShapes.cs:293`)
  are unchanged. `ToString` is unchanged. The text keeps a leading U+FEFF: `UTF8Encoding.GetString` drops no preamble,
  so `Encoding.UTF8.GetBytes(JsonText)` gives back exactly the bytes read.
- Byte offsets become character offsets through B4a's `TswapCore/Utf8Offsets.ToChars` (B4a D2).
- Every JSON scalar and comment span B4b uses (the plan, verification, `elsewhere`) is converted once per file through
  `ToChars`. **Lines** stay the reader's (`ScannedScalar.Line`, LF only, `JsonScalarReader.cs:37-41`), as T72b reports
  JSON items today: a CR-only JSON file reports every item at line 1 (stated residual, unchanged). A JSON edit never
  adds or removes a line break (a JSON string or number token holds no raw CR or LF, so `PlannedEdit.BreaksRemoved` is
  0), so a real run's line numbers equal the dry run's. **`ExtractCommand.LineOf`** (`ExtractCommand.cs:391-404`)
  returns `line` unchanged at once for a JSON entry (`file.Entry.Format is InputFormat.Json`; the shift is always 0),
  before it reads `YamlText ?? ""`, so it never counts breaks in a text the edits don't index.

### D4. `JsonMarkerFill.FillInserted`

B4b adds, in `TswapCore/Markers/JsonMarkerFill.cs`, B3a D7's restricted fill for JSON:

```csharp
/// <summary>Brief B4b: Fill restricted to the marker tokens whose opening quote is at a character offset in markerStarts
/// (B3a D7's FillInserted for JSON). Style refusals throw MarkerStyleException.</summary>
internal static string FillInserted(string content, IReadOnlySet<int> markerStarts, ISecretLookup lookup);
```

`internal`, as `JsonMarkerFill` and `MarkerFill.FillInserted` are. It calls B4a's `Run(content, lookup, TextWriter.Null,
"<extract plan>.json", markerStarts)` and returns its content. A `JsonFillStyleException` is caught and rethrown as
`new MarkerStyleException(ex.Message)`, the same text: `MarkerStyleException` is `public sealed` (`MarkerFill.cs:426`),
so making `JsonFillStyleException` a subclass of it isn't open, and B4a's tests, which expect
`JsonFillStyleException` from `Fill`, stay unchanged. Every other exception passes through (B4a's `Run` throws
`InvalidOperationException` for a listed offset that isn't a marker string token, a plain `Exception` for a name the
lookup doesn't hold), so B3a D7's trial reads it as a planning bug. What the fill writes (the value in the relaxed
encoder's spelling, never the original escapes) is B4a D3's rule.

`ExtractPlan`'s one fill call (`Fill`, `ExtractPlan.cs:152-153`) chooses by the file's format: the `FillForTests` seam
when set (as now, for both formats), else `MarkerFill.FillInserted` for YAML and `JsonMarkerFill.FillInserted` for
JSON.

### D5. Numbers and `plain-type`

- A JSON number's stored value is its **token text** exactly (`1.50`, `1E5`, `-0` stay as written); it is a `plain`
  occurrence for B3a D6, with `plain-type` = `YamlTypes.PlainTypeOf(text)` **(B4b: B3a D6 recognises a JSON `Number` as
  `plain`)**: `ExtractFields.IsPlain` (`ExtractFields.cs:79-81`), today a converted YAML `Plain` value, also takes a
  converted JSON value whose `JsonType` is `Number`.
- Every JSON number resolves to `int` or `float` under YAML 1.2 (its grammar is inside 1.2's int and float patterns,
  `YamlTypes.cs:23-24`) and to `int`, `float` or `str` under 1.1, so it is always recordable: B3a D6's "not recordable"
  case doesn't arise. Pinned pairs: `1234` `int/int`, `-5` `int/int`, `-0` `int/int`, `0` `int/int`, `1.5`
  `float/float`, `0.0` `float/float`, `1.0e+5` `float/float`, `1e5` `float/str`, `1E+5` `float/str`, `0.5e5` `float/str`,
  `1E400` `float/str`.
- **The same text in YAML and JSON is one secret** (B3a D3, ordinal): `pin: 1234` and `{"pin": 1234}` reuse one name with
  `int/int`; `{"pin": "1234"}` (a string) reuses it too, with no `plain-type` edit.
- `type-conflict` (B3a D6) applies to JSON numbers as written.
- The fill's side (`:json:plain` written raw, the pinned type pairs, the YAML `:plain` consequence) is B4a D4.

### D6. The plan, trial and verification for JSON (B3a D7, D9)

`ExtractPlan.Build` handles a read JSON file with at least one converted item beside the YAML branch, over `JsonText`:
`IsCandidate` (`ExtractPlan.cs:72-74`) takes a converted JSON value item too, so the candidates, the report's
`byScalar` map (`ExtractScan.cs:292`) and `PlannedRewrite.Items` include JSON items; candidates are still ordered by
`Scalar.Start` (byte order is character order).

- **Edits:** D2's placeholder over each converted item's character span (D3); `Removed` is the span's text. B3a's
  `Rewrite` (`:132-150`) inserts YAML's `""` and gap; the JSON branch has its own rewrite, with `MarkerStart` as D2 says.
- **The trial** is B3a D7's, unchanged in shape (`Build`'s steps 1-4, `:92-116`: the size bound with `TooLongSentence`
  and `ExtractItem.TooLong` when the rewrite is longer than `MarkerFill.MaxLength`, then the whole fill, then each
  candidate alone, then once more without the culprits, `VerifyFailed` for anything but `MarkerStyleException`), with
  `JsonMarkerFill.FillInserted` (D4) and B3a's `PlannedLookup`. The seams `EditsForTests`, `RewrittenForTests` and
  `LookupForTests` apply to the JSON branch at the same points as to YAML's (`:119-121`).
- **Verification** (design, "The rewrite" 3; B3a D9 for JSON). B3a's `Verify` (`:178-189`) is YAML's: its (a) looks for
  YAML's inserted text at `MarkerStart - 4` (`:199`), its (b) and (c) read with `YamlScalarReader`. The JSON branch
  calls a JSON verification beside it, false on any exception as B3a's is:
  - **(a) by bytes** (design: "JSON by bytes"), **one check**: undo every edit (each placeholder, found at its
    `MarkerStart`, replaced by the edit's `Removed`; a placeholder not at its `MarkerStart` fails (a)), encode the
    undone text with `Encoding.UTF8.GetBytes`, and compare that array's length and SHA-256 with `InputEntry.Digest` (a
    `ReadDigest`, B3a D10.1; `ReadDigest.SameAs`). There is no separate character comparison with `JsonText`: the digest
    catches a lost BOM, CR or any other byte, so the bytes outside the edited spans are the bytes read, BOM, CRLF,
    comments, trailing commas and white space included. The array is zeroed in a `finally`
    (`CryptographicOperations.ZeroMemory`), as `WriteOne` and B4a's `JsonMarkerFill.Read` zero theirs;
  - **(b)** `JsonScalarReader` reads the rewritten bytes; its scalars pair one to one, in order, with the original's,
    with equal `Document`, `Path` (compared by `Segments()` pairwise, as `JsonMarkerFill.cs:343` and B3a's `SameSegments`,
    `ExtractPlan.cs:276-278`, do: `KeyPath` has reference identity), `IsKey` and `DuplicateKey`; every unconverted scalar has the same `JsonType` and
    `Value`; every converted one is a `String` whose `Value` is `# tswap: ` plus its tail; the comments pair one to one
    with equal `Text`;
  - **(c)** `JsonMarkerFill.FillInserted` over the rewritten text, with the planned lookup, gives a text whose scalars,
    read again, equal the original's in `JsonType` and `Value` (for a number, the token text).

  Every byte array (b) and (c) read or encode goes through one zeroing helper, as (a)'s does and as B4a's `Read` does
  (`JsonMarkerFill.cs:170-181`).

  Any failure is `VerifyFailed` (B3a D9), exit 1, nothing written.
- **Markers already in the file** are left as they are, valid or malformed (B3a's rule, design "The rewrite" 3(c)).
  `Exclusions.JsonMarker` (`:29-30`) keeps silencing a whole-string marker with `json`, so a rerun converts nothing twice.
  **(B4b)** A JSON file holding marker-shaped text that is no marker (`"note": "see # tswap: docs"`, a JSONC comment
  `// # tswap: old`) is still converted: the design's `marker-text` row is a YAML line rule ("Both are YAML line rules:
  the JSON engine works on string tokens"). B4a's full `Fill` of the result then refuses with JM until that text is edited,
  as a YAML file with a malformed earlier marker is refused after B3a converts beside it (B3a `MalformedExistingMarker`).
  Stated, and said in the docs.
- **A wordless JSON marker under a K key** (`{"password": "# tswap: db"}`) is converted, as T72b pins
  (`DetectionTests.cs:325`): its text is stored as the value and a `json` marker replaces it, so the program gets the
  same text as before the run (an older fill skips it as "already populated", design table). Unchanged by B4b.

### D7. `elsewhere` in JSON, and strings that can't be decoded (B3a D8)

- `ElsewhereScan` scans a read JSON file as B3a D8 scans YAML: the raw `JsonText`; every decoded scalar with a non-null
  `Value` (keys and values); every comment's `Text`; each of those in T72b D7's decoded copies; each decoded value
  holding white space once more without it. Token spans are D3's character spans. A raw hit maps to a token by B3a
  D8's rules (the token holding its first character; else the first token after it; else the last token; a file with no
  token at line 1, key path `(root)`). **(B4b)** B3a's skip of a marker's own span becomes, in JSON, the skip of every
  string token that is a whole marker **with the `json` word** (`Exclusions.JsonMarker` with `json`, the value
  exclusion that already silences it), so such a marker whose name spells a value is no `elsewhere` item. The skip is
  deliberately narrower than YAML's: a wordless whole marker (`"a": "# tswap: NAME"`, not under a K key) and a
  marker-shaped JSONC comment are not skipped, so a name there that spells a stored or planned value gives an
  `elsewhere` item (exit 3, the secret named, no value printed). That is the fail-safe direction; widening the skip
  would be a loosening, which is the owner's decision. Skips, one item per span, naming and exit 3 are B3a's.
  The handled spans (`ElsewhereScan.cs:43-48`) are the items' `Scalar` spans, which for JSON are bytes: they are
  converted with the tokens', once per file.
- So an escaped spelling elsewhere (`"note": "hunter2\u002dlong-value"` beside `"password": "HL"`, `\/` in a URL) is
  found through the decoded scalar.
- **Undecodable strings** **(B4b, fail-closed; B6 D6's reason)**: a string scalar (key or value) whose `Value` is null
  (an unpaired surrogate escape, `JsonScalarReader.TryGetString`, `:241-251`) can't be read by the decoded scan or F, so
  a stored value spelled with escapes inside it (`"\u0068unter2-long-value\ud800"`) would pass unseen. When such a
  scalar has no item after judgement and the `elsewhere` scan (a K hit already makes it `not-storable`, T72b; a raw
  `elsewhere` hit gives it an `elsewhere` item), it gets a **suspicious** item (`?`, exit 2, T72b's suspicious line and
  `--json` `action: suspicious`), at the token's line and key path (a key: `[key]`, T72b's undecodable-key redaction).
  The item is added in `ElsewhereScan.Run`'s JSON branch after its `elsewhere` items, as an `ExtractItem` whose
  `Judgement` is `new Judgement(RuleHits.None, TableRow.None, TableCell.Suspicious, ItemAction.Suspicious, null, false)`
  (the constructor's order as `ElsewhereScan.Judgement()` uses it, `ElsewhereScan.cs:157-158`), `Value` null and
  `Scalar` the token's scalar; its other fields (line, column, key path with `[key]` for a key, document, duplicate) are
  built as `ElsewhereScan.Item` builds a token's item.
  This changes a dry run's outcome for such a file from exit 0 to 2; no existing test has one (`grep -n 'ud800\|uD800'`
  in `TswapTests/Extract/` finds them only under K keys or at reader or detection level: `DetectionTests.cs:362`, `:450`,
  `ExtractCommandTests.cs:187`, `ExtractInvariantTests.cs:298`, `JsonScalarReaderTests.cs:126`; and `ExtractVaultTests.cs:59-60`,
  `NoValue`'s self-check).

### D8. Encoding, size and the remaining shapes

- **UTF-8 BOM:** kept (D3); B4a's fill reads past it (`JsonScalarReader.cs:28`). **UTF-16 and UTF-32** files fail strict
  UTF-8 decoding and are `not-utf8`, not read, exit 2 (`ExtractInputs.cs:358-366`, unchanged). `apply` and `run` decode
  them with `File.ReadAllText` and fill the text; `run` writes its copy as UTF-8 without a BOM, as it does for YAML (T73
  D4; the BOM drop is #527, out of scope here).
- **CRLF** sits only outside tokens and is untouched.
- **Size:** inputs over 4 MiB are not read (unchanged); a rewrite over `MarkerFill.MaxLength` characters leaves every
  candidate of that file `style-not-exact` with `TooLongSentence` (B3a D7.1); B4a's fill refuses content over the same cap
  (B4a D3, step 0).
- **Duplicate keys:** each value is judged and converted under its own name (design, "Parsing"; T72b), so the file
  means the same whichever duplicate its reader takes. Verification pairs scalars by order.
- **Kubernetes Secrets written as JSON** (`{"kind": "Secret", "data": {...}}`) are judged by T72b's
  `SecretDocuments` (`Detection.cs:273-275`), so `k8s-data` and B3a D5's decoding apply unchanged.

### D9. The real run on JSON, and what stays

- B3a D1.8 is removed, all of it in three places: `ExtractScan.JsonNotInThisVersion(int count)`
  (`TswapCore/Extract/ExtractScan.cs:150-152`), its step in `ExtractScan.Run` (`:181-183`), and its entry in
  `ReportTemplates.ExceptionLines` (`BuildExceptions`, `TswapCli/ExtractReportTemplates.cs:312`). `ExtractCommand` holds
  no part of it. A real run plans, verifies, stores and writes JSON files exactly as B3a does YAML files (D9-D12 there):
  `ExtractWrite.WriteFiles` re-reads the file against `InputEntry.Digest` and passes the rewritten text's UTF-8 bytes,
  BOM kept, to `DirectoryOwnerMatcher.ReplaceUserFile` (`WriteOne`, `ExtractWrite.cs:205-233`), with `LineOf` returning at
  once for JSON (D3).
- **B3a D1.6 stays** (a real run with applied `attach_settings` entries refuses: `ExtractScan.AttachNotInThisVersion`,
  `ExtractScan.cs:146-148`, its check `:163-165`) until B3b lifts it.
- **Attach for JSON is B3b's** **(B4b)**. The design's B4 row includes operator-attached settings in JSON; B3a's split
  table puts B4 after B3b; the controller builds B4b after B3a and B4a (2026-12-07). Attaching works on items and
  their key paths, never on the file text (an attached value stays in place), so it is format-agnostic. B4b adds nothing for it; **whichever of
  B3b and B4b merges second** adds the JSON rows (controller, 2026-12-07): an `attach_settings` entry at a JSON location (`<real path>/app.json#auth.token_url@1`)
  attaches past every check, and gives `value-changed` for another value.
- **The report:** no new `--json` member; the `--json` report's members (`ExtractReport`, `ExtractItemJson`,
  `TswapCli/CliJson.cs:61-88`) are format-agnostic. JSON string items already have T72b's advice in JSON form
  (`ReportTemplates.EditJson`, `TswapCli/ExtractReportTemplates.cs:106`, chosen by format at `ExtractCommand.cs:575`;
  the key quoted as a JSON string by `ExtractScan.Advice`, `ExtractScan.cs:489-509`). Two advices are wrong for JSON
  once a real run can convert it, and B4b fixes both, fail-closed:
  - **A JSON number left in place gets `MoveOut`** **(B4b)**. `EditJson` tells the user to write `"# tswap: NAME:json"`,
    which fills a number back as a JSON string (`"5432"`) and changes the setting's type; B3a sends `type-conflict` and
    `style-not-exact` to `MoveOut` for the same reason. `ExtractScan.Advice` returns null (the move-it-out advice) when
    `r.Entry.Format is InputFormat.Json && r.Scalar?.JsonType is JsonTokenType.Number`, beside its other null cases. A
    JSON string item keeps `EditJson`.
  - **A JSON `k8s-data` item stored decoded gets a JSON-shaped advice** **(B4b)**. `K8sDecoded`
    (`ExtractReportTemplates.cs:101-102`), chosen without regard to format (`ExtractCommand.cs:578-580`), tells the user
    to move the key to `stringData:` and write `key: ""  # tswap: NAME` there, which is YAML. What it asks is right for
    JSON too: under `stringData` Kubernetes takes the plain text, and tswap stored the decoded text (B3a D5 decodes only
    base64 of text), so a JSON string marker there fills exactly that text, and a marker under `data` is never advised.
    B4b adds `ReportTemplates.K8sDecodedJson` = `Move this key to stringData and write a marker there by hand ("key":
    "# tswap: NAME:json"); tswap stored the decoded value.`, chosen for a JSON entry where `K8sDecoded` is chosen for
    YAML, and added to `BuildLines`' `k8s-data` advices (`:202-203`) so the template lists know it. It never says
    `:plain`: a decoded value is text. `K8sAsWritten` (keep the base64 under `data`, move it out by hand) has no marker
    and no type hazard; its `data:`/`stringData:` read as key names in a JSON file too, so it serves both formats unchanged.
- **The agent rule** (B3a D13, `TswapCore/Prompt.cs:164`): `stores the secrets in YAML files` becomes `stores the
  secrets in YAML and JSON files`. The rest of the rule already names `.json` and `.jsonc` among the files the agent may
  read after a real run that exits 0.

## Tasks

### Task 1: `FillInserted`, and the JSON plan, trial and verification in extract

Files: `TswapCore/Markers/JsonMarkerFill.cs` (`FillInserted`, D4), `TswapCore/Extract/ExtractInputs.cs` (`JsonText`, D3),
`TswapCore/Extract/ExtractPlan.cs` (`IsCandidate`, `MarkerOf`, the format choice in `Fill`, the JSON branch of `Build`
and its verification), `TswapCore/Extract/ExtractFields.cs` (`IsPlain`: a JSON `Number` is a `plain` occurrence, D5);
tests `TswapTests/Extract/ExtractJsonPlanTests.cs` (new).

Write the tests, run them and quote the failures, then write the code (D2-D6). The plan rows are dry runs on a
`ScanFixture` whose plan is read through `ExtractCommand.ResultObserverForTests`, as B3a's `ExtractPlanTests` are
(`ExtractPlanTests.cs:20-36`); the `FillInserted_*` rows call `JsonMarkerFill.FillInserted` directly, as B3a's
`TswapTests/Markers/FillInsertedTests.cs` calls `MarkerFill.FillInserted`. `N` is the planned name. Each seam a row sets
is reset in a `finally`, as B3a's rows do.

| Test | Original (file text) | Rewritten / outcome |
|---|---|---|
| `String` | `{"password": "hunter2"}` | `{"password": "# tswap: N:json"}` |
| `Number` | `{"pin": 1234}` | `{"pin": "# tswap: N:json:plain"}`; `plain-type` `int/int` |
| `Number_FloatStr` | `{"pin": 1e5}` | `:json:plain`, `float/str`, stored `1e5` |
| `Previous` | a `Previous` reuse of a string | `# tswap: N:previous:json` |
| `PreviousNumber` | a `Previous` reuse of a number | `# tswap: N:previous:json:plain` |
| `Escaped` | `{"password": "p\u0040ss-word"}` | the whole token replaced; stored value `p@ss-word` |
| `SurrogatePair` | `{"password": "\ud83d\ude00-x"}` | stored U+1F600 + `-x` |
| `NonAsciiBefore` | `{"n` U+00E9 `": 1, "e": "y` U+1F600 `", "password": "x"}` (distinct values: `x` inside `x` U+1F600 would be a whole token and give an `elsewhere` item) (2 bytes for 1 character, then 4 bytes for 2) | the right span replaced (byte and character offsets differ) |
| `Bom_CrLf` | `<BOM>{\r\n  "password": "x"\r\n}\r\n` | `<BOM>{\r\n  "password": "# tswap: N:json"\r\n}\r\n` as bytes |
| `Jsonc` | `// c\n{"password": "x", /* c */ "b": [1,],}\n` as `a.jsonc` | only the token changed |
| `Minified` | `{"a":{"password":"x","token":"y"},"list":["GHP"]}` | three placeholders, no byte added outside the spans, one line |
| `ArrayUnderK` | `{"password": ["a1", "b2"]}` | both entries converted, names with `0` and `1` |
| `DocumentRoot` | `"GHP"` | `"# tswap: N:json"` |
| `Duplicates` | `{"password": "a1", "password": "b2"}` | two names, both converted |
| `ExistingMarkerUntouched` | `{"a": "# tswap: old:json", "password": "x"}` | `a`'s bytes unchanged, `password` converted |
| `MalformedExistingMarker` | `{"a": "# tswap: old:json:bogus", "password": "x"}` | `password` converted, no internal error |
| `StrayMarkerText` | `{"note": "see # tswap: docs", "password": "x"}` | converted; `JsonMarkerFill.Fill` of the result refuses with JM (D6, stated) |
| `WordlessMarkerUnderK` | `{"password": "# tswap: db"}` | converted (T72b's pin); stored `# tswap: db` |
| `KeyItem` | `{"GHP": 1}` | `key`, span unchanged |
| `NotStorable` | `{"password": "\ud800"}` | `not-storable`, span unchanged, nothing stored |
| `TrialTooLong` | `a.jsonc`: a `/* c...c */` block comment as filler, then `{"password": "Zq9-long", "token": "Zq9-long-2"}`, the whole file exactly `MarkerFill.MaxLength` characters, built as B3a's `Trial_TooLong` builds its comment filler (`ExtractPlanTests.cs:193-207`); the markers are longer than the values they replace | both candidates `style-not-exact`, no rewrite, two records, `TooLongSentence` on stdout |
| `Trial_NonStyleException` | `ExtractPlan.FillForTests` throwing `Exception` | `VerifyFailed` |
| `Verify_A_Fails` | a CRLF file; `ExtractPlan.RewrittenForTests` drops the CR of the file's last line break, after every edit (so every placeholder stays at its `MarkerStart` and only (a)'s digest differs) | `VerifyFailed` |
| `Verify_B_Fails` | `ExtractPlan.RewrittenForTests` changes an untouched number token's text (`1` to `1.0`) | `VerifyFailed` (pins the outcome only: (a) fails first, so no break-it-once is claimed for (b) here; (b) is pinned jointly with (a) and (c)) |
| `Verify_C_Fails` | `ExtractPlan.LookupForTests` wraps the planned lookup to return another value | `VerifyFailed` |
| `PlaceholderAscii` | `ExtractPlan.EditsForTests` sets one edit's `Marker` to a name with `"` in it, and `RewrittenForTests` writes the same text into that placeholder | `VerifyFailed` (pinned jointly with (b) and (c): no break-it-once is claimed for the character check here) |
| `IsJsonPlaceholder_Refuses` (theory) | `ExtractPlan.IsJsonPlaceholder` on `"# tswap: a-b:json"` with one character of the name replaced by each of `"`, `.`, U+00E9, `\` and U+00A0 (C# escapes in the source) | false for each |
| `IsJsonPlaceholder_Accepts` | the four D2 forms, `"# tswap: N:json"`, `"# tswap: N:json:plain"`, `"# tswap: N:previous:json"`, `"# tswap: N:previous:json:plain"` | true for each |
| `YamlAndJsonSameValue` | `a.yaml` `pin: 1234` and `b.json` `{"pin": 1234}` | one record, `int/int`, two `consumers` lines |
| `YamlPlainJsonString` | `a.yaml` `pin: 1234` and `b.json` `{"pin": "1234"}` | one record; `b.json` converted with `:json` only |
| `TypeConflict_Json` | vault `pin-a` = `1234` with `str/str`; `{"pin": 1234}` | `type-conflict`, stored already, span unchanged |
| `FillInserted_OnlyItsMarkers` | `{"a": "# tswap: old:json:bogus", "n": "see # tswap: x", "p": "# tswap: pw:json"}`, `markerStarts` = `p`'s quote | `p` filled; the rest unchanged; no refusal |
| `FillInserted_StyleIsTyped` | `markerStarts` on a `pin:json:plain` whose value is `1_000`, `str/int` | `MarkerStyleException`, with B4a's plain refusal text (`JsonMarkerFill.PlainRefusal`, `:28-30`) |
| `FillInserted_OtherIsNotStyle` | a lookup whose `Contains` is false for the marker | the "not found" exception, not `MarkerStyleException` |
| `Kubernetes_Json` | `{"kind": "Secret", "data": {"k": "aHVudGVyMg=="}}` | `k8s-data`, decoded stored (B3a D5) |

Break-it-once: give a number the words `["json"]` only -> `Number` fails at verification (c) (a `String` reads back);
skip (a) -> `Verify_A_Fails` passes the plan; let `FillInserted` judge every token ->
`FillInserted_OnlyItsMarkers` refuses; drop `JsonText`'s BOM -> `Bom_CrLf` fails (the digest of (a)); let
`IsJsonPlaceholder` accept any character after the prefix -> `IsJsonPlaceholder_Refuses` fails.

Windows and macOS: all three; fixtures are byte arrays (`File.WriteAllBytes`) or C# strings with explicit line ends.

### Task 2: `elsewhere` in JSON, and undecodable strings

Files: `TswapCore/Extract/ElsewhereScan.cs` (the JSON branch, D7); tests `TswapTests/Extract/ElsewhereJsonTests.cs`
(new).

Write the tests, run them and quote the failures, then write the code (D7). Dry runs on a `ScanFixture`, as B3a's
`ElsewhereTests`; `HL` is stored or planned as the row says.

| Test | Input | Expected |
|---|---|---|
| `InLargerString` | `{"password": "HL", "cmd": "login HL now"}` | `elsewhere` on `cmd`, naming `password`'s secret |
| `EscapedSpelling` | `{"password": "HL", "note": "hunter2\u002dlong-value"}` | `elsewhere` on `note` (decoded scalar) |
| `SlashEscape` | `{"password": "a/b-long-value", "u": "https:\/\/x\/a\/b-long-value"}` | `elsewhere` on `u` |
| `InComment` | `{"password": "HL" // was HL\n}` as `.jsonc` | `elsewhere`, `(comment)`, line 1 |
| `InKey` | `{"password": "HL", "HL-x": 1}` | `elsewhere` on the key, shown `[key]` |
| `PercentInValue` | `{"password": "HL", "n": "hunter2%2Dlong-value"}` | `elsewhere` (the decoded copy) |
| `VaultValue` | vault holds `Zq9-storedvalue`; `{"n": "x Zq9-storedvalue y"}` | `elsewhere`, the vault's name |
| `Short_WholeTokenOnly` | `{"pin": 1234, "port": 81234, "n": "a 1234 b"}` (`81234` holds `1234`, not as a whole token, as B3a's row, `ElsewhereTests.cs:94`) | no item on `port`; one on `n` |
| `SkipsConverted` | `{"password": "HL"}` | no `elsewhere` on its own span |
| `MarkerSpanSkipped` | `{"password": "HL", "a": "# tswap: hunter2-long-value:json"}` (a marker whose name equals the planned value) | no item on `a` |
| `MarkerSpanSkipped_OnlyJsonWord` | `{"password": "HL", "a": "# tswap: hunter2-long-value",
 "b": 1 // # tswap: hunter2-long-value
}` as `.jsonc` (a wordless whole marker under a key with no K word, and a marker-shaped comment) | an `elsewhere` item on `a` and one on the comment, `(comment)`, each naming `password`'s secret; exit 3 (D7's narrower skip) |
| `Undecodable_NoHit` | `{"note": "\u0068unter2-long-value\ud800"}` with `HL` stored | suspicious item on `note`, exit 2 |
| `Undecodable_Key` | `{"\ud800x": 1}` | suspicious item, key path `[key]`, exit 2 |
| `Undecodable_UnderK` | `{"password": "\ud800"}` | `not-storable` only (T72b), no second item |
| `Undecodable_RawHit` | `{"password": "HL", "n": "HL\ud800"}` | `elsewhere` on `n` (raw hit), no suspicious item |
| `CrossTokenHit` | the vault holds `abcdefgh": "ijklmnop` (ingested, over 8 characters, so it matches anywhere); `{"abcdefgh": "ijklmnop"}` | one item at the key's line and path (B3a's first-character rule) |
| `Exit3` | any `elsewhere` | exit 3 |

Break-it-once: skip the decoded JSON scalars -> `EscapedSpelling` fails (exit 0 over a stored value); drop the
undecodable rule -> `Undecodable_NoHit` exits 0.

Windows and macOS: all three.

### Task 3: the real run on JSON

Files: `TswapCore/Extract/ExtractScan.cs` (`JsonNotInThisVersion` and its step removed, D9),
`TswapCli/ExtractReportTemplates.cs` (its `ExceptionLines` entry removed), `TswapCli/Commands/ExtractCommand.cs`
(`LineOf` returns at once for JSON, D3; the `k8s-data` advice by format, D9), `ExtractScan.Advice` (null for a JSON
number, D9) and `ReportTemplates.K8sDecodedJson` (D9); tests `TswapTests/Extract/ExtractJsonRealRunTests.cs` (new) and
the changes under "Existing tests".

Write the tests, run them and quote the failures, then write the code (D9). Each row runs the real command on a
`FleetMachine` vault through B3a's fixture (`ScanFixture`, `ExtractCommandTests.cs:25`), resetting every seam it sets as
`ExtractRealRunTests.Dispose` does (`ExtractRealRunTests.cs:20-31`).

| Test | Setup | Expected |
|---|---|---|
| `Converts_AndFillsBack` | `config/app.json`: a K string, a V value, a C URL, a number under `pin`, a nested object, an array under `password`, an escaped string, a JSONC comment | exit 0; the file holds markers and none of the values (`Redaction.Variants` of each, decoded and escaped spellings); `f.Machine.Ok("", "apply", path)` of it gives a text whose `JsonScalarReader` scalars equal the original's (`JsonType` and `Value`), as B3a's `Converts_AndFillsBack` proves its round trip (`ExtractRealRunTests.cs:59-87`) |
| `Rerun_IsIdempotent` | run twice | second run exit 0, bytes unchanged, no new record, `consumers` unchanged |
| `Rerun_AfterACopy` | the original restored from a copy | every value reused (`vault`), the same bytes as the first run's output |
| `Bytes_Exact` | `<BOM>// head\r\n{\r\n\t"password": "x", /* c */\r\n  "list": [1,],\r\n}\r\n` as `app.jsonc` | the written file equals the original with exactly the one token replaced, byte for byte |
| `MixedFolder` | `a.yaml` and `b.json` holding one value | one secret, two `consumers` lines in file order, both files converted |
| `Apply_AfterExtract_Jsonc` | `Bytes_Exact`'s `app.jsonc` after its run, then `f.Machine.Ok("", "apply", path)` | a text whose `JsonScalarReader` scalars equal the original's (`JsonType`, `Value`) and whose comments equal the original's; `apply` fills through `JsonMarkerFill.Fill`, the engine `run {{@file}}` uses (B4a), so this stands for `run`'s round trip without a child process (no fake child reaches a `ScanFixture` vault) |
| `ChangedDuringRun_Json` | `ExtractWrite.BeforeRereadForTests` appends a space to `b.json` before its re-read (as B3a's `ChangedDuringRun`) | `changed`, exit 3, vault written (B3a D10.1) |
| `JsonFamily_NotRead` | `a.json5`, `a.jsonl`, `a.ndjson` beside `b.json` | each listed as not read, reason `config-like`, exit 2, bytes unchanged; `b.json` converted |
| `Utf16_NotRead` | `b.json` as UTF-16LE with its BOM (FF FE) | `not-utf8`, exit 2, bytes unchanged |
| `JsonLinesInDotJson` | `b.json` holding `{"a":1}\n{"b":2}\n` | `parse-error`, not read, exit 2 |
| `UpperCaseExtension` | `App.JSON` | read and converted |
| `AttachEntries_StillRefused` | applied rules with an `attach_settings` entry and a JSON input (as B3a's `AttachEntries_Refused`) | `ExtractScan.AttachNotInThisVersion`, exit 1, nothing written |
| `DryRun_SameExit` | every row's dry run except `AttachEntries_StillRefused` (a real run refuses, a dry run reports) and `ChangedDuringRun_Json` (`changed` needs a write; B3a D10's `changed` and `write-failed`) | the real run's exit and nothing written |
| `NoValueInOutput` | every row | I4 over stdout, stderr and `--json` |
| `Json_Report` | `--json` real run on a pretty-printed `b.json` whose converted items sit on lines 2, 3 and 5: line 2 a new value, line 3 the same value again, line 5 a value ingested beforehand | `dryRun: false`; items of `b.json` at lines 2, 3 and 5 (D3: as read) with `reused` `new`, `run` and `vault` |
| `JsonNumber_MoveOutAdvice` | the vault holds `5432` (ingested as `db-port`); `{"existing_port": 5432, "existing_host": "5432"}` (F under the built-in `existing` exclusion) | both `excluded-shape`, `-> db-port`; the number's line ends with `MoveOut` and holds no `# tswap:`; the string's line has `EditJson` |
| `K8sDecoded_Json` | `{"kind": "Secret", "data": {"k": "aHVudGVyMg=="}}` | `k8s-data`, stored decoded; the line's advice is `K8sDecodedJson` (holds `"# tswap: NAME:json"` and `stringData`, no `""  # tswap:`) |
| `K8sAsWritten_Json` | the same with `"k": "AP8="` (the bytes 00 FF: not text, so B3a D5 stores it as written) | `k8s-data`, stored as written; `K8sAsWritten`, no marker in the advice |

Break-it-once: put D1.8 back -> `Converts_AndFillsBack` exits 1; write `JsonText` without its BOM -> `Bytes_Exact` fails;
drop `LineOf`'s JSON early return -> `Json_Report` exits 1 with the internal error; drop `Advice`'s number rule ->
`JsonNumber_MoveOutAdvice` prints `EditJson` on the number's line; choose `K8sDecoded` for JSON too -> `K8sDecoded_Json`
fails.

Windows and macOS: all three (`ReplaceUserFile`'s per-OS paths are B3a's and already tested); paths through
`ExtractFileFacts.Instance.RealPath`; no two files differing only in case.

### Task 4: the generated invariant test for JSON real runs

File: `TswapTests/Extract/ExtractJsonRealRunInvariantTests.cs` (new). Design, "Tests": "The same invariant for JSON (B4):
escapes, nesting, arrays, JSONC comments and trailing commas, BOM, CRLF, numbers, and lone surrogates (`not-storable`)".

A deterministic generator (a fixed seed, no clock), 400 cases, case `i` from 0, crosses:

- **position:** top-level member, nested member (depth 2-5), array element, document root;
- **token:** string, number (`1234`, `-5`, `0`, `1.5`, `1.0e+5`, `1e5`, `1E+5`, `0.5e5`);
- **spelling** of each string value written: plain, every character `\uXXXX` (upper- or lower-case hex, alternating),
  `\/` for every `/`, a surrogate pair escaped, a mix;
- **layout:** minified, pretty with spaces, pretty with tabs; LF or CRLF; with or without a BOM; `.json` or `.jsonc`;
  JSONC line and block comments before, between and after members; trailing commas in objects and arrays;
- **extras:** duplicate keys; a V-shaped key; a value repeated elsewhere in an escaped spelling and in a comment; a
  marker-shaped JSONC comment on a line of its own (naming a planted value when `i % 7 == 2`: an `elsewhere` item, exit 3); an
  earlier valid marker, with the `json` word (`"# tswap: old:json"`: a wordless one classifies `SkipsPopulated`, not
  `Refused`, in I8); a malformed earlier marker; stray marker text; a wordless marker under a K key; an undecodable string (under a K
  key: `not-storable`; under a plain key: suspicious); a whole file `{"kind": "Secret", "data": {...}, "stringData": {...}}`;
- **values:** `EvilValues.Cases` (each value JSON can carry; one with a lone surrogate is planted only escaped, as
  `\udXXX`), and the precedence cells for JSON (value exclusion `${X}`, built-in `existing_x`, the operator's
  `exclude_keys` through the rules seam) crossed with K, V, F, C and entropy.

Plantings, as B3a Task 8 (each its own value of the case; the generator gives every case at least four distinct values;
a test asserts the counts before the run): `i % 2 == 1` a value stored current (`vault`); `i % 10 == 3` stored then
rotated (`previous`); `i % 10 == 7` a number stored with `plain-type=str/str` (`type-conflict`); `i % 25 == 5` a value set
aside by a merge (`not-storable` and `elsewhere`); `i % 25 == 15` a K value of 65 537 characters (`not-storable`).

Each case runs a real `extract` on a fresh `FleetMachine` vault, then asserts:

- **I1** every scalar the generator plants a value in, each repeated occurrence included (the escaped spelling elsewhere
  and the comment repeat too), shows exactly one outcome at its line: converted, or left in place with exactly one
  reason; and no item appears where nothing was planted (the T72b corpus's "exactly the planted items, at their lines"
  shape, `ExtractInvariantTests.cs:549-571`; the generator records each planted occurrence's line as it records the
  marker texts' lines for I3);
- **I2** undoing the placeholders gives the original **bytes** (the file's bytes before the run);
- **I3** the written file filled gives the original scalars (`JsonType`, `Value`; a number's token text), as B3a's I3
  does it (`ExtractRealRunInvariantTests.cs:245-256`): the file's own marker-shaped texts (the earlier valid marker,
  the malformed one, stray marker text, a marker-shaped comment), which the run leaves in place (I5 checks their spans),
  are set aside in both texts first, then `f.Machine.Ok("", "apply", file)` fills the rest through `JsonMarkerFill.Fill`
  and `JsonScalarReader` reads both. So that dropping them leaves one JSON text, the generator writes each such text on
  a line of its own: a member followed by a comma (trailing commas are allowed) and never the file's only member, or a
  whole-line comment;
- **I4** no form of any value in stdout, stderr or `--json` (T72b's matcher: every `VariantKind`, the JSON and YAML
  escapings, and **the JSON `\uXXXX` spelling of the value in both hex cases**); no rule name but `capability-url`;
- **I5** every left-in-place value is in the vault (`get` through the sudo bypass) or `not-storable`, its span unchanged;
- **I6** the exit code follows the counts (B3a D12);
- **I7** no raw redacted key segment in output, a name or a `consumers` line;
- **I8 (B4b)** `Legacy033MarkerTests.Classify` of every written file that holds a marker is `Refused`. The number is
  reused for this frozen-copy check because B3a's invariant stops at I7; the design's I8 (every K hit stored, no
  never-suggest suggestion) follows for JSON from I1, I5 and the reason floors here, and its suggestion half is T72b's
  and B3b's.

Floors (a counter at zero fails): each position and each token converted at least 5 times; each spelling and layout at
least 5 times; the reasons a JSON run over unchanged files can produce, `not-storable`, `excluded-shape`, `key`,
`k8s-data`, `type-conflict` and `elsewhere`, at least once, and `type-conflict` and `previous` at least 30 times; `reused`
`new`, `run`, `vault` and `previous` each at least once; the undecodable suspicious item at least once. (`marker-text`,
`ambiguous-number`, `flow`, `position` and `block` can't occur in JSON; `style-not-exact` needs a 4 MiB rewrite and is
pinned by Task 1's `TrialTooLong`; `changed` and `write-failed` by Task 3 and B3a.)

Also in this file: malformed JSON with an evil value at the error position (no value in the output, not read); the
depth cap (65 open collections: not read); the same file named twice and a folder plus a file in it (planned once).

Write it, run it and quote the failures (fix in the task's code, never by loosening the generator). Break-it-once:
write `:json:plain` for a string -> I3 fails; let the JSON `elsewhere` scan read only the raw text, not the decoded
scalars -> I1 fails for the value repeated elsewhere in an escaped spelling (that occurrence has no outcome: a value
converted once and left unreported in its other place); Task 2's `EscapedSpelling` fails under the same mutation.

Windows and macOS: all three; every file written with `File.WriteAllBytes`.

### Task 5: docs and the agent rule (last)

Files: `docs/commands.md` (the `extract` section and "Finding secrets in config files", `:1254-1265` today: "rewrites
each YAML file" and the "In this version" paragraph; B4a owns the marker-word sections), `docs/security-model.md`
("What `extract` writes", `:550`: "rewrites the YAML file"), `TswapCore/Prompt.cs` (B3a D13's sentence, `:164`, and the
`{{@file}}` preference, `:174-176`), `AGENTS.md` (`:119`: "rewrites YAML files with markers, JSON from B4"; `:338-340`:
"`ExtractPlan`, over `MarkerFill.FillInserted`" gains `JsonMarkerFill.FillInserted`),
`TswapTests/Docs/us-spellings-allowed.txt` if a new word needs it.

Write the test, run it and quote the failure, then write the text.

| Test | Expected |
|---|---|
| `PromptTests.Prompt_HasTheAgentRule` (B3a's, `PromptTests.cs:22-38`; sanctioned change) | the sentence says `YAML and JSON files` |
| `PromptTests.Template_PassingSecretsToCommands_PrefersFileThenEnvThenArgument` (`PromptTests.cs:329`; sanctioned change) | the `{{@file}}` preference names the real JSON form (below) |
| the existing doc-link and spelling tests | pass |

**The skill's `{{@file}}` preference** (`Prompt.cs:174-176`, owner-sanctioned 2026-12-07). Today it says a config file
"can carry the secret on a `# tswap:` line (YAML, INI, TOML, JSONC; not strict JSON)", which is wrong since T73 (a `#`
line in a JSON-family file is refused, J1). It becomes: a config file that can carry the secret as a marker: in YAML
an empty value followed by its marker on the value's line (`key: ""  # tswap: NAME`), in INI or TOML a `# tswap:` line
as today, or in JSON and JSONC a whole string value `"key": "# tswap: NAME:json"` (`NAME:json:plain` for a number),
such as Helm values. The exact wording is the implementer's within
those facts; the test asserts the YAML and JSON forms and that "not strict JSON" is gone.

The docs say: extract rewrites `.json` and `.jsonc` (the other JSON-family names are listed as not read), writes
`"# tswap: NAME:json"` (`:json:plain` for a number), keeps every byte outside the replaced tokens (comments, trailing
commas, BOM, CRLF), stores a number's text with its `plain-type`, converts beside stray `# tswap:` text that B4a's fill
then refuses (D6), reports an undecodable string as suspicious (D7), and advises moving a JSON number out by hand and
a decoded Kubernetes `data` value to `stringData` with a JSON marker (D9). The "this version" sentences about JSON
(B3a's interim refusal) go. For the release notes: `extract` now converts JSON. No security advisory or CVE id.

## Existing tests

**Owner-sanctioned (owner decision, 2026-12-07).** The commit that makes each change names it as "owner-sanctioned
2026-12-07":

1. B3a's `ExtractRealRunTests.JsonInput_Refused` (`ExtractRealRunTests.cs:123-138`) is deleted: the refusal it pins
   (`ExtractScan.JsonNotInThisVersion`) is B3a's interim D1.8, which the design's B4 row removes.
   `ExtractJsonRealRunTests.Converts_AndFillsBack` (Task 3) replaces it.
2. B3a's `PromptTests.Prompt_HasTheAgentRule` (`PromptTests.cs:22-38`): its expected sentence (`:29`) gains `and JSON`
   (D9). `prompt-hash` changes with it; no test pins a hash value (`PromptHash_OutputsHash`, `CommandTests.cs:783`,
   checks its form only).
3. `PromptTests.Template_PassingSecretsToCommands_PrefersFileThenEnvThenArgument`, the assertion at `PromptTests.cs:329`
   (cited as `PromptTests.cs:311` when it was sanctioned; tests added above it since moved it; owner-sanctioned
   2026-12-07): its expected
   `{{@file}}` preference changes from "(YAML, INI, TOML, JSONC; not strict JSON)" to Task 5's JSON marker form.
   `prompt-hash` changes with it (the same change as 2).

**Already made by B4a** (owner-sanctioned 2026-12-07, in B4a Task 1, 06561f9; B4b changes neither):
`MarkerFillTests.Json_J6` and its `J6` helper are deleted (their inputs moved to `JsonMarkerFillTests`, `:198`), and
`RunMarkerWordTests.RunFileToken_WordRefusals_WriteNothing`'s `v.json` row is the JM row (`RunMarkerWordTests.cs:55`).

**Input only (controller, 2026-12-07):** B3a's `StderrTemplatesTests.ExceptionLines_EachProduced_NoneExtra`
(`StderrTemplatesTests.cs:108`) loses the `JsonNotInThisVersion` producer, the two lines `f.Write("b.json", "{}");` and
`Add(Dispatch("b.json")!.Message);` (`:164-165`): after B4b that dispatch returns no exception. Its assertion (every
template produced, none extra) is unchanged, since `ExceptionLines` loses the template in the same commit.

**Expected unchanged, checked by reading:** after B4b a dry run of a JSON file also runs the JSON plan, the JSON
`elsewhere` scan, D7's undecodable rule and D9's advice rules, so five existing tests over JSON dry runs see new code.
If one fails, find why: a failure caused by the new JSON code is a bug in this brief's code and is fixed there (never
by changing the test's input or the generator); a change to any of these tests' assertions is a stop and report. T72b's `ExtractInvariantTests.TheCorpus_HoldsEveryInvariant` (half its 441 files are JSON;
`ExtractInvariantTests.cs:117-319`): no planted value is repeated outside a span its own item handles, every planted
JSON item's `Value` is decodable except `pw_password`'s lone surrogate (`:298`), which is under a K key
(`not-storable`), so I1's "exactly the planted items" should hold as it is. `ExtractCommandTests`' shared fixture with
`b.json` `{"password": "\ud800"}` (`ExtractCommandTests.cs:187`): under a K key, `not-storable` only.
`ExtractCommandTests.Names_CollisionsAndReuse` (`:489-497`): every value is converted, so `elsewhere` skips each span.
`ExtractCommandTests.TheAdvicesKey`'s JSON row (`:544`, `${GHP}` under `db.password`): a string, `excluded-shape`, no
candidate, so it keeps `EditJson`. `ExtractCommandTests.AFailingParse_PrintsNoFormOfTheValue` (`:554-565`): `p.json`
is `parse-error`, not read, so no new code runs on it. T72b's JSON corpus has `k8s-data` plants (kind 7, stored decoded),
whose advice line becomes `K8sDecodedJson`: `TheCorpus_HoldsEveryInvariant` compares lines with
`ReportTemplates.Lines` (`ExtractInvariantTests.cs:492`), which holds the new template from `BuildLines`, so no
assertion changes.

No other assertion changes: `MarkerFill.Fill` and every T73 YAML test, every T72b test, `CheckMarkerWordTests`,
`Legacy033MarkerTests`, every B4a test (`JsonMarkerFillTests` and `JsonMarkerCommandTests` included) and B3a's YAML
tests (`FillInsertedTests` and `ExtractPlanTests` included) stay as they are. Any other that would change is a stop and report.

## Platforms

CI runs the unit suite on Linux, macOS and Windows. Every row runs on all three unless marked; B4b adds no `[UnixFact]`
or `[WindowsFact]` row (its file writes go through B3a's `ReplaceUserFile`, whose per-OS rows are B3a's).

- **Line endings and bytes:** fixtures are byte arrays or C# strings with explicit `\n`/`\r\n`, written with
  `File.WriteAllBytes`; rewritten files are compared byte for byte; report text after `.Replace("\r\n", "\n")` on both
  sides (B3a's rule).
- **Escapes in sources:** a JSON escape in a fixture is a C# `\\u0040` (or a verbatim/raw literal); a non-ASCII
  character is a C# `\u00E9` escape, never typed raw (the brief-writer rule above).
- **Paths:** fixture roots through `ExtractFileFacts.Instance.RealPath` (macOS `/var` is `/private/var`); `consumers`
  lines use `/` everywhere.
- **Case:** `FormatOf` lower-cases with `ToLowerInvariant`, so `App.JSON` reads on every OS; no row creates two names
  that differ only in case.

## File ownership

B4b builds on `origin/main` at 25792a4, where B3a, B4a and B6 have merged.

| File | B4b |
|---|---|
| `TswapCore/Markers/JsonMarkerFill.cs` (B4a's) | adds `FillInserted` only (D4) |
| `TswapCore/Extract/ExtractInputs.cs` | `JsonText` (D3) |
| `TswapCore/Extract/ExtractPlan.cs`, `ElsewhereScan.cs`, `ExtractFields.cs` (B3a's) | JSON branches (D4-D7) |
| `TswapCore/Extract/ExtractScan.cs` (B3a's) | D1.8 removed; `Advice` null for a JSON number (D9) |
| `TswapCli/ExtractReportTemplates.cs` (B3a's) | D1.8's `ExceptionLines` entry removed; `K8sDecodedJson` added (D9) |
| `TswapCli/Commands/ExtractCommand.cs` (B3a's) | `LineOf`'s JSON early return (D3); the `k8s-data` advice by format (D9) |
| `TswapCore/Prompt.cs` (`:164` and `:174-176`), `docs/commands.md` (extract sections), `docs/security-model.md`, `AGENTS.md` | Task 5 |
| `TswapTests/PromptTests.cs` | the `:29` and `:329` assertions (Existing tests 2 and 3) |
| `TswapTests/Extract/ExtractJsonPlanTests.cs`, `ElsewhereJsonTests.cs`, `ExtractJsonRealRunTests.cs`, `ExtractJsonRealRunInvariantTests.cs` | new |
| B3a's `ExtractRealRunTests.cs` and `StderrTemplatesTests.cs` | as named under "Existing tests" |

Nothing else changes. B3b, if it is in flight, edits `ExtractScan.cs`, `ExtractCommand.cs` and
`ExtractReportTemplates.cs` too: the later of the two merges `origin/main` first and resolves there; neither changes the
other's rules.

## Out of scope

- Attaching settings, in YAML or JSON (B3b; D9 names who adds the JSON rows).
- JSON5, JSON Lines, NDJSON and JSON text sequences in extract (D1; a later brief can read them as B6 D2 does for
  `check`).
- The JSON fill itself, its refusals and `check` (B4a).
- B5a, B5b, B7; `tocomment` (it refuses JSON since T75).

## Checks for the controller

Manual, after the build (no automated test does these; no real hardware):

1. A real run over a copy of a real JSON config (an `appsettings.json` with a connection string, a chart's
   `values.json`), with the vault unlocked through the agent: the report, then `tswap run <program> ... {{@file}}` gives
   the program the same configuration.
2. A `.jsonc` file with comments and trailing commas (a VS Code `settings.json`): after the run, `diff` shows only the
   replaced tokens.
3. On Windows: a real run on a JSON file keeps its ACL and attributes (`File.Replace`, B3a).

## Design ambiguities (for the controller)

Each was accepted by the controller on 2026-12-07 as stated.

1. **B4b after B3a and B4a, not B3b.** B4b leaves attach to B3b and keeps B3a D1.6 (D9); whichever of B3b and B4b
   merges second adds the JSON attach rows. Cost if wrong: nothing is converted that an entry should have attached,
   since D1.6 refuses such runs.
2. **Which JSON family extract rewrites:** `.json` and `.jsonc` only (the design's inputs). Cost if wrong: a user with
   `.json5` values gets "not read, check it by hand" (exit 2), never a silent pass.
3. **Stray `# tswap:` text in JSON** (D6): extract converts beside it and B4a's fill refuses the file until the text is
   edited. Cost if wrong: a run exits 0 on a file `run` then refuses loudly; no value is exposed or filled wrong.
4. **Undecodable strings are suspicious** (D7), a fail-closed addition the design doesn't name. Cost if wrong: a file
   with a lone surrogate escape in a harmless value exits 2 instead of 0.
5. **Wordless JSON markers under K keys convert** (D6): T72b pins it; the program sees the same text as before.

## Amendment history

- 2026-12-07: first draft, as part of B4 (`docs/briefs/b4-extract-json.md`, 0b7f154).
- 2026-12-07: split from B4 (controller): the JSON fill moved to B4a; B4b is extract on JSON, implemented after B3a and
  B4a merge. Owner sanction of the two existing-test changes recorded under "Existing tests"; the producer change ruled
  input only; attach for JSON stays with whichever of B3b and B4b merges second.
- 2026-12-07: the skill's `{{@file}}` preference (`Prompt.cs:167-169`) corrected to the JSON marker form, with the
  `PromptTests.cs:311` change (owner-sanctioned); #518 amended and #527 cited.
- 2026-12-08: refreshed against `origin/main` at 25792a4, after B3a (PR #530) and B4a (PR #529) merged. Base and
  read-first list now name main; every code citation re-checked and its line numbers updated (`ExtractInputs`,
  `KeyWords`, `Detection`, `Validation`, `YamlTypes`, `Prompt.cs:174-176`, `PromptTests.cs:329`). "What B4b consumes"
  lists the types, signatures and seams as built (`InputEntry.Digest`, not `ReadDigest`; `ExtractPlan`'s four seams;
  `JsonMarkerFill` and `Utf8Offsets` internal). Fitted to the code: `JsonText` keeps the text `ReadFile` already decodes;
  `FillInserted` is `internal` and rethrows `JsonFillStyleException` as `MarkerStyleException` (that type is sealed, so
  the subclass option is gone); `MarkerOf`, `IsCandidate`, `IsPlain` and `ExtractPlan.Fill` named as the places JSON is
  added; B3a's `Verify` named as YAML-only; D1.8 located (`ExtractScan.cs` and `ExtractReportTemplates.cs`, not
  `ExtractCommand.cs`); the advice template located in `ExtractCommand.cs`. Found and added: `ExtractCommand.LineOf`
  reads `YamlText ?? ""`, which would fail every JSON real run, so it reads `JsonText` too (D3, Task 3, a break-it-once).
  Test rows name their seams (`ChangedDuringRun_Json` uses `BeforeRereadForTests`, as B3a's row does). "Existing tests"
  names each test as it is on main, records that B4a already made the `Json_J6` and `v.json` changes, places the input
  change in `StderrTemplatesTests` and lists three tests over JSON dry runs expected unchanged.
- 2026-12-08, round 1 (GLM r1: 2 Important, 13 Minor; MiMo r1: 1 Important, 9 Minor; controller rulings):
  - GLM I1: `RunToken_AfterExtract` had no harness; it is now `Apply_AfterExtract_Jsonc`, and `Converts_AndFillsBack`
    proves its round trip with `f.Machine.Ok("", "apply", path)` and `JsonScalarReader`, as B3a does (`apply` fills
    through the `JsonMarkerFill.Fill` that `run` uses).
  - GLM I2: `ExtractScan.Advice` returns null for a JSON number, so it gets `MoveOut`, never `EditJson` (D9); row
    `JsonNumber_MoveOutAdvice` with a break-it-once.
  - MiMo I1, GLM M2, GLM M11: D6's (a) is one check, the undone text's UTF-8 bytes against `InputEntry.Digest`, the
    array zeroed in a `finally`; `Verify_A_Fails` drops a CR after every edit, so "skip (a)" is a valid break-it-once;
    `Bom_CrLf`'s stays.
  - GLM M1, MiMo M2: `PlaceholderAscii` pins `VerifyFailed` jointly, no break-it-once claimed; D2 names
    `ExtractPlan.IsJsonPlaceholder`, with direct rows over `"`, `.`, U+00E9, `\`, U+00A0 and the four valid forms and
    their own break-it-once.
  - GLM M3: `TrialTooLong` reaches `MarkerFill.MaxLength` with a block-comment filler, as B3a's `Trial_TooLong`.
  - GLM M4, MiMo M5: `Short_WholeTokenOnly` uses `81234`.
  - GLM M5: Task 4's I3 sets the file's own marker texts aside in both texts, as B3a's I3, and fills with `apply`; the
    generator puts each on a line of its own.
  - GLM M6: Task 4's earlier valid marker carries `json`.
  - GLM M7: `DryRun_SameExit` names its exclusions.
  - GLM M8: a JSON `k8s-data` item stored decoded gets the new `K8sDecodedJson` advice (move it to `stringData` with a
    `"# tswap: NAME:json"` marker; the decoded value is text, so the JSON string fills it exactly, and a marker under
    `data` is never advised); `K8sAsWritten` serves both formats. Rows `K8sDecoded_Json` and `K8sAsWritten_Json`.
  - GLM M9: `NonAsciiBefore` adds U+1F600.
  - GLM M10: `LineOf` returns at once for a JSON entry.
  - GLM M12: Task 4's break-it-once reworded (raw text only, no decoded scalars); the skill text gives the YAML marker
    as `key: ""  # tswap: NAME`.
  - GLM M13: `TheAdvicesKey`'s JSON row and `AFailingParse_PrintsNoFormOfTheValue` listed as expected unchanged, with
    the T72b corpus's `k8s-data` advice line.
  - MiMo M3: D7 says the marker skip is narrower than YAML's (only whole markers with `json`), fail-safe and kept; row
    `MarkerSpanSkipped_OnlyJsonWord` pins it.
  - MiMo M4: D7 gives the suspicious item's full `Judgement` and cites `ElsewhereScan.cs:157-158`, not `Detection.cs:219`.
  - MiMo M6: `Json_Report` names `new`, `run` and `vault`.
  - MiMo M7: Task 4 says why its frozen-copy check is labelled I8, and how the design's I8 follows for JSON.
  - MiMo M8: for the dry-run tests expected unchanged, a failure caused by the new JSON code is fixed in the code; an
    assertion change is a stop and report.
  - MiMo M9 (a suspicious key item's `Stored`): pre-existing from T72b; not changed (controller).
- 2026-12-08: round-2 amendments (GLM ready; MiMo not ready on F1 only). Brief frozen after this entry.
  - MiMo F1: Task 4's I1 is occurrence-level (every planted occurrence, repeats included, shows exactly one outcome, and
    nothing unplanted has an item), so the decoded-scan break-it-once can fail; `EscapedSpelling` named as a second
    witness.
  - MiMo F2, GLM 6: citations `ExtractCommand.cs:578-580`, `ExtractReportTemplates.cs:101-102`,
    `ExtractRealRunTests.cs:59-87`; the D7 `grep` list adds `ExtractVaultTests.cs:59-60`.
  - MiMo F3: `K8sAsWritten`'s reason for serving both formats reworded.
  - GLM 1: `NonAsciiBefore` uses distinct values (`y` U+1F600), so no `elsewhere` item.
  - GLM 2: (b) compares `Path` by `Segments()`; the suspicious item's other fields are built as `ElsewhereScan.Item`'s.
  - GLM 3: `Verify_B_Fails` pins the outcome only (no break-it-once claimed for (b)).
  - GLM 4: the generator plants a marker-shaped JSONC comment, as I3 already set aside.
  - GLM 5: (b)'s and (c)'s byte arrays are zeroed through one helper, as (a)'s.
  - GLM (outside B4b): a file's own dangling marker name can collide with a name extract creates; filed separately.
