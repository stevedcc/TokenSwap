# Brief B4b: `tswap extract` stores JSON secrets and rewrites them as markers (#171)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.4 (GitHub milestone "0.4"), which ships B3 and B4 together. The second half of the design's B4
(`docs/design/2026-12-171-bootstrap-design.md`, the Briefs table: "JSON planning and rewrite, operator-attached settings
included | B3 | after B3"), split on 2026-12-07 (controller): **B4a** (`docs/briefs/b4a-json-fill.md`) is the JSON fill
engine; **B4b**, this brief, is extract on JSON.

**Base. Implemented after B3a and B4a merge** (B3a: `brief/b3`, frozen at 76a0269, itself after B6, frozen at 9786b3e;
B4a: `docs/briefs/b4a-json-fill.md`). The implementer merges `origin/main` into `brief/b4b` first and checks B3a's and
B4a's interfaces as built against "What B4b consumes" below; a difference is a stop and report. Citations of existing
code are at main cb6bc68; citations of B3a, B4a and B6 are to their briefs (`B3a D7`, `B4a D3`, `B6 D6`). If a citation
no longer holds after the merge, the merged code wins; say so in the task's commit message.

Read first, in this order:

- AGENTS.md and CLAUDE.md;
- the design: "Inputs", "Parsing" (the JSON paragraph), "The marker vocabulary" (the JSON marker), "`plain-type`", the
  refusal table's JSON rows, "The rewrite", "Tests" ("The same invariant for JSON (B4)") and the Briefs table;
- issue #518 (amended 2026-12-07: "strict JSON" is one JSON text as `JsonScalarReader` reads it, JSONC allowed);
- **B3a's frozen brief** (`git show origin/brief/b3:docs/briefs/b3-extract-yaml.md`), all of it: B4b adds JSON beside
  every B3a interface and restates none of B3a's rules;
- **B4a's brief**, all of it (the fill, its texts, `Utf8Offsets`);
- B6's frozen brief (`git show 9786b3e:docs/briefs/b6-check-plaintext.md`), D2, D3 and D6 (JSON decoding, offsets,
  undecodable strings) and D11 (`RedactName`);
- the code: `TswapCore/Extract/JsonScalarReader.cs` (all of it), `TswapCore/Extract/ExtractInputs.cs` (`ReadFile`
  `:288-358`, `ConfigExtensions` `:411-415`, `FormatOf` `:429-434`), `TswapCore/Extract/Detection.cs` (`Outcome`
  `:155-178`), `TswapCore/Extract/Exclusions.cs` (`JsonMarker` `:29-30`, `:57-59`), `TswapCore/Markers/YamlTypes.cs`,
  `TswapCore/Markers/MarkerSyntax.cs` (`Format`), B4a's `TswapCore/Markers/JsonMarkerFill.cs`;
- the tests: `TswapTests/Markers/Legacy033MarkerTests.cs` (`Classify` `:70`), `TswapTests/Extract/JsonScalarReaderTests.cs`,
  `TswapTests/Extract/DetectionTests.cs:300-330`, and B3a's and B4a's test files as merged.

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

- **A real run refuses JSON.** B3a D1.8 refuses a real run in which any read input is JSON (`JsonNotInThisVersion`), and
  B3a's `ExtractPlan` and `ElsewhereScan` handle YAML files only (B3a D7, D8: "B4 adds JSON beside it").
- **The JSON text isn't kept.** `ExtractInputs.ReadFile` keeps the decoded text of a YAML file (`InputEntry.YamlText`,
  `ExtractInputs.cs:339-342`) but hands a JSON file's bytes to the reader and zeroes them (`:344-352`), so nothing can
  plan a rewrite of one.
- **JSON offsets are bytes.** `JsonScalarReader` gives `Start`/`End` as byte offsets of the input, BOM included
  (`ScannedModel.cs:76-77`, `JsonScalarReader.cs:28`, `:198`, `:222`), while B3a's plan edits text by character offset
  (B4a's `Utf8Offsets` maps them).
  For a value token, `[TokenStartIndex, BytesConsumed)` is exactly the token, quotes included (checked on .NET 11 with
  `{"k" : "v" , "n": 12 ,"a":[1, "x" ,],}`: `String start=7 consumed=10`, `Number start=18 consumed=20`).


A user whose secrets sit in `appsettings.json` or a JSON values file still has no safe path in.

## What B4b consumes (B3a and B4a as built; checked after the merge)

`IExtractVault`, `ExtractRequest.Vault`/`RealRun` (B3a D2); dedupe and names (D3); F and redaction by stored values (D4);
`k8s-data` decoding (D5); fields, including the `plain` occurrence's `plain-type` and the caps (D6); `ExtractPlan`,
`PlannedRecord`, `PlannedEdit(Start, End, MarkerStart, Marker)` with `Removed`, `PlannedRewrite`, `PlannedLookup`,
`MarkerFill.FillInserted`, `MarkerStyleException`, the whole-first bounded trial and `TooLongSentence` (D7); `ElsewhereScan`
with B6's `SecretMatcher.Matches` (D8); verification, `VerifyFailed`, the vault write and `IExtractVaultWriter` (D9);
`InputEntry.ReadDigest`, `DirectoryOwnerMatcher.ReplaceUserFile` and its outcomes (D10); the report and the held vault
lines (D1, D11); exit codes (D12); the agent rule's text (D13). Each is format-agnostic except where this brief says.

From B4a: `JsonMarkerFill.Fill`, its internal core `Run(content, db, warnings, fileName, only)`,
`JsonFillStyleException`, the refusal texts (J1-J5, JW, JK, JM, JsonPlainRefusal, JsonStringRefusal) and
`TswapCore/Utf8Offsets.ToChars` (B4a D2, D3).

## Design decisions

Decisions the design left open, or that tighten it toward fail-closed, are marked **(B4b)**.

### D1. Which files

- **extract reads and rewrites `.json` and `.jsonc`**, ignoring case, and nothing else of the JSON family (design,
  "Inputs"; `ExtractInputs.FormatOf`, `:429-434`, unchanged). `.json5`, `.jsonl`, `.ndjson` and `.json-seq` stay
  config-like files, not read, exit 2 (`:411-415`, unchanged): JSON5 isn't what `Utf8JsonReader` reads, and a file of
  several JSON texts is one parse error for it (`{"a":1} {"b":2}` throws, checked on .NET 11). A `.json` file that holds
  JSON Lines is `parse-error`, not read, exit 2, as today.
- **The fill** takes the whole JSON family by name (B4a D1); B4b doesn't change that.
- **Comments and trailing commas** in a `.json` or a `.jsonc` file are kept byte for byte by the rewrite: only token
  spans change (D3). extract adds none, so a file is no less strict JSON than before.

### D2. The JSON marker extract writes

- **Which tokens convert.** A converted value item whose scalar is a JSON `String` gets the marker words `["json"]`; a
  JSON `Number` gets `["json", "plain"]` (design: "a JSON string; a JSON number | converted, `json`; `json:plain`").
  `True`, `False` and `Null` are value exclusions and never items (`Exclusions.cs:47`). A property name is never
  converted (a key item, design "Key scalars").
- **The tail** is `MarkerSyntax.Format(name, suffix, words)` with B3a D7's suffix rule (`previous` for a `Previous`
  reuse), so the four forms are `NAME:json`, `NAME:json:plain`, `NAME:previous:json` and `NAME:previous:json:plain`.
- **The edit.** The scalar's span, the whole token (quotes and escapes of a string included), becomes the placeholder
  `"# tswap: <tail>"`: one space after the colon, no other text. Nothing is inserted anywhere else, so a minified line
  holding many converted values stays one line. A name is `[a-zA-Z0-9_-]` (`Validation.cs:130`; a new name is lower case, B3a D3, a reused one
  is the vault's), so the tail is ASCII and the placeholder needs no JSON escaping; the plan asserts that every
  placeholder character is in `[ #:A-Za-z0-9_-]` and treats anything else as `VerifyFailed`.
- **Where.** Any value position: an object member, an array element (its key path ends in `[n]`, and K judges the last
  named key, `KeyWords.LastKey`, `KeyWords.cs:68-76`), or the document root. JSON has no position, flow or block refusal
  (`Detection.Outcome`'s YAML rows don't match `ScalarPosition.Json`).
- `PlannedEdit.MarkerStart` for JSON is the character offset of the placeholder's opening quote in the rewritten text
  **(B4b)**; it is what `JsonMarkerFill.FillInserted` takes.
- **What older versions do with it** (design table "Colon-joined words"): every form carries `json`, which v0.3.3's
  `apply` refuses as `Unknown marker`. B4a D5 pins the four forms; Task 4 runs the frozen copy over every file it
  writes (I8).

### D3. Bytes, characters and the kept text

- **`InputEntry` gains `public string? JsonText { get; init; }`** **(B4b)**: the strictly decoded text of a JSON file
  that was read, set by `ReadFile` beside the reader's call (the string is a parser-side string, never zeroed, like
  `YamlText`; the byte arrays are still zeroed as today). `ToString` is unchanged. The text keeps a leading U+FEFF:
  `UTF8Encoding.GetString` drops no preamble, so `Encoding.UTF8.GetBytes(JsonText)` gives back exactly the bytes read.
- Byte offsets become character offsets through B4a's `TswapCore/Utf8Offsets.ToChars` (B4a D2).
- Every JSON scalar and comment span B4b uses (the plan, verification, `elsewhere`) is converted once per file through
  `ToChars`. **Lines** stay the reader's (`ScannedScalar.Line`, LF only, `JsonScalarReader.cs:37-41`), as T72b reports
  JSON items today: a CR-only JSON file reports every item at line 1 (stated residual, unchanged). A JSON edit never
  adds or removes a line break, so a real run's line numbers equal the dry run's (B3a D11's rule gives the same numbers).

### D4. `JsonMarkerFill.FillInserted`

B4b adds, in `TswapCore/Markers/JsonMarkerFill.cs`, B3a D7's restricted fill for JSON:

```csharp
/// <summary>Brief B4b: Fill restricted to the marker tokens whose opening quote is at a character offset in markerStarts
/// (B3a D7's FillInserted for JSON). Style refusals throw MarkerStyleException.</summary>
public static string FillInserted(string content, IReadOnlySet<int> markerStarts, ISecretLookup lookup);
```

It calls B4a's `Run(content, lookup, TextWriter.Null, "<extract plan>.json", markerStarts)` and returns its content; a
`JsonFillStyleException` is rethrown as B3a's `MarkerStyleException` with the same text (or `JsonFillStyleException`
is made a subclass of it, whichever keeps B4a's tests unchanged); every other exception passes through, so B3a D7's
trial reads it as a planning bug. What the fill writes (the value in the relaxed encoder's spelling, never the original
escapes) is B4a D3's rule.

### D5. Numbers and `plain-type`

- A JSON number's stored value is its **token text** exactly (`1.50`, `1E5`, `-0` stay as written); it is a `plain`
  occurrence for B3a D6, with `plain-type` = `YamlTypes.PlainTypeOf(text)` **(B4b: B3a D6 recognises a JSON `Number` as
  `plain`)**.
- Every JSON number resolves to `int` or `float` under YAML 1.2 (its grammar is inside 1.2's int and float patterns,
  `YamlTypes.cs:21-23`) and to `int`, `float` or `str` under 1.1, so it is always recordable: B3a D6's "not recordable"
  case doesn't arise. Pinned pairs: `1234` `int/int`, `-5` `int/int`, `-0` `int/int`, `0` `int/int`, `1.5`
  `float/float`, `0.0` `float/float`, `1.0e+5` `float/float`, `1e5` `float/str`, `1E+5` `float/str`, `0.5e5` `float/str`,
  `1E400` `float/str`.
- **The same text in YAML and JSON is one secret** (B3a D3, ordinal): `pin: 1234` and `{"pin": 1234}` reuse one name with
  `int/int`; `{"pin": "1234"}` (a string) reuses it too, with no `plain-type` edit.
- `type-conflict` (B3a D6) applies to JSON numbers as written.
- The fill's side (`:json:plain` written raw, the pinned type pairs, the YAML `:plain` consequence) is B4a D4.

### D6. The plan, trial and verification for JSON (B3a D7, D9)

`ExtractPlan` handles a read JSON file with at least one converted item beside the YAML branch, over `JsonText`:

- **Edits:** D2's placeholder over each converted item's character span (D3); `Removed` is the span's text.
- **The trial** is B3a D7's, unchanged in shape (the size bound with `TooLongSentence` when the rewrite is longer than
  `MarkerFill.MaxLength`, then the whole `FillInserted`, then each candidate alone, then once more without the culprits,
  `VerifyFailed` for anything but `MarkerStyleException`), with `JsonMarkerFill.FillInserted` and B3a's `PlannedLookup`.
- **Verification** (design, "The rewrite" 3; B3a D9 for JSON):
  - **(a) by bytes** (design: "JSON by bytes"): undoing every edit gives `JsonText` exactly, and its
    `Encoding.UTF8.GetBytes` has `ReadDigest`'s length and SHA-256 (B3a D10.1), so the bytes outside the edited spans
    are the bytes read, BOM, CRLF, comments, trailing commas and white space included;
  - **(b)** `JsonScalarReader` reads the rewritten bytes; its scalars pair one to one, in order, with the original's,
    with equal `Document`, `Path`, `IsKey` and `DuplicateKey`; every unconverted scalar has the same `JsonType` and
    `Value`; every converted one is a `String` whose `Value` is `# tswap: ` plus its tail; the comments pair one to one
    with equal `Text`;
  - **(c)** `JsonMarkerFill.FillInserted` over the rewritten text, with the planned lookup, gives a text whose scalars,
    read again, equal the original's in `JsonType` and `Value` (for a number, the token text).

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
  string token that is a whole marker (`Exclusions.JsonMarker` with `json`, the value exclusion that already silences
  it), so a marker whose name spells a value is no `elsewhere` item. Skips, one item per span, naming and exit 3 are B3a's.
- So an escaped spelling elsewhere (`"note": "hunter2\u002dlong-value"` beside `"password": "HL"`, `\/` in a URL) is
  found through the decoded scalar.
- **Undecodable strings** **(B4b, fail-closed; B6 D6's reason)**: a string scalar (key or value) whose `Value` is null
  (an unpaired surrogate escape, `JsonScalarReader.TryGetString`, `:241-251`) can't be read by the decoded scan or F, so
  a stored value spelled with escapes inside it (`"\u0068unter2-long-value\ud800"`) would pass unseen. When such a
  scalar has no item after judgement and the `elsewhere` scan (a K hit already makes it `not-storable`, T72b; a raw
  `elsewhere` hit gives it an `elsewhere` item), it gets a **suspicious** item (`?`, exit 2, T72b's suspicious line and
  `--json` `action: suspicious`), at the token's line and key path (a key: `[key]`, T72b's undecodable-key redaction).
  This changes a dry run's outcome for such a file from exit 0 to 2; no existing test has one (`grep -n 'ud800\|uD800'`
  in `TswapTests/Extract/` finds them only under K keys or at reader level: `DetectionTests.cs:362`, `:450`,
  `ExtractCommandTests.cs:189`, `ExtractInvariantTests.cs:298`, `JsonScalarReaderTests.cs:126`).

### D8. Encoding, size and the remaining shapes

- **UTF-8 BOM:** kept (D3); B4a's fill reads past it (`JsonScalarReader.cs:28`). **UTF-16 and UTF-32** files fail strict
  UTF-8 decoding and are `not-utf8`, not read, exit 2 (`ExtractInputs.cs:331-338`, unchanged). `apply` and `run` decode
  them with `File.ReadAllText` and fill the text; `run` writes its copy as UTF-8 without a BOM, as it does for YAML (T73
  D4; the BOM drop is #527, out of scope here).
- **CRLF** sits only outside tokens and is untouched.
- **Size:** inputs over 4 MiB are not read (unchanged); a rewrite over `MarkerFill.MaxLength` characters leaves every
  candidate of that file `style-not-exact` with `TooLongSentence` (B3a D7.1); B4a's fill refuses content over the same cap
  (B4a D3, step 0).
- **Duplicate keys:** each value is judged and converted under its own name (design, "Parsing"; T72b), so the file
  means the same whichever duplicate its reader takes. Verification pairs scalars by order.
- **Kubernetes Secrets written as JSON** (`{"kind": "Secret", "data": {...}}`) are judged by T72b's
  `SecretDocuments` (`Detection.cs:258-260`), so `k8s-data` and B3a D5's decoding apply unchanged.

### D9. The real run on JSON, and what stays

- B3a D1.8 is removed: `JsonNotInThisVersion`, its step in `ExtractScan.Run` and its `ReportTemplates.ExceptionLines`
  entry. A real run plans, verifies, stores and writes JSON files exactly as B3a does YAML files (D9-D12 there): the
  rewritten text's UTF-8 bytes go through `ReplaceUserFile`, BOM kept.
- **B3a D1.6 stays** (a real run with applied `attach_settings` entries refuses) until B3b lifts it.
- **Attach for JSON is B3b's** **(B4b)**. The design's B4 row includes operator-attached settings in JSON; B3a's split
  table puts B4 after B3b; the controller builds B4b after B3a and B4a (2026-12-07). Attaching works on items and
  their key paths, never on the file text (an attached value stays in place), so it is format-agnostic. B4b adds nothing for it; **whichever of
  B3b and B4b merges second** adds the JSON rows (controller, 2026-12-07): an `attach_settings` entry at a JSON location (`<real path>/app.json#auth.token_url@1`)
  attaches past every check, and gives `value-changed` for another value.
- **The report:** no new template. JSON items already have T72b's advice in JSON form (`ReportTemplates.EditJson`,
  `ExtractScan.cs:283-284`).
- **The agent rule** (B3a D13): `stores the secrets in YAML files` becomes `stores the secrets in YAML and JSON files`.

## Tasks

### Task 1: `FillInserted`, and the JSON plan, trial and verification in extract

Files: `TswapCore/Markers/JsonMarkerFill.cs` (`FillInserted`, D4), `TswapCore/Extract/ExtractInputs.cs` (`JsonText`), `TswapCore/Extract/ExtractPlan.cs` (the JSON branch),
`TswapCore/Extract/ExtractFields.cs` (B3a's D6 file: a JSON `Number` is a `plain` occurrence); tests
`TswapTests/Extract/ExtractJsonPlanTests.cs` (new).

Write the tests, run them and quote the failures, then write the code (D2-D6). Pure tests on text and the
planned records, as B3a's `ExtractPlanTests`; `N` is the planned name.

| Test | Original (file text) | Rewritten / outcome |
|---|---|---|
| `String` | `{"password": "hunter2"}` | `{"password": "# tswap: N:json"}` |
| `Number` | `{"pin": 1234}` | `{"pin": "# tswap: N:json:plain"}`; `plain-type` `int/int` |
| `Number_FloatStr` | `{"pin": 1e5}` | `:json:plain`, `float/str`, stored `1e5` |
| `Previous` | a `Previous` reuse of a string | `# tswap: N:previous:json` |
| `PreviousNumber` | a `Previous` reuse of a number | `# tswap: N:previous:json:plain` |
| `Escaped` | `{"password": "p\u0040ss-word"}` | the whole token replaced; stored value `p@ss-word` |
| `SurrogatePair` | `{"password": "\ud83d\ude00-x"}` | stored U+1F600 + `-x` |
| `NonAsciiBefore` | `{"n` U+00E9 `": 1, "password": "x"}` | the right span replaced (byte and character offsets differ) |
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
| `TrialTooLong` | a file under 4 MiB whose rewrite exceeds `MarkerFill.MaxLength` (many short numbers under K keys) | every candidate `style-not-exact`, stored, `TooLongSentence` |
| `Trial_NonStyleException` | a `FillInserted` seam throwing `Exception` | `VerifyFailed` |
| `Verify_A_Fails` | a seam corrupting one byte outside the edits (a CR dropped) | `VerifyFailed` |
| `Verify_B_Fails` | a seam changing an untouched number token's text | `VerifyFailed` |
| `Verify_C_Fails` | a planned lookup returning another value | `VerifyFailed` |
| `PlaceholderAscii` | a seam giving a name with a character outside `[A-Za-z0-9_-]` | `VerifyFailed` |
| `YamlAndJsonSameValue` | `a.yaml` `pin: 1234` and `b.json` `{"pin": 1234}` | one record, `int/int`, two `consumers` lines |
| `YamlPlainJsonString` | `a.yaml` `pin: 1234` and `b.json` `{"pin": "1234"}` | one record; `b.json` converted with `:json` only |
| `TypeConflict_Json` | vault `pin-a` = `1234` with `str/str`; `{"pin": 1234}` | `type-conflict`, stored already, span unchanged |
| `FillInserted_OnlyItsMarkers` | `{"a": "# tswap: old:json:bogus", "n": "see # tswap: x", "p": "# tswap: pw:json"}`, `markerStarts` = `p`'s quote | `p` filled; the rest unchanged; no refusal |
| `FillInserted_StyleIsTyped` | `markerStarts` on a `pin:json:plain` whose value is `1_000`, `str/int` | `MarkerStyleException`, with JsonPlainRefusal's text |
| `FillInserted_OtherIsNotStyle` | a lookup whose `Contains` is false for the marker | the "not found" exception, not `MarkerStyleException` |
| `Kubernetes_Json` | `{"kind": "Secret", "data": {"k": "aHVudGVyMg=="}}` | `k8s-data`, decoded stored (B3a D5) |

Break-it-once: give a number the words `["json"]` only -> `Number` fails at verification (c) (a `String` reads back);
skip the byte comparison in (a) -> `Verify_A_Fails` passes the plan; let `FillInserted` judge every token ->
`FillInserted_OnlyItsMarkers` refuses; drop `JsonText`'s BOM -> `Bom_CrLf` fails.

Windows and macOS: all three; fixtures are byte arrays (`File.WriteAllBytes`) or C# strings with explicit line ends.

### Task 2: `elsewhere` in JSON, and undecodable strings

Files: `TswapCore/Extract/ElsewhereScan.cs` (the JSON branch, D7); tests `TswapTests/Extract/ElsewhereJsonTests.cs`
(new).

Write the tests, run them and quote the failures, then write the code (D7).

| Test | Input | Expected |
|---|---|---|
| `InLargerString` | `{"password": "HL", "cmd": "login HL now"}` | `elsewhere` on `cmd`, naming `password`'s secret |
| `EscapedSpelling` | `{"password": "HL", "note": "hunter2\u002dlong-value"}` | `elsewhere` on `note` (decoded scalar) |
| `SlashEscape` | `{"password": "a/b-long-value", "u": "https:\/\/x\/a\/b-long-value"}` | `elsewhere` on `u` |
| `InComment` | `{"password": "HL" // was HL\n}` as `.jsonc` | `elsewhere`, `(comment)`, line 1 |
| `InKey` | `{"password": "HL", "HL-x": 1}` | `elsewhere` on the key, shown `[key]` |
| `PercentInValue` | `{"password": "HL", "n": "hunter2%2Dlong-value"}` | `elsewhere` (the decoded copy) |
| `VaultValue` | vault holds `Zq9-storedvalue`; `{"n": "x Zq9-storedvalue y"}` | `elsewhere`, the vault's name |
| `Short_WholeTokenOnly` | `{"pin": 1234, "port": 8012, "n": "a 1234 b"}` | no item on `port`; one on `n` |
| `SkipsConverted` | `{"password": "HL"}` | no `elsewhere` on its own span |
| `MarkerSpanSkipped` | `{"password": "HL", "a": "# tswap: hunter2-long-value:json"}` (a marker whose name equals the planned value) | no item on `a` |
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

Files: `TswapCli/Commands/ExtractCommand.cs` and `TswapCore/Extract/ExtractScan.cs` (D1.8 removed),
`TswapCli/ExtractReportTemplates.cs` (`JsonNotInThisVersion` removed); tests `TswapTests/Extract/ExtractJsonRealRunTests.cs`
(new) and the sanctioned changes under "Existing tests".

Write the tests, run them and quote the failures, then write the code (D9). Each row runs the real command on a
`FleetMachine` vault through B3a's fixture.

| Test | Setup | Expected |
|---|---|---|
| `Converts_AndFillsBack` | `config/app.json`: a K string, a V value, a C URL, a number under `pin`, a nested object, an array under `password`, an escaped string, a JSONC comment | exit 0; the file holds markers and none of the values (`Redaction.Variants` of each, decoded and escaped spellings); `JsonMarkerFill.Fill` of it against the vault gives the original's scalars (`JsonType` and `Value`) |
| `Rerun_IsIdempotent` | run twice | second run exit 0, bytes unchanged, no new record, `consumers` unchanged |
| `Rerun_AfterACopy` | the original restored from a copy | every value reused (`vault`), the same bytes as the first run's output |
| `Bytes_Exact` | `<BOM>// head\r\n{\r\n\t"password": "x", /* c */\r\n  "list": [1,],\r\n}\r\n` as `app.jsonc` | the written file equals the original with exactly the one token replaced, byte for byte |
| `MixedFolder` | `a.yaml` and `b.json` holding one value | one secret, two `consumers` lines in file order, both files converted |
| `RunToken_AfterExtract` | then `run mytool -f {{@config/app.json}}` | the child gets every original value back (decoded equality) |
| `ChangedDuringRun_Json` | `BufferObserverForTests` rewrites `b.json` after its read | `changed`, exit 3, vault written (B3a D10.1) |
| `JsonFamily_NotRead` | `a.json5`, `a.jsonl`, `a.ndjson` beside `b.json` | each listed as not read, reason `config-like`, exit 2, bytes unchanged; `b.json` converted |
| `Utf16_NotRead` | `b.json` as UTF-16LE with its BOM (FF FE) | `not-utf8`, exit 2, bytes unchanged |
| `JsonLinesInDotJson` | `b.json` holding `{"a":1}\n{"b":2}\n` | `parse-error`, not read, exit 2 |
| `UpperCaseExtension` | `App.JSON` | read and converted |
| `AttachEntries_StillRefused` | applied rules with an `attach_settings` entry and a JSON input | B3a's `AttachNotInThisVersion`, exit 1, nothing written |
| `DryRun_SameExit` | every row's dry run | the real run's exit (but B3a D10's two) and nothing written |
| `NoValueInOutput` | every row | I4 over stdout, stderr and `--json` |
| `Json_Report` | `--json` real run | `dryRun: false`; items of `b.json` with `reused` and lines as read |

Break-it-once: put D1.8 back -> `Converts_AndFillsBack` exits 1; write `JsonText` without its BOM -> `Bytes_Exact` fails.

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
- **extras:** duplicate keys; a V-shaped key; a value repeated elsewhere in an escaped spelling and in a comment; an
  earlier valid marker; a malformed earlier marker; a wordless marker under a K key; an undecodable string (under a K
  key: `not-storable`; under a plain key: suspicious); a whole file `{"kind": "Secret", "data": {...}, "stringData": {...}}`;
- **values:** `EvilValues.Cases` (each value JSON can carry; one with a lone surrogate is planted only escaped, as
  `\udXXX`), and the precedence cells for JSON (value exclusion `${X}`, built-in `existing_x`, the operator's
  `exclude_keys` through the rules seam) crossed with K, V, F, C and entropy.

Plantings, as B3a Task 8 (each its own value of the case; the generator gives every case at least four distinct values;
a test asserts the counts before the run): `i % 2 == 1` a value stored current (`vault`); `i % 10 == 3` stored then
rotated (`previous`); `i % 10 == 7` a number stored with `plain-type=str/str` (`type-conflict`); `i % 25 == 5` a value set
aside by a merge (`not-storable` and `elsewhere`); `i % 25 == 15` a K value of 65 537 characters (`not-storable`).

Each case runs a real `extract` on a fresh `FleetMachine` vault, then asserts:

- **I1** every detected value is converted, or left in place with exactly one reason;
- **I2** undoing the placeholders gives the original **bytes** (the file's bytes before the run);
- **I3** `JsonMarkerFill.Fill` over the written file gives the original scalars (`JsonType`, `Value`; a number's token
  text), unless the file held a malformed or stray marker text of its own (then `FillInserted` with the run's markers);
- **I4** no form of any value in stdout, stderr or `--json` (T72b's matcher: every `VariantKind`, the JSON and YAML
  escapings, and **the JSON `\uXXXX` spelling of the value in both hex cases**); no rule name but `capability-url`;
- **I5** every left-in-place value is in the vault (`get` through the sudo bypass) or `not-storable`, its span unchanged;
- **I6** the exit code follows the counts (B3a D12);
- **I7** no raw redacted key segment in output, a name or a `consumers` line;
- **I8 (B4b)** `Legacy033MarkerTests.Classify` of every written file that holds a marker is `Refused`.

Floors (a counter at zero fails): each position and each token converted at least 5 times; each spelling and layout at
least 5 times; the reasons a JSON run over unchanged files can produce, `not-storable`, `excluded-shape`, `key`,
`k8s-data`, `type-conflict` and `elsewhere`, at least once, and `type-conflict` and `previous` at least 30 times; `reused`
`new`, `run`, `vault` and `previous` each at least once; the undecodable suspicious item at least once. (`marker-text`,
`ambiguous-number`, `flow`, `position` and `block` can't occur in JSON; `style-not-exact` needs a 4 MiB rewrite and is
pinned by Task 1's `TrialTooLong`; `changed` and `write-failed` by Task 3 and B3a.)

Also in this file: malformed JSON with an evil value at the error position (no value in the output, not read); the
depth cap (65 open collections: not read); the same file named twice and a folder plus a file in it (planned once).

Write it, run it and quote the failures (fix in the task's code, never by loosening the generator). Break-it-once:
write `:json:plain` for a string -> I3 fails; drop the `\uXXXX` spelling from the decoded `elsewhere` scan -> I1 fails (a
value both converted and left unreported elsewhere) or I4 for the escaped repeat.

Windows and macOS: all three; every file written with `File.WriteAllBytes`.

### Task 5: docs and the agent rule (last)

Files: `docs/commands.md` (the `extract` section and "Finding secrets in config files"; B4a owns the marker-word
sections), `docs/security-model.md` (B3a's extract paragraphs, where they say YAML
only), `TswapCore/Prompt.cs` (B3a D13's sentence, and the `{{@file}}` preference at `:167-169`), `AGENTS.md` (where B3a's text says extract rewrites YAML only),
`TswapTests/Docs/us-spellings-allowed.txt` if a new word needs it.

Write the test, run it and quote the failure, then write the text.

| Test | Expected |
|---|---|
| `Prompt_HasTheAgentRule` (B3a's, sanctioned change) | the sentence says `YAML and JSON files` |
| `PromptTests.cs:311` (sanctioned change) | the `{{@file}}` preference names the real JSON form (below) |
| the existing doc-link and spelling tests | pass |

**The skill's `{{@file}}` preference** (`Prompt.cs:167-169`, owner-sanctioned 2026-12-07). Today it says a config file
"can carry the secret on a `# tswap:` line (YAML, INI, TOML, JSONC; not strict JSON)", which is wrong since T73 (a `#`
line in a JSON-family file is refused, J1). It becomes: a config file that can carry the secret as a marker, a
`# tswap: NAME` comment line in YAML, INI or TOML, or in JSON and JSONC a whole string value `"key": "# tswap:
NAME:json"` (`NAME:json:plain` for a number), such as Helm values. The exact wording is the implementer's within
those facts; the test asserts the JSON form and that "not strict JSON" is gone.

The docs say: extract rewrites `.json` and `.jsonc` (the other JSON-family names are listed as not read), writes
`"# tswap: NAME:json"` (`:json:plain` for a number), keeps every byte outside the replaced tokens (comments, trailing
commas, BOM, CRLF), stores a number's text with its `plain-type`, converts beside stray `# tswap:` text that B4a's fill
then refuses (D6), and reports an undecodable string as suspicious (D7). The "this version" sentences about JSON
(B3a's interim refusal) go. For the release notes: `extract` now converts JSON. No security advisory or CVE id.

## Existing tests

**Owner-sanctioned (owner decision, 2026-12-07).** The commit that makes each change names it as "owner-sanctioned
2026-12-07":

1. B3a's `ExtractRealRunTests.JsonInput_Refused` is deleted: the refusal it pins is B3a's interim D1.8, which the
   design's B4 row removes. `ExtractJsonRealRunTests.Converts_AndFillsBack` (Task 3) replaces it.
2. B3a's `Prompt_HasTheAgentRule`: its expected sentence gains `and JSON` (D9). `prompt-hash` changes with it.
3. `PromptTests.cs:311` (owner-sanctioned 2026-12-07): its expected `{{@file}}` preference changes from "(YAML, INI,
   TOML, JSONC; not strict JSON)" to Task 5's JSON marker form. `prompt-hash` changes with it (the same change as 2).

**Input only (controller, 2026-12-07):** B3a's `StderrTemplatesTests.ExceptionLines_EachProduced_NoneExtra` loses the
`JsonNotInThisVersion` producer; its assertion (every template produced, none extra) is unchanged.

No other assertion changes: `MarkerFill.Fill` and every T73 YAML test, every T72b test, `CheckMarkerWordTests`,
`Legacy033MarkerTests`, every B4a test and B3a's YAML tests stay as they are. Any other that would change is a stop and report.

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

B4b is implemented after B3a and B4a merge (and after B6, which B3a follows).

| File | B4b |
|---|---|
| `TswapCore/Markers/JsonMarkerFill.cs` (B4a's) | adds `FillInserted` only (D4) |
| `TswapCore/Extract/ExtractInputs.cs` | `JsonText` |
| `TswapCore/Extract/ExtractPlan.cs`, `ElsewhereScan.cs`, `ExtractFields.cs` (B3a's) | JSON branches |
| `TswapCore/Extract/ExtractScan.cs`, `TswapCli/Commands/ExtractCommand.cs`, `TswapCli/ExtractReportTemplates.cs` (B3a's) | D1.8 removed |
| `TswapCore/Prompt.cs` (D13's sentence and `:167-169`), `docs/commands.md` (extract sections), `docs/security-model.md`, `AGENTS.md` | Task 5 |
| `TswapTests/PromptTests.cs` | the `:311` assertion (Existing tests 3) |
| `TswapTests/Extract/ExtractJsonPlanTests.cs`, `ElsewhereJsonTests.cs`, `ExtractJsonRealRunTests.cs`, `ExtractJsonRealRunInvariantTests.cs` | new |
| B3a's `ExtractRealRunTests.cs`, `StderrTemplatesTests.cs` and prompt test | as named under "Existing tests" |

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
