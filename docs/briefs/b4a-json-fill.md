# Brief B4a: JSON markers fill in `apply`, `run {{@file}}` and `check` (#171)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.4 (GitHub milestone "0.4"). The first half of the design's B4 (`docs/design/2026-12-171-bootstrap-design.md`,
the Briefs table), split on 2026-12-07 (controller): **B4a** is the JSON fill engine behind `apply`, `run {{@file}}` and
`check`, and touches no extract file; **B4b** (`docs/briefs/b4b-extract-json.md`) is extract on JSON, after B3a and B4a.

**Base.** `origin/main` at cb6bc68; branch `brief/b4a`. **Implemented now**, in parallel with B6 and B3a ("File
ownership" names the two shared files). Every citation is at cb6bc68.

Read first, in this order:

- AGENTS.md and CLAUDE.md;
- the design: "Parsing" (the JSON paragraph), "The marker vocabulary" (the JSON marker, the fill, "Marker-shaped
  text"), "`plain-type`" ("A JSON number is resolved on its token text") and the Briefs table;
- issue #518 ("JSON-family files for fill are decided by `CommentlessFiles.ByName`, and anything that isn't strict JSON
  is refused");
- `docs/briefs/t73-marker-metadata.md` D1, D3 (the JSON path and its texts J1-J6, the 2026-12-06 ruling on the JSON
  family), D4, D7, D8 and D9;
- the code: `TswapCore/Markers/MarkerFill.cs` (`Fill` `:76-234`, `Verify` `:281-298`, `RefuseJson` `:389-435`, `IsJsonPath`
  `:443-445`), `TswapCore/Apply.cs` (`:59-62`, `EscapeForDoubleQuotes`), `TswapCore/Markers/YamlTypes.cs`,
  `TswapCore/Markers/MarkerSyntax.cs`, `TswapCore/CommentlessFiles.cs` (`ByName` `:37-51`),
  `TswapCore/Extract/JsonScalarReader.cs` (read only: B4a calls it and never edits it), `TswapCli/Commands/RunCommand.cs`
  (`:212-232`, `:507-526`);
- the tests: `TswapTests/Markers/MarkerFillTests.cs` (`:49`, `:256-300`), `TswapTests/Markers/RunMarkerWordTests.cs`
  (`:10`, `:53-70`), `TswapTests/Markers/Legacy033MarkerTests.cs` (`Classify` `:70`),
  `TswapTests/Markers/CheckMarkerWordTests.cs`, `TswapTests/Extract/JsonScalarReaderTests.cs`.

The standard rules hold:

- one commit per task, in the order given; **test first, every task**: write the task's tests, run them and quote the
  failures in your notes, then write the code. A test that pins behaviour that already holds passes as soon as it is
  written; its break-it-once mutation is then the evidence;
- a break-it-once check per key test: name in the commit message which line you changed and which test failed;
- `./runtests.sh --unit` after each task, the full `./runtests.sh` at the end;
- no hardware suites, `ykman`, `sudo`, real YubiKeys, FIDO2 keys, TPMs or Secure Enclaves, and never `~/.config/tswap`;
  test vaults only (`TSWAP_TEST_KEY`, `RecordVaultTestSupport.InitRecordVault`);
- commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` and name their paths
  (`git commit -F msg -- <paths>`); no push, merge or rebase;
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

- **The fill refuses every JSON marker.** `Apply.ApplySecretsReporting` sends a JSON-family file holding marker-shaped
  text to `MarkerFill.RefuseJson` (`Apply.cs:61-62`), which ends with J6, `{file}: this version of tswap doesn't fill JSON
  markers yet; nothing was filled.` (`MarkerFill.cs:434`), for every file that reads as JSON and whose markers pass the
  grammar. T73 left the JSON fill to B4 (T73 brief, "Controller ruling (2026-12-04), JSON": "B4 builds the JSON fill");
  pinned by `MarkerFillTests.Json_J6` (`:258-267`) and `RunMarkerWordTests` (`:55`). So the design's Briefs-table line for
  T73 ("the new fill engine") holds for YAML only, and B4a builds the JSON half.
- **JSON offsets are bytes.** `JsonScalarReader` gives `Start`/`End` as byte offsets of the input, BOM included
  (`ScannedModel.cs:76-77`, `JsonScalarReader.cs:28`, `:198`, `:222`), while a fill edits the decoded text by character
  offset.
  For a value token, `[TokenStartIndex, BytesConsumed)` is exactly the token, quotes included (checked on .NET 11 with
  `{"k" : "v" , "n": 12 ,"a":[1, "x" ,],}`: `String start=7 consumed=10`, `Number start=18 consumed=20`).


So a JSON config (`appsettings.json`, a values file) can't use markers: `apply` and `run {{@file}}` refuse it.

## Design decisions

Decisions the design left open, or that tighten it toward fail-closed, are marked **(B4a)**.

### D1. Which files the fill takes

- **The fill takes the whole JSON family by name**, T73 D3's rule (`CommentlessFiles.ByName(path)?.Format == "JSON"`,
  #518), and fills a file only when `JsonScalarReader.Read` reads it whole (one JSON text; comments and trailing commas
  allowed); anything else keeps T73's refusals J1-J3. So `x.json5` holding plain JSON fills, and `x.ndjson` with two
  records is J1.
- Comments and trailing commas are allowed under every name of the family (`JsonScalarReader`'s options,
  `JsonScalarReader.cs:17-22`); the fill changes only the marker tokens, so they stay byte for byte.

### D2. Bytes and characters

- **`TswapCore/Utf8Offsets.cs` (new, internal, namespace `TswapCore`, outside `TswapCore/Extract/`):** `static int[] ToChars(string text, IReadOnlyList<int>
  sortedByteOffsets)` maps byte offsets of `Encoding.UTF8.GetBytes(text)` to character offsets with one forward cursor
  (1 byte per char below U+0080, 2 below U+0800, 3 for every other BMP character, U+FEFF included, and 4 for a surrogate
  pair, which advances two chars), so the mapping is linear in the file however many offsets are asked. An offset that
  falls inside a character's bytes, or past the end, throws `InvalidOperationException` (an internal error, never a
  value in the message). B6 D3 does the same conversion for `check`; B4a doesn't reuse B6's private code (B6
  isn't merged); B4b uses this helper.

### D3. The JSON fill engine: `JsonMarkerFill`

`TswapCore/Markers/JsonMarkerFill.cs` (new, internal static class), the JSON half of T73 D4. **Parser-first:** it reads
with `JsonScalarReader` (`Utf8JsonReader`, `CommentHandling = Allow`, `AllowTrailingCommas = true`, `MaxDepth = 128`,
tswap's depth rule at 65; `JsonScalarReader.cs:17-22`, `:179-180`), and every marker is a token that reader returns,
never a line.

```csharp
/// <summary>Brief B4a: fills a JSON-family file's markers (T73 D3's path, step 3). Same contract as MarkerFill.Fill.</summary>
public static (string Content, List<(string Token, string Raw, string Written)> Applied) Fill(
    string content, ISecretLookup db, TextWriter warnings, string fileName);

/// <summary>Brief B4a: the one core. only == null: every marker (Fill). Otherwise only the marker tokens whose opening
/// quote is at a character offset in only (B4b's FillInserted builds on it).</summary>
internal static (string Content, List<(string Token, string Raw, string Written)> Applied) Run(
    string content, ISecretLookup db, TextWriter warnings, string fileName, IReadOnlySet<int>? only);

/// <summary>Brief B4a: JsonPlainRefusal, JsonStringRefusal and the structure refusal, typed so B4b can tell a style
/// refusal from a planning bug (B3a D7).</summary>
internal sealed class JsonFillStyleException(string message) : TswapException(message);
```

`Apply.ApplySecretsReporting` (`Apply.cs:61-62`) calls `JsonMarkerFill.Fill(content, db, warnings, fileName!)` where it
throws `RefuseJson` today and reports its rows as the YAML branch does (`:65-68`). `MarkerFill.RefuseJson` is removed:
its steps 1 and 2 move into `Fill` unchanged (texts J1-J5 and their order, T73 D3), and J6 is no longer produced.
`MarkerFill.IsJsonPath` is unchanged.

**`Fill`, in order; nothing is written, warned or reported unless every step passes:**

0. **Size and text.** `content.Length > MarkerFill.MaxLength`: `MarkerFill.SizeText` (the cap T73 D3 left to B4). A
   lone surrogate in `content` (`UnicodeText.FindLoneSurrogate`): J3. (`apply` and `run` read with `File.ReadAllText`,
   which never yields one; the check keeps `Encoding.UTF8.GetBytes` from replacing it silently.)
1. **Read** `JsonScalarReader.Read` over `Encoding.UTF8.GetBytes(content)`, the array zeroed in a `finally`: J1, J2 or J3
   on a failure (T73 D3.1, unchanged). Spans go through `Utf8Offsets.ToChars` (D2).
2. **Markers, one pass over the string scalars and comments in `Start` order** (T73 D3.2, extended **(B4a)**). For a
   string scalar (key or value) whose decoded `Value` has a `MarkerSyntax.MarkerShaped` match **at index 0**:
   - T73 D3.2's checks, unchanged, in its order: the dotted check, `AnyMarker` at index 0, `Parse`, then a marker
     without `json` (J4, J5);
   - then **JW, the whole string** **(B4a)**: after the tail, only white space may follow (the shape
     `Exclusions.JsonMarker` already requires for extract's value exclusion, `Exclusions.cs:29-30`); anything else is JM;
   - then **JK, a property name** **(B4a)**: `Line {N}: '# tswap: {tail}' is a JSON property name; a marker fills a value
     ("key": "# tswap: {tail}"), so nothing was filled.`

   Any other marker-shaped text is **JM** **(B4a)**: a `MarkerShaped` match anywhere else in a decoded string (key or
   value: `"use # tswap: pin:json"`), in a comment's text, or in the raw span of a string whose `Value` is null (a lone
   surrogate escape): `Line {N}: '# tswap:' text in a JSON string or comment that isn't a whole marker string ("key": "#
   tswap: NAME:json"); nothing was filled.` JM prints no tail, since the text around it can be a value. `{tail}` is
   `Validation.Printable(tail)` and `{N}` the token's reader line, as in J4.
3. **Values**, per marker in file order, as T73 D4.5 resolves them (`MarkerFill.cs:142-209`): `Contains`, the
   `ThrowIfUnreadable` and "not found" texts, the `:previous` check; every suffix the grammar allows (none, `previous`,
   `totp`, `discarded`) through `ResolveToken`.
   - **`plain`:** the `plain-type` field first, metadata only, with the YAML engine's two texts for a missing or
     unreadable field (`MarkerFill.cs:168-175`); then the value; then `YamlTypes.PlainTypeOf(value)` must equal the
     field (design: "A JSON number is resolved on its token text with the same resolvers"). `MarkerFill.PlainSafe` and
     the leading-zero and number-shape rules are YAML rules and don't apply: JSON's own grammar, checked at step 5,
     refuses `0123`, `1_000`, `+1`, `.5`, `NaN` and `Infinity`. The written text is the value itself. On a mismatch,
     **JsonPlainRefusal**: `Line {N}: '# tswap: {tail}': the value of '{token}' can't be written exactly as a JSON number
     of its plain-type ({plainType}), so nothing was filled. Drop ':plain' to fill it as a JSON string.` One text for
     every cause (design: "Every `plain` refusal has one message").
   - **otherwise:** `JsonEncodedText.Encode(value, JavaScriptEncoder.UnsafeRelaxedJsonEscaping)` (design, "The JSON
     marker"), written between double quotes. It throws `ArgumentException` for a lone surrogate (checked on .NET 11);
     that and any other failure is **JsonStringRefusal**: `Line {N}: '# tswap: {tail}': the value of '{token}' can't be
     written exactly as a JSON string, so nothing was filled.`
   - The report row is `(token, value, written form without its outer quotes)`, as `MarkerFill.Fill` gives `run` its
     forms (`RunCommand.cs:222-228`): the escaped text for a string, the value for `plain`.
4. **Write**, last span first, replacing each marker token's character span.
5. **Verify** **(B4a: the JSON form of T73 D7)**: `JsonMarkerFill.Verify(original, filled, targets)` (internal, returns the
   culprit index or -1, as `MarkerFill.Verify` does, `:281-298`: the whole fill, then each target alone, the first that
   fails alone, else the first). It holds when the filled text reads without failure and:
   - its scalars pair one to one, in order, with the original's, with equal `Path`, `IsKey` and `DuplicateKey`;
   - every untouched scalar has the same `JsonType` and `Value`;
   - every target is a `String` whose `Value` equals the value (no `plain`), or a `Number` whose token text (its
     `Value`, `JsonScalarReader.cs:213`) equals the value (`plain`);
   - the comments pair one to one with equal `Text`;
   - putting each target's marker token back over its written span gives `original` exactly (ordinal).

   A culprit with `plain` throws JsonPlainRefusal, otherwise `MarkerFill.StructureRefusal(line, tail)`.
6. **Then** the burned and space-form warnings, as `MarkerFill.cs:224-232` writes them (the space form can't occur in
   JSON: JW refuses trailing text).

**`Run` with `only`** runs steps 0, 1, 3, 4 and 5 for the marker tokens whose opening quote is in `only`; step 2
judges only those tokens (T73's checks, JW and JK), and every other string, comment or marker-shaped text is left alone.
JsonPlainRefusal, JsonStringRefusal and the structure refusal throw `JsonFillStyleException` on both paths, with the
texts above, so `Fill`'s callers see exactly those texts; everything else throws what `Fill` throws. In B4a only its
tests call `Run` with `only`; **B4b** adds the public `FillInserted` over it and maps `JsonFillStyleException` to B3a's
`MarkerStyleException` (B4a can't name that type: B3a isn't merged).

**What the fill writes is the value, not the original spelling** **(B4a)**: a string the file held as `"p\u0040ss"` fills
as `"p@ss"`, `\/` as `/`, and a character U+10000 or above as its escaped surrogate pair (`\uD83D\uDE00`, what the
relaxed encoder writes, checked on .NET 11). Every JSON reader decodes the two spellings to the same string; JSON has no
string style for a marker to record.

### D4. Numbers in the fill

- A `:json:plain` marker is written raw once `YamlTypes.PlainTypeOf(value)` equals the secret's `plain-type`; JSON's
  grammar, checked by the re-read (D3 step 5), refuses everything that isn't one number token.
- Every JSON number resolves to `int` or `float` under YAML 1.2 (its grammar is inside 1.2's int and float patterns,
  `YamlTypes.cs:21-23`) and to `int`, `float` or `str` under 1.1. Pinned pairs (Task 1's `Number_Shapes`): `1234`
  `int/int`, `-5` `int/int`, `-0` `int/int`, `0` `int/int`, `1.5` `float/float`, `0.0` `float/float`, `1.0e+5`
  `float/float`, `1e5` `float/str`, `1E+5` `float/str`, `0.5e5` `float/str`, `1E400` `float/str`.
- **Stated consequence:** a YAML `:plain` marker of a value a JSON file holds as a number is refused when T73's
  `PlainSafe` refuses it (`-5` starts with a YAML indicator, `MarkerFill.cs:22`, `:34`): loudly, never filled wrong.

### D5. What older versions do (the I8 property)

Every JSON marker carries `json`, which v0.3.3's `apply` refuses as `Unknown marker` (design table "Colon-joined
words"). B4a pins it for the four forms B4b's extract writes (`NAME:json`, `NAME:json:plain`, `NAME:previous:json`,
`NAME:previous:json:plain`) through the frozen copy (`Legacy033MarkerTests.Classify`, `:70`), each alone and minified
two to a line (Task 2's `Legacy033_RefusesExtractsForms`). B4b's invariant test runs the same check over every file it
writes (its I8).

## Tasks

### Task 1: the JSON fill engine

Files: `TswapCore/Markers/JsonMarkerFill.cs` (new), `TswapCore/Markers/MarkerFill.cs` (`RefuseJson` removed, `:385-435`, its
steps moved into `JsonMarkerFill`; `AfterPrefix` and `JsonTailWithoutName` stay, since `Check.cs:120` uses the latter;
nothing else in the file), `TswapCore/Apply.cs` (`:59-62`),
`TswapCore/Utf8Offsets.cs` (new); tests `TswapTests/Markers/JsonMarkerFillTests.cs` (new), `TswapTests/Utf8OffsetsTests.cs`
(new), and the sanctioned rows of `MarkerFillTests.cs` ("Existing tests").

Write the tests, run them and quote the failures, then write the code (D2-D4). Every row calls
`Apply.ApplySecretsReporting(content, db, warnings, fileName)` with `MarkerFillTests.Db`/`S` lookups and file name
`v.json` unless the row names another; "filled" compares the whole text (`Assert.True(equal, "<row>")`).

| Test | Input (file text) and lookup | Expected |
|---|---|---|
| `String` | `{"password": "# tswap: pw:json"}`, `pw` = `hunter2` | `{"password": "hunter2"}`; row `(pw, hunter2, hunter2)` |
| `String_Escapes` | the same, `pw` = `a"b\c` + LF + U+0001 + `/` + U+00E9 + U+2028 | `{"password": "a\"b\\c\n\u0001/` + U+00E9 + `\u2028"}` exactly (the relaxed encoder's spelling, U+00E9 as raw UTF-8 C3 A9); re-read gives the value |
| `String_Astral` | `pw` = U+1F600 + `x` | `"\uD83D\uDE00x"`; re-read gives the value |
| `String_LoneSurrogate` | `pw` = `a` U+D800 `b` | JsonStringRefusal, line 1; nothing filled |
| `Number` | `{"pin": "# tswap: pin:json:plain"}`, `pin` = `1234`, `int/int` | `{"pin": 1234}` |
| `Number_Shapes` | each D5 pair as value and field | the value written raw; re-read is a `Number` with that text |
| `Number_NoPlainType` | `pin` without the field | the YAML engine's "has no plain-type field" text |
| `Number_TypeMismatch` | `pin` = `1234`, `str/str` | JsonPlainRefusal |
| `Number_NotJson` | `pin` = `1_000` with `str/int`; `0123` with `int/int`; `+1` with `int/int` (each passes the type check, since both resolvers give that pair) | JsonPlainRefusal each: the re-read finds no single JSON number |
| `Number_Previous` | `pin:previous:json:plain`, previous `1234`, current `5678`, `int/int` | `1234` |
| `Totp` | `t:totp:json`, a TOTP secret (T58's test seed, fixed clock) | the current code as a JSON string |
| `Discarded` | `x:discarded:json`, one set-aside value | that value as a JSON string |
| `Positions` | `["# tswap: pw:json", {"a": ["# tswap: pin:json:plain"]}]`; and a whole file `"# tswap: pw:json"` | each filled; root filled |
| `Minified_ManyOnOneLine` | `{"a":"# tswap: pw:json","b":"# tswap: pw:json","c":"# tswap: pin:json:plain"}` | all three filled, one line |
| `Jsonc_Kept` | `// c\n{\r\n  "password": "# tswap: pw:json", /* c */\r\n  "list": [1,],\r\n}\r\n` as `v.jsonc` | only the token changed; comments, CRLF and trailing commas kept |
| `Bom_Kept` | U+FEFF then `{"password": "# tswap: pw:json"}` as the string | U+FEFF kept at index 0; filled |
| `NonAsciiBefore` | `{"n` U+00E9 `": "` U+1F600 `", "password": "# tswap: pw:json"}` | filled at the right span (bytes before it are not characters) |
| `Duplicates` | `{"a": "# tswap: pw:json", "a": "# tswap: pin:json:plain"}` | both filled |
| `FamilyNames` | `{"k": "# tswap: pin:json"}` as `x.json5`, `x.ndjson`, `x.json-seq`, `values.json.tmpl`, `V.JSONC` (`pin` = `1234`, `int/int`) | each `{"k": "1234"}` |
| `Refuse_Key` | `{"# tswap: pw:json": 1}` | JK, line 1 |
| `Refuse_TrailingText` | `{"k": "# tswap: pw:json and more"}` | JM |
| `Refuse_InLongerString` | `{"k": "use # tswap: pin:json"}` | JM |
| `Refuse_InComment` | `{"k": "x" /* # tswap: pin:json */}` as `v.jsonc` | JM |
| `Refuse_InUndecodable` | `{"k": "# tswap: pw:json\ud800"}` | JM |
| `Refuse_Order` | `{"a": "use # tswap: x", "b": "# tswap: pin"}` | JM (line order: the first token decides) |
| `Refuse_SizeCap` | a valid file of `MaxLength + 1` characters with one marker | `MarkerFill.SizeText` |
| `Refuse_LoneSurrogateText` | a content string holding U+D800 outside any token | J3 |
| `NotFound` | `x:json`, no `x` | `Secret 'x' not found (line 1)` |
| `J1_To_J5_Unchanged` | every existing `MarkerFillTests` `Json_J1`, `Json_J2`, J3, J4, J5, dotted, conflict and no-name row | unchanged |
| `Burned_Warns_OnlyWhenFilled` | `pw` burned; then a second marker refused | the warning only on the filled run (as `MarkerFillTests.cs:244-254`) |
| `Verify_Culprit` | `JsonMarkerFill.Verify` with a hand-made filled text whose second target's number text differs | returns 1 |
| `Run_OnlyItsMarkers` | `{"a": "# tswap: old:json:bogus", "n": "see # tswap: x", "p": "# tswap: pw:json"}`, `Run` with `only` = `p`'s quote | `p` filled; the rest unchanged; no refusal |
| `Run_StyleIsTyped` | `Run` with `only` on a `pin:json:plain` whose value is `1_000`, `str/int`; and `Fill` on the same file | `JsonFillStyleException` both times, with JsonPlainRefusal's text |
| `NoValueInRefusals` | every refusal row with each `EvilValues` value of 8 characters or more as the secret | no `Redaction.Variants(value)` in the message |
| `Utf8Offsets_Table` | text `a` U+00E9 U+20AC U+1F600 `b` (bytes 1+2+3+4+1) with byte offsets 0, 1, 3, 6, 10, 11 | 0, 1, 2, 3, 5, 6; offset 2 (inside U+00E9) and 12 throw |

Break-it-once: map byte offsets as character offsets -> `NonAsciiBefore` fails; skip the re-read's `Number` check ->
`Number_NotJson` fills `1_000`; drop JK -> `Refuse_Key` fills a property name; let `Run` with `only` judge every token ->
`Run_OnlyItsMarkers` refuses.

Windows and macOS: every row is in-process text and runs on all three; inputs are C# strings with explicit `\n`/`\r\n`.

### Task 2: `apply`, `run {{@file}}` and `check` with JSON markers

Files: tests only, `TswapTests/Markers/JsonMarkerCommandTests.cs` (new; its `run` rows extend `RunFileTokenTests`) and
the sanctioned row of `RunMarkerWordTests.cs`; code only if a row fails for a reason Task 1 didn't cover (say so in the commit).

Write the tests, run them and quote the failures (they pass once Task 1 is in: the mutations are the evidence).

| Test | Setup | Expected |
|---|---|---|
| `Apply_Json` | `ingest pw` = `a"b` (stdin), `v.json` `{"p": "# tswap: pw:json", "n": 1}`, `apply v.json` through the sudo bypass (as `ApplyMarkerWordTests`) | stdout `{"p": "a\"b", "n": 1}`, exit 0 |
| `Run_Json_RedactsEveryForm` | `pw` = `it"s-a-secret`; `run mytool -f {{@v.json}}`, the child prints the file it gets | exit 0; neither `it"s-a-secret` nor `it\"s-a-secret` in the output; the child got the filled JSON |
| `Run_Json_Number` | `pin` `1234` with `plain-type=int/int`; `{"pin": "# tswap: pin:json:plain"}` | the child got `{"pin": 1234}` |
| `Run_JsonRefusal_WritesNothing` | `{"k": "use # tswap: pw:json"}` | exit not 0, JM on stderr, no child started, no run folder (as `RunFileToken_WordRefusals_WriteNothing`) |
| `Check_Json_Unchanged` | `check v.json` on `{"k": "# tswap: pw:json"}` | its OK line for `pw:json (line 1)`, as `CheckMarkerWordTests.Json_UpperCaseName_Ok` |
| `Legacy033_RefusesExtractsForms` | `Legacy033MarkerTests.Classify` over `{"k": "# tswap: n:json"}`, `n:json:plain`, `n:previous:json`, `n:previous:json:plain`, each also minified with two markers on one line | `Refused` each |

Break-it-once: report the JSON form without its escapes (the raw value only) -> `Run_Json_RedactsEveryForm` fails (the
escaped form shows); send the file to the line engine instead -> `Apply_Json` fails (refused or left unfilled).

Windows and macOS: all three. The `run` rows are a new part of the partial class `RunFileTokenTests`
(`RunMarkerWordTests.cs:10`), whose fake PTY (`_pty.Child`, `_pty.During`) runs in process as plain `[Fact]`s.

### Task 3: docs (last)

Files: `docs/commands.md` ("Marker words in JSON files", `:331-341`, and "What `check` reports about marker words",
`:343-349`, only), `TswapTests/Docs/us-spellings-allowed.txt` if a new word needs it.

Write the text, then run the doc-link and spelling tests (they must pass).

The docs say: `apply` and `run {{@file}}` fill JSON markers (`"key": "# tswap: NAME:json"`; `:json:plain` for a
number, written raw and checked against `plain-type`); what the fill writes (the value in the relaxed encoder's
spelling, never the original escapes); the refusals JK and JM and why (a marker is a whole string value; `# tswap:` text
anywhere else stops the fill until it is edited); that a JSON-family file fills when it is one JSON text, comments and
trailing commas allowed; that older versions refuse every JSON marker (D5). The sentences saying JSON markers aren't
filled yet (`:339-341`, `:348-349`) go; `check`'s paragraph adds that `apply` and `run` also refuse a marker in a
property name and stray `# tswap:` text, which `check` doesn't report (T73 D8). For the release notes: T73's "nothing in
a JSON-family file holding `# tswap:` text is filled" ends. No security advisory or CVE id.

## Existing tests

**Owner-sanctioned (owner decision, 2026-12-07).** The commit that makes each change names it as "owner-sanctioned
2026-12-07":

1. `MarkerFillTests.Json_J6` (`:258-267`) and its helper `J6` (`:49`): J6 is no longer produced (design: B4 builds the
   fill; T73: "B4 replaces step 3 with the JSON fill"). The theory is deleted and its eight inputs move to Task 1 with
   these expectations: `{"k": "# tswap: pin:json:plain"}` as `v.json` and `V.JSONC` (`pin` = `1234`, `int/int`):
   filled `{"k": 1234}`; `{"k": "# tswap: pin:previous:json"}` (no previous value): the "no previous value" text of
   `ResolveToken`; `{"k": "use # tswap: pin:json"}`: JM; `{"k": "x" /* # tswap: pin:json */}` as `v.jsonc`: JM;
   `{"k": "# tswap: pin:json"}` as `x.json5`, `x.ndjson`, `x.json-seq`: filled `{"k": "1234"}`.
2. `RunMarkerWordTests.RunFileToken_WordRefusals_WriteNothing`, row `v.json` (`:55`): its input becomes
   `{"k": "use # tswap: db-pw:json"}` and its expected text JM's `isn't a whole marker string`, so the row still pins
   "a JSON refusal writes nothing"; the assertion (exit not 0, the text, no start, no folder) is otherwise unchanged.

No other assertion changes: `MarkerFill.Fill` and every T73 YAML test, `CheckMarkerWordTests`, `Legacy033MarkerTests`
and every T72b test stay as they are. Any other that would change is a stop and report.

## Platforms

CI runs the unit suite on Linux, macOS and Windows. Every B4a row is in process and runs on all three; B4a adds no
`[UnixFact]` or `[WindowsFact]` row.

- **Line endings and bytes:** fixtures are byte arrays or C# strings with explicit `\n`/`\r\n`, written with
  `File.WriteAllBytes`; filled text is compared whole.
- **Escapes in sources:** a JSON escape in a fixture is a C# `\\u0040` (or a verbatim/raw literal); a non-ASCII
  character is a C# `\u00E9` escape, never typed raw (the brief-writer rule above).
- **`run` rows** extend `RunFileTokenTests`, whose fake PTY runs in process (Task 2).

## File ownership

B4a is implemented now, from `origin/main` (cb6bc68), in parallel with B6 (frozen at 9786b3e) and B3a (frozen at
76a0269). Checked against both briefs' file-ownership tables and task file lists:

| File | B4a | B6 (9786b3e) | B3a (76a0269) |
|---|---|---|---|
| `TswapCore/Markers/JsonMarkerFill.cs`, `TswapCore/Utf8Offsets.cs` | new | untouched | untouched |
| `TswapCore/Apply.cs` | `:59-62` only | untouched | untouched |
| `TswapCore/Markers/MarkerFill.cs` | `RefuseJson` removed (`:385-435`); `JsonTailWithoutName` kept (`Check.cs:120`, which B6 edits, calls it) | untouched | **shared**: adds `FillInserted` and `MarkerStyleException`; may extract a core from `Fill` (`:76-234`) |
| `docs/commands.md` | `:331-349` only ("Marker words in JSON files", "What `check` reports about marker words") | **shared**: the generated `### check` block and a new section before `## Fields` | **shared**: the `extract` section and "Finding secrets in config files" |
| `TswapTests/Markers/JsonMarkerFillTests.cs`, `JsonMarkerCommandTests.cs`, `TswapTests/Utf8OffsetsTests.cs` | new | none | none |
| `TswapTests/Markers/MarkerFillTests.cs` (`:49`, `:256-267`), `RunMarkerWordTests.cs` (`:55`) | as named under "Existing tests" | untouched | untouched (B3a: every T73 test unchanged) |

**Shared files, and how they are serialised.** Neither has a shared hunk, so all three build in parallel. Each brief
that merges after another merges `origin/main` into its branch first, resolves there and reruns the full suite:

- `MarkerFill.cs`: B4a deletes only `RefuseJson` near the end of the class (`:385-435`); B3a edits `Fill`
  (`:76-234`) and adds members. B4a moves, renames and reformats nothing else in the file.
- `docs/commands.md`: three disjoint sections. B4a regenerates no generated block.

B4a touches nothing under `TswapCore/Extract/` or `TswapCli/`, and not `TswapCore/Check.cs`, `TswapCore/SecretMatcher.cs`
or `TswapCore/Prompt.cs`.

## Out of scope

- extract on JSON: **B4b** (`docs/briefs/b4b-extract-json.md`), including the public `JsonMarkerFill.FillInserted`.
- Keeping a string's original escape spelling through a fill (D3).
- `check` judging a JSON marker's position (a key marker, stray text): `check` reports grammar and the file rules only
  (T73 D8), unchanged.
- A JSON marker whose `# tswap:` prefix itself is spelled with escapes (`"\u0023 tswap: x:json"`): `IsJsonPath` looks
  for the raw prefix (`MarkerFill.cs:443-445`), so such a file isn't on the JSON path and nothing is filled (`run`
  refuses it as having no markers, `RunCommand.cs:523-525`). B4b's extract never writes one. Stated residual.
- B5a, B5b, B7; `tocomment` (it refuses JSON since T75).

## Checks for the controller

Manual, after the build (no real hardware):

1. A copy of a real `appsettings.json` with its connection string replaced by `"# tswap: <name>:json"` (the secret
   ingested first): `tswap run <program> ... {{@appsettings.json}}` gives the program the value.
2. A VS Code `settings.json` (comments, trailing commas) holding one marker: the filled copy differs only in that token.

## Design ambiguities (for the controller)

1. **The JSON fill is B4a's.** The design's Briefs table gives T73 "the new fill engine", but T73 built YAML only and
   refused every JSON marker (J6, the controller's 2026-12-04 ruling). Split from B4 on 2026-12-07 (controller).
2. **A marker is a whole string value** (JW, JK), and stray `# tswap:` text is refused (JM). Accepted by the controller,
   2026-12-07. Cost if wrong: an odd hand-written marker is refused instead of filled or ignored.
3. **The fill doesn't keep escape spellings** (D3). Accepted, 2026-12-07. Cost if wrong: a consumer that signs the
   file's bytes sees another spelling of the same value.

## Amendment history

- 2026-12-07: first draft, as part of B4 (`docs/briefs/b4-extract-json.md`, 0b7f154).
- 2026-12-07: split from B4 (controller): B4a is the JSON fill, built now from main; B4b is extract on JSON. Owner
  sanction of the two existing-test changes recorded under "Existing tests"; the other decisions accepted as stated.
