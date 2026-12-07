# Brief T73: Marker metadata: the fill writes plain and single-quoted values exactly (#171)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.4.0. Brief T73 (B2) of the #171 design, `docs/design/2026-12-171-bootstrap-design.md` on branch
`design/171-spike` at **ad39a01**, the final design both reviewers approved. The relevant sections are "Parsing", "The
marker vocabulary", "`plain-type` (ruling R3)", "Refusal table", "Briefs" and "Tests". Where this brief departs from
the design, it says so and why, under a controller ruling (2026-12-06), and "Design follow-up" lists the design
sentences this brief amends. Base `origin/main` at b1f9065; branch `brief/t73`. Every code citation is at b1f9065.

**T72 has merged (b1f9065).** T73 consumes:
- T72's YAML layer, `TswapCore/Yaml/`, which T72 owns; T73 defines nothing there:
  - `YamlSource.MaxDepth` (`YamlSource.cs:10`), `WithoutBom(string)` (`:13`),
    `Open(string textWithoutBom, out SpanRecordingScanner scanner)` (`:22`), the test seam `CommentScannerForTests`
    (`:32`) and `ScanComments(string textWithoutBom)` (`:51`);
  - `YamlComment(int Start, int End, int Line, int Column, string Text, bool IsInline)` (`YamlSource.cs:93`);
  - `SpanRecordingScanner.Tokens` (`SpanRecordingScanner.cs:31`) and
    `TryFindScalar(long startIndex, long endIndex, out int tokenIndex)` (`:62`).
- T72's JSON reader, `TswapCore/Extract/JsonScalarReader.Read(ReadOnlySpan<byte>)` (`JsonScalarReader.cs:24`), with
  `ScannedScalar`, `ReadFailure` and `ReadResult` (`ScannedModel.cs:79`, `:99`, `:119`), for JSON files (D3, D8). The
  design's "Briefs" table names only the YAML layer under T73's "Consumes". **Ruling (controller, 2026-12-06):** T73
  consumes the reader, because a JSON marker's tail can't be read from the line (D3); the design's table is amended
  ("Design follow-up").
- T75's `CommentlessFiles.ByName(string path)` (`CommentlessFiles.cs:37`), which decides a JSON-family name (D3).
- T72's guards, `YamlDotNetUsageTests` (`TswapTests/Build/YamlDotNetUsageTests.cs`): product code names YamlDotNet
  only in `using YamlDotNet.Core;`, `.Events` or `.Tokens` lines, and no file in `TswapCore/` or `TswapCli/` but
  `YamlSource.cs` names `Scanner` as a word outside a whole-line comment (`BareScanner_OnlyInYamlSource`).

**T72's reading rules bind T73** (T72's brief, "Consumers" `:62-66` and D3 `:130-237`; post-implementation amendment 1):
- Structure comes from `Open`, which parses **with comments off**. `Open` has no `withComments` parameter: YamlDotNet's
  Parser with comments on fails on valid YAML, or drops a comment silently (YamlDotNet/YamlDotNet#1171).
- Comments come from `ScanComments`, called **only after** that parse and T73's own walk ended without a failure. It
  never throws; null means the pass failed, and the caller fails the whole read.
- `YamlTokenSpan` and `YamlComment` indices are in the BOM-stripped text; T73 adds `WithoutBom`'s `Offset` itself.
- `YamlComment.IsInline` is the library's value, which is false for some comments after content (T72's row F5,
  `[a, b] # c`). T73 never decides anything from it (D4.2).

Read AGENTS.md and CLAUDE.md first, then:
- the design sections above, and T72's brief (`docs/briefs/t72-extract-parse.md`: "Consumers", D3, D5, Task 2's
  shared-layer rules);
- `TswapCore/Yaml/YamlSource.cs`, `TswapCore/Yaml/SpanRecordingScanner.cs`, and `TswapCore/Extract/YamlScalarReader.cs`
  (`Read` `:18-36`, `ParseFailure` `:49-52`, `Walk` `:80-170`): `MarkerYaml` (D5) follows the same pattern;
- `TswapCore/Apply.cs`:
  - the regexes `:10`, `:14`, `:16`, `:17`, `:20`, `:23`;
  - `ApplySecrets` `:33-34`;
  - `ApplySecretsReporting` `:45-168`: its #311 refusal `:69-77`, the unknown-marker refusal `:79-82`, the "not
    found" text `:95` and the "already populated" warning `:159-162`;
  - `EscapeForDoubleQuotes` `:216-233`, `IsControlCharacter` `:205-206`;
- the secret lookup:
  - `TswapCore/ISecretLookup.cs:10-37`, including the default method `HasDiscardedValue` at `:36`;
  - `TswapCore/Models.cs`: `SecretsDb` `:278`, `Secret.Fields` `:247`;
  - `TswapCore/VaultView.cs`: `Fields` `:107`;
  - `TswapCore/Totp/CommandValues.cs:17`;
- `check`: `TswapCore/Check.cs` (`:8`, `:15`, `:24-53`, `:144`, `:152-183`),
  `TswapCli/Commands/CheckCommand.cs:13-129`, `TswapCli/CliJson.cs` (`:19`, `:59`);
- `TswapCli/Commands/RunCommand.cs` (`:222`; `ReadSource` `:507-526`) and `TswapCli/Commands/ApplyCommand.cs:32-38`;
- the commands that write values:
  - `TswapCli/Commands/CreateCommand.cs`: `:11`, `:83-106`, `:129-143`, `:153-165`;
  - `RotateCommand.cs:18-78`, `IngestCommand.cs:12-70`, `AddCommand.cs:20-58`, `ImportCommand.cs:110-133`,
    `RestoreCommand.cs:25-50`;
  - `TswapCli/SecretRotation.cs:59-66`;
  - `TswapCli/ValueCommandFields.cs`: `:59-111`, `:125-164`;
- the vault writer:
  - `TswapCore/VaultWriter.cs`: `ReadCurrentValue` `:70-83`, `Fields` `:143-148`, `Restore` `:173-200`;
  - `TswapCore/RecordVaultStore.cs:180`: `ValueDecrypted`, the decryption seam;
- `TswapCore/Fields/FieldRules.cs` (`:24-25`, `:83-100`; `Escape` `:173`) and `TswapCore/Fields/FieldSet.cs:64`;
- `TswapCore/Validation.cs` (`Printable` `:63`, `MaxGeneratedLength` `:133`, `ValidateLength` `:189-195`) and
  `TswapCli/ValueWarnings.cs`;
- the tests:
  - `EvilValues.cs:73`, `CreateCommandEntropyTests.cs`, `ApplyTests.cs`;
  - `RunFileTokenTests.cs`: `:704-726`, `:1083`;
  - `Totp/RunTotpTests.cs:401`, `FieldTokenRefusalTests.cs:136-155`, `WriteCommandDecryptionTests.cs:40-52`;
  - `Docs/CommandReferenceTests.cs:45-56`;
  - T72's `TswapTests/Yaml/YamlSourceTests.cs` and `TswapTests/StaticSeamCollection.cs` (the seam collection);
- `docs/commands.md`: the generated block `:570-852`, the fields table `:296-302`;
- `docs/security-model.md`, "Files with secrets" `:459-510`;
- the YAML specs D9 cites: YAML 1.2.2 section 10.3.2, and yaml.org/type `int`, `float`, `bool`, `null`, `timestamp`,
  `merge`, `value` and `binary`.

**Rules.**
- One commit per task, test first.
- A break-it-once check for each key test: name in the commit message which line you changed and which test failed.
- Run `./runtests.sh --unit` after each task, and the full `./runtests.sh` at the end.
- No hardware suites, `ykman`, `sudo`, real YubiKeys or `~/.config/tswap`.
- Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Commit with explicit paths.
- No push, merge or rebase.
- Stop and report when the brief can't be built as written.

**No existing test's assertion changes** ("Existing tests"). If one fails, stop and report.
- No message, and no custom test failure text, contains a secret value or anything derived from one: its length,
  prefix, hash, characters or resolved type.
- Tests use `TestTime.Fixed` or a fake `TimeProvider`, never the real clock, and no sleeps.
- In test data, a non-ASCII or invisible character is written as a `\uXXXX` escape, never raw. The exceptions are the
  notation `⏎` (LF), `␍⏎` (CRLF), `…`, `×` and `→`, and the characters of tswap's own output (`✓`, `✗`, `⚠`, `—`).

**Test first, every task:** write the task's tests, run them and quote the failures in your report, then write the
code. A test that pins behaviour that already holds passes as soon as it is written; its break-it-once mutation is then
the evidence.

## What is wrong (evidence)

1. **The fill writes every value quoted, so a value that isn't a string comes back as one.**
   - `Apply.ApplySecretsReporting` (`Apply.cs:45-168`) is the one fill path, behind both `apply`
     (`ApplyCommand.cs:38`) and `run … {{@file}}` (`RunCommand.cs:222`).
   - A `""` placeholder, or no placeholder, is filled double-quoted (`:117-139`, `:144-156`).
   - A `''` placeholder is filled single-quoted, but switches silently to double quotes when the value holds a
     control character (`:130-131`).
   - So with `1234`, `pin: ""  # tswap: pin` becomes `pin: "1234"` (spike, section 1, "Types change"). Extract (B3)
     can't convert a plain or single-quoted value exactly until the marker says how to write it (#171 decision 4).
2. **A space-separated word would not fail closed.**
   - `AnyMarkerRegex` (`Apply.cs:14`) ends a marker at white space, so 0.3.3 fills `# tswap: pin plain`
     double-quoted.
   - A colon-joined word (`pin:plain`) is refused by 0.3.3 (`Apply.cs:79-82`, `ValidMarkerTail` `:17`).
   - The design's table ("Colon-joined words") and approval 1 fix the colon form.
3. **Text identity isn't type identity.**
   - A plain `0123` reads as octal 83 in YAML 1.1 and as 123 in 1.2.
   - `yes` is a boolean in 1.1 and a string in 1.2. `~` is null in both.
   - A fill that reproduces only the text can still change what the reading program gets (GLM r1 C2, MiMo r1 C1).
   - Ruling R3: a `plain` fill checks the value's type under both schemas against the record field `plain-type`.
4. **`check` doesn't read suffixes.** `Check.MarkerRegex` (`Check.cs:8`) matches `pin` inside `pin:bogus`, so
   `check` reports OK for a marker that `apply` refuses.
5. **`rotate` and `create` can't keep a value plain-safe.** Both draw from one 76-character set,
   `a-zA-Z0-9!@#$%^&*()-_=+` (`CreateCommand.cs:11`), so a value can start with `-`, `#`, `&`, `*`, `!`, `%` or `@`,
   which P4 refuses as a plain value's first character. (The set has no `:`; MiMo r4 2.)

## Owner decisions and rulings this brief builds on (2026-12-04)

1. **#171 decision 4 and approval 1:** marker words are colon-joined (`pin:plain`, `pin:previous:plain`). `plain`
   writes unquoted only when the text re-parses as exactly one plain scalar with the same text; otherwise it refuses.
2. **#171 decision 3:** the YAML parser is accepted (YamlDotNet, +0.9 MB per binary).
3. **Ruling R3** (the design's "`plain-type`" section, as of ad39a01):
   - The field `plain-type`, written `<YAML 1.2 type>/<YAML 1.1 type>`, replaces the draft's `charset`.
   - Its parts are `str`, `int`, `float`, and `timestamp` in the 1.1 part only. `null`, `bool`, `merge` and `value`
     can never be recorded.
   - A `plain` fill resolves the value under both schemas and refuses unless both types equal the secret's
     `plain-type`.
   - It also refuses a leading-zero integer (`[-+]?0[0-9]+`, `08` and `09` included), and a secret without
     `plain-type`.
   - The design's table sets the rule for each write path.
4. **Owner brief decision, YamlDotNet in Renovate: done by T72.** YamlDotNet is in Renovate's security-critical,
   never-automerged rule (`renovate.json5:109`, `:118`), and the sanctioned test lists it
   (`ReleasePackagingTests.cs:1938`). T73 changes neither.
5. **Owner brief decision 4, generation ranges.** The owner first ruled on `charset`; that field is **superseded by
   R3**. The owner-accepted generation ranges carry over to `plain-type`:
   - `int/int`: 1-15 digits, never a leading zero, default 15;
   - `str/str`: a letter-led ASCII alphanumeric value of 8-4096 characters, default 32;
   - `rotate` without a length refuses when the current value's length is out of range, and never prints that
     length. The owner accepts what this refusal shows: that the length is below or above the range (GLM r1 M19).
6. **Controller ruling (2026-12-04), JSON:**
   - `json` is a B2 word, required on every JSON marker.
   - T73 adds it to the grammar, the engine choice, `check` and the old-version proof.
   - **B4 builds the JSON fill.** Until then, every JSON file that holds marker-shaped text is refused loudly (D3).

## Design decisions

**D1. The marker grammar (parser-first).**

How the marker text is found:
- `AnyMarkerRegex` finds it: `#\s*tswap\s*:\s*([a-zA-Z0-9_-]+(?::[^\s#]*)*)` (`Apply.cs:14`, unchanged).
- Its group 1 is the **tail**. The tail ends at white space or at `#`. White space here is .NET `\s`: space, tab,
  line breaks, U+00A0, U+0085, U+2028, U+2029 and the other `Z*` characters.
- Every marker scan is **per line**, as `Apply.cs:58-64` and `Check.ScanFile` scan. The content is split on `\n`,
  ignoring a `\r` before it, so a match never spans a line break (MiMo r1 I6, GLM r1 M7).
- The #311 dotted check (`DottedMarkerRegex`, `:16`) still runs first on each line and keeps its messages.
- `AnyMarkerRegex`, `DottedMarkerRegex` and the prefix `#\s*tswap\s*:` (the design's **marker-shaped text**) move,
  with their patterns unchanged, to `MarkerSyntax` as the `internal static` members `AnyMarker`, `DottedMarker` and
  `MarkerShaped`. `Apply` and `Check` use them; the frozen copy (Task 2) keeps its own.
- **A JSON marker's tail is never read from its line.** `[^\s#]` takes the closing quote and what follows it, so the
  line `"k": "# tswap: pin:json",` gives the tail `pin:json",`, an unknown part. In a JSON file a marker is a string
  token whose decoded value starts with marker-shaped text (the design's definition), and its tail is read from that
  decoded value (D3, D8).

`MarkerSyntax.Parse` reads the tail:
- **Precondition:** `Parse` is only ever given an `AnyMarker` match's group 1, or `{tail}:{word}` built from one
  when D2 tests a suggestion, so part 0 is a name, `[a-zA-Z0-9_-]+`. Marker-shaped text with no `AnyMarker` match (`# tswap: :plain`, `# tswap: ?x`) never reaches
  `Parse`: D3.2 and D8 refuse it themselves (MiMo r5 I1).
- Split the tail on `:` (ordinal). Part 0 is the name.
- Part 1 is the suffix when it is `previous`, `totp` or `discarded` (ordinal, lower case).
- Every later part is a **word** from the closed allow-list `MarkerSyntax.Words`, in the design table's order: `json`,
  `plain`, `single`. Words may come in any order; `Format` writes them in allow-list order.
- Refusals are decided **left to right**, and the first failing part gives the reason:
  - an empty part;
  - a suffix after a word, or a second suffix;
  - a part that is neither a suffix nor a word;
  - a repeated word.
- Then the conflicts, over the whole tail: `plain` with `single`, `json` with `single`, and the suffix `totp` with
  `plain`. The last is my call, fail-closed (GLM r4 M2): a TOTP code starting with `0` (one in ten,
  `RunTotpTests.cs:167` shows `050471`) is a leading-zero integer, which every `plain` fill refuses (D9), so
  `:totp:plain` would fail one fill in ten at random. It is refused every time instead; the conflict text names
  `'totp' and 'plain'`. `:totp:single` and a wordless `:totp` fill every code.
- The grammar leaves room for B5a and B5b: they add their words to `Words` and their conflicts to the table. **No
  other code path names a word.**

| Tail | Result |
|---|---|
| `pin`, `pin:previous`, `pin:totp`, `pin:discarded` | wordless: today's fill, unchanged |
| `pin:plain`, `pin:single`, `pin:previous:plain`, `pin:totp:single`, `pin:discarded:single`, `pin:json`, `pin:json:plain`, `pin:plain:json` | worded |
| `pin:`, `pin::plain`, `pin:plain:`, `pin:previous:` | refused: an empty part |
| `pin:plain:previous`, `t:previous:totp`, `pin:totp:discarded`, `pin:plain:single:previous` (left to right, the suffix is decided first) | refused: a suffix out of place |
| `pin:Plain`, `pin:PLAIN`, `pin:JSON`, `pin:Previous`, `pin:literal`, `pin:node`, `pin:indent2`, `pin:bogus`, `pin:plain.x`, `pin:pIain`, `pin:plain,`, `pin:plain\u200B`, `pin:1` | refused: an unknown part |
| `pin:plain:plain` | refused: a repeated word |
| `pin:plain:single`, `pin:single:plain`, `pin:json:single`, `pin:totp:plain`, `pin:totp:json:plain` | refused: conflicting words |
| `pin plain`, `pin :plain`, `pin : plain`, `pin\uFF1Aplain` | tail `pin`, wordless, plus the space-form warning (D2) |
| `pin:plain#note`, `pin:plain see docs` | worded; the rest of the line is a note and is ignored |

What else the marker text can hold:
- A second marker on a line is a second match, judged on its own as today. The new engine refuses it (D4.3).
- Text after the tail is a note and is ignored, apart from D2's warning.
- A marker can't contain a line break.
- The prefix keeps today's rules: `#\s*tswap\s*:\s*`, case-sensitive. `# TSWAP: x` and `# tswap: :plain` stay
  invisible to the line and YAML engines, as today (out of scope). In a JSON file, `# tswap: :plain` is marker-shaped
  text: `apply` sends the file to the JSON path (D3), which refuses it with D2's unknown-part reason. `run` refuses
  it earlier, with today's "has no '# tswap:' markers" text, because `ReadSource` gates on `Apply.HasMarkers`, whose
  `MarkerRegex` needs a name (`RunCommand.cs:507-526`; MiMo r4 4). Both refuse; Task 4 has a row for each.

**D2. Refusal and warning texts.**

The refusal for a malformed tail keeps today's text as its first sentence and adds one reason sentence. The tests
that assert today's text use `Contains`, so they don't change: `RunTotpTests.cs:401`, `RunFileTokenTests.cs:709`
and `:1083`.

```
Unknown marker '# tswap: {Printable(tail)}' (line {N}): the suffixes are ':previous', ':totp' and ':discarded'. {reason}
```

| Reason | Text |
|---|---|
| empty part | `Every ':' must be followed by a suffix or a word.` |
| suffix out of place | `One suffix at most, right after the name.` |
| unknown part | `After the name and suffix come marker words, lower case and joined with ':': {Words, as 'json', 'plain' and 'single'} (# tswap: NAME:plain, # tswap: NAME:previous:single).` |
| repeated word | `Each word may appear once.` |
| conflicting words | `'{a}' and '{b}' can't be combined.` (the first conflicting pair, in table order) |

**The space-form warning** (my call). It is a warning, not a refusal: free text after a marker is legal today, and
refusing it would break files that work now. Both engines give it when the text right after the tail is, in order:
1. a separator, either white space (`\s`, at least one) followed by an optional `:` or `\uFF1A`, or `\uFF1A`
   directly (GLM r2 I1, MiMo r2 M1);
2. optional white space;
3. a word equal, ignoring case, to one of `MarkerSyntax.Words`, ending at white space, `#`, `:` or the end of the
   line.

The warning, on `warnings`:

```
Warning: line {N}: '# tswap: {tail}' is followed by '{word as written, Printable}', which isn't read: marker words are joined to the marker with ':'{suggestion}.
```

- `{suggestion}` is ` (# tswap: {tail}:{word lower-cased})`, given only when `Parse` accepts the tail
  `{tail}:{word lower-cased}` (MiMo r3 minor 8).
- Otherwise it is empty. For `# tswap: pin:plain  single sign-on`, `pin:plain:single` would conflict, so there is
  no suggestion (GLM r2 M4).
- The fill goes on; the word is not applied.
- Only allow-list words are named (GLM r1 M8; MiMo r1 I3).

**D3. Which engine fills a file.**

`Apply.ApplySecrets` and `ApplySecretsReporting` gain a last optional parameter, `string? fileName = null`.
- `apply` passes its path (`ApplyCommand.cs:38`), and `run` passes `source` (`RunCommand.cs:222`).
- Null means not JSON.
- Tests and callers that pass nothing keep compiling.

`MarkerSyntax.UsesWords(content)` is true when any line has an `AnyMarker` match whose tail `Parse` accepts with
at least one word. A **JSON file** is a `fileName` for which `CommentlessFiles.ByName(fileName)?.Format == "JSON"`.

**Ruling (controller, 2026-12-06): JSON files are the JSON family, by T75's name rules.** `tocomment` and the fill
decide by one rule: any part after the first `.` of the file name (never its folders) that is `json`, `jsonc`,
`json5`, `jsonl`, `ndjson` or `json-seq`, ignoring case, unless the name ends in `.yaml` or `.yml`
(`CommentlessFiles.cs:17`, `:37-51`). So `x.json`, `X.JSONC`, `x.json5`, `events.jsonl`, `x.ndjson` and
`values.json.tmpl` are JSON files; `x.yaml` and `x.json.yaml` are not. A JSON-family file is **never** filled by the
line engine: one that isn't JSON as `JsonScalarReader` reads it (comments and trailing commas allowed: JSON5, JSONL
with more than one value, a template) is refused with step 1's not-valid text. This replaces the design's
"`.json`, `.jsonc`" (fail-closed; "Design follow-up").

The design's engine choice:

- **A JSON file whose text holds marker-shaped text (`MarkerShaped`) on any line** goes to the JSON path. Nothing is
  filled on this path in T73; it chooses the most useful refusal, in this order. It has no size cap, by design: it
  fills nothing, and the reader is linear in the file (MiMo r4 5). B4 adds the cap with the JSON fill.
  1. **Read** the file with `JsonScalarReader.Read` over `Encoding.UTF8.GetBytes(content)`; the byte array is zeroed
     when the read returns. The reader never throws and keeps no message (T72 D5). Its failure gives J1 (`parse-error`),
     J2 (`too-deep`) or J3 (`internal-error`), from the table below.
  2. **Markers.** A JSON marker is a string scalar, key or value, whose decoded `Value` (non-null) has a
     `MarkerShaped` match at index 0 (the design's definition). For each, in file order, matched against its decoded
     value, never its line (D1):
     - the #311 dotted check first, `DottedMarker` at index 0, with `Apply.cs:69-77`'s text and the scalar's line
       (MiMo r3 I3);
     - then `AnyMarker` at index 0. When it doesn't match (`# tswap: :plain`), D2's refusal with the unknown-part
       reason, `{tail}` being the text after the prefix and its white space, up to the next white space or `#`;
     - then `Parse`: D2's refusal;
     - then a marker without `json`: J4, or J5 when `Parse` refuses the tail `{tail}:json` (a `single` word
       conflicts).
  3. Then the whole file is refused with J6. This also catches marker-shaped text that is no marker: inside a longer
     string (`"use # tswap: x"`) or in a JSONC comment.

  **The JSON-path texts. Ruling (controller, 2026-12-06): pinned as written here.** `{file}` is
  `Validation.Printable(file name)`, `{tail}` is `Validation.Printable(tail)`; in J1 and J2, ` (line {L})` is left out
  when the reader gives no line.

  | Id | When | Text |
  |---|---|---|
  | J1 | `parse-error` (the design's text, GLM r4 M7) | `{file} isn't valid JSON (line {L}), so its markers can't be filled. Make it JSON, or give it an extension tswap fills line by line.` |
  | J2 | `too-deep` | `{file} nests deeper than 64 levels (line {L}), so its markers can't be filled.` |
  | J3 | `internal-error` | `{file} couldn't be read as JSON, so its markers can't be filled.` |
  | J4 | a marker without `json` (the design's text) | `'# tswap: {tail}' in a JSON file needs the json word: "# tswap: {tail}:json" (line {N}).` |
  | J5 | the same, when `{tail}:json` doesn't parse | `'# tswap: {tail}' in a JSON file needs the json word (line {N}).` |
  | J6 | every JSON file that reaches step 3 (until B4) | `{file}: this version of tswap doesn't fill JSON markers yet; nothing was filled.` |

  B4 replaces step 3 with the JSON fill. This is a behaviour change the design sanctions ("What this changes"):
  - today a wordless JSON marker (`"k": "# tswap: x"`) is skipped as "already populated" with exit 0;
  - today a JSON-family file holding `tocomment`'s `""  # tswap: x` form, a JSON5 or JSONL file, or a template such
    as `values.json.tmpl` is filled by the line engine. Each is now refused with step 1's not-valid text, or, when it
    reads as JSON, by steps 2 and 3.
  - **For the release notes** (the user-visible consequence): `apply` and `run {{@file}}` refuse every file whose name
    marks it JSON-family (`.json`, `.jsonc`, `.json5`, `.jsonl`, `.ndjson`, `.json-seq`, or a `.json` part such as
    `values.json.tmpl`) that holds `# tswap:` text: until B4 fills JSON, nothing in such a file is filled, and a file
    that isn't JSON is told so. `tocomment` has refused these names since 0.3.4 (T75, #496), so markers in them were
    written by hand or by an older `tocomment`; the way out is a YAML file, or a `{{name}}` token.
- **Otherwise, when `UsesWords` is false:** today's line engine runs, with three changes:
  - `ValidMarkerTail.IsMatch` (`:80`) becomes "`MarkerSyntax.Parse` accepts it with no words". This is identical on
    every tail it accepted or refused before; only the refusal text gains its reason sentence.
  - Its refusal is D2's text.
  - It gives D2's warning.

  An accepted worded tail can't reach this engine once the dispatch exists. Between Tasks 2 and 4 it is refused with
  the reason `Marker words aren't filled by this engine.` (GLM r1 M9). CRLF is still turned into LF (`:58`).
- **Otherwise:** the YAML engine (D4) fills the whole file, wordless markers included.

So a file with no marker words that isn't a JSON-family file holding markers is decided exactly as today (MiMo r2
M8). Helm templates under YAML names and `.env` files without words keep working.

**D4. The YAML engine.**

Input is the file's decoded text. `File.ReadAllText` drops a UTF-8 BOM; a BOM still in the string is handled by
`YamlSource.WithoutBom` and kept in the output.
- "Byte for byte" below means the decoded text. `run` writes its copy as UTF-8 without a BOM, as today (GLM r1 M17).
- The engine returns text and writes no file. `apply` prints it (`ApplyCommand.cs:38-39`) and `run` writes its private
  copy (`RunCommand.cs:222`) exactly as today: the same owner, mode and atomicity (MiMo r3 checklist 1).
- Nothing is filled, written to the warnings writer or reported unless every step passes. Resolving a token through
  `CommandValues` can still print its conflict warnings (names only) to stderr as it resolves, as today
  (`CommandValues.cs:104`, `ConflictWarnings.cs:35`; GLM r4 M4).
- A refusal is a `TswapException`. The exception is today's "not found" text, which keeps its type (`Apply.cs:95`;
  GLM r1 M10).
- Every `{tail}` and file name in a message goes through `Validation.Printable` (GLM r1 M6).

0. **Size.** More than 4 MiB of text (4 × 1,048,576 characters), the design's cap for the files extract reads (GLM r1
   M18):
   `The file is larger than 4 MiB, too large for marker words; nothing was filled.`
1. **Read** with `MarkerYaml.Read` (D5), which refuses, with one of these texts:
   - Not valid YAML, with the position from the `YamlException`'s `Start`:
     `Line {L}, column {C}: the file isn't valid YAML, so its marker words can't be filled; nothing was filled.`
     Without a position (both marks `Mark.Empty`, or an exception that isn't a `YamlException`, as
     `YamlScalarReader.ParseFailure` decides, `:49-52`):
     `The file isn't valid YAML, so its marker words can't be filled; nothing was filled.`
   - Deeper than `YamlSource.MaxDepth`: `Line {L}, column {C}: the file nests deeper than 64 levels; nothing was filled.`
     Without a position (an implicit pair in a flow sequence has `Mark.Empty`, `YamlScalarReader.cs:147-153`):
     `The file nests deeper than 64 levels; nothing was filled.`
   - The comment pass returns null, the walk faults, or the parse ends without `StreamEnd` (T72's `internal-error`
     cases): `The file's YAML couldn't be read completely, so its marker words can't be filled; nothing was filled.`
   - The parser's message is never shown, and no exception is kept as `inner`.
   - `key: ""# tswap: x:plain` (no space before `#`) is not valid YAML, so it is refused here. Today's engine inserts
     the space instead.
2. **Markers are comments.** A marker comment is a comment from `MarkerYaml.Read` (T72's `ScanComments`) that:
   - **follows content on its line:** the text from the start of the comment's line to its `Start` holds a character
     other than space and tab. The line starts after the last LF, CR, U+0085, U+2028 or U+2029 before `Start` (the
     breaks YamlDotNet counts, as T72 checked). This is tswap's own rule, decided from the text; `IsInline` is never
     used for it, because the library reports false for some comments after content (T72's row F5);
   - has source text (`text[Start..End)`) matching `^#\s*tswap\s*:\s*`;
   - is where its line's first `AnyMarker` match starts.

   For each marker comment, in file order: the dotted check (`Apply.cs:69-77` text), then `MarkerSyntax.Parse`
   (D2's refusal), then the `json` check:
   `Line {N}: '# tswap: {tail}': ':json' marks a JSON file's marker; this file is read as YAML, so nothing was filled.`
   This whole step runs before step 3 (GLM r2 M3).
3. **Safety net, shape-independent.**
   - Every `AnyMarker` and `DottedMarker` match, on every line, must start exactly where a marker comment starts.
   - Each marker comment must hold exactly one match (the design's "Several markers on one line").
   - Otherwise:
     `Line {N}: '# tswap:' text that isn't a marker comment after a value (inside a value, a second marker in one comment, or a comment on its own line); nothing was filled.`

   This covers marker-shaped text in quoted or block values, in comments after prose and on comment-only lines,
   whatever the layout.
4. **Target** (the design's default position, today's `EmptyValueRegex` form, `Apply.cs:20`).
   - The comments-off parse has no comment events, so the target is found by position: the scalar node with the
     greatest `End` that is not after the comment's `Start` (on a tie, the later one in event order). It must be:
     - a mapping **value**, not a key;
     - style `DoubleQuoted` or `SingleQuoted`, value `""`, with no anchor and no tag;
     - inside a mapping (its `Parent` node, D5) whose `MappingStart` style is `Block`.
   - The text on its line before its token must end in `:`, followed only by spaces or tabs. That covers `key: ""`,
     `- key: ""` and `? k⏎: ""` (GLM r1 I2).
   - Only spaces and tabs lie between the token's end and the comment's start, so no line break and no other node
     (GLM r1 M5).
   - Otherwise:
     `Line {N}: '# tswap: {tail}' must follow an empty quoted value after 'key:' on its line (key: ""  # tswap: {tail}); nothing was filled.`
   - By design, this refuses:
     - an unquoted placeholder (`key:  # …`; its empty plain scalar has no token, and its zero-width event span
       `[4,4)` comes before the comment, D5's probe);
     - a non-empty value. Today that is "already populated", skipped with a warning (`:159-162`; MiMo r1 M3).
     - a sequence entry, an anchor or tag, a value on its own line, or a flow collection (B5b);
     - a `KEY=""` line. YAML parses `KEY=""` as one plain scalar, so `""` is no token. The design's `=` default
       position therefore applies only in today's line engine: a file whose markers carry words is read as YAML
       (GLM r1 I2).
5. **Values.** In file order, each marker's secret is resolved exactly as today: the "not found", unreadable and "no
   previous value" texts and `ResolveToken` (`:84-103`). Then its text is formed. For `plain`, steps 1 and 2 below
   (the `plain-type` field, metadata only) run **after** the "not found" and "no previous value" checks and
   **before** `ResolveToken` decrypts the value, so a missing secret still gets today's text and a marker refused for
   its field decrypts nothing (brief T16-S2's rule; GLM r4 M11, MiMo r5 M3).
   - **No word:** exactly today's fill for that placeholder (design: wordless markers keep their quote character).
     - `""` gives `"` + `EscapeForDoubleQuotes(value)` + `"`. `Apply.EscapeForDoubleQuotes` (`Apply.cs:216`, private
       today) is made `internal` and called by `MarkerFill` and the invariant test, never copied (GLM r4 M5).
     - `''` gives single quotes with `''` escaping, or double quotes when `HasControlCharacter(value)` (`:130-132`).
   - **`plain`**, in this order:
     1. The secret's `plain-type` (`ISecretLookup.FieldValue(name, "plain-type")`, D9) must exist:
        `Line {N}: '# tswap: {tail}': '{name}' has no plain-type field, so its value can't be written unquoted; nothing was filled. Set it with 'tswap field set {name} plain-type=…' (docs/commands.md, "Marker words").`
     2. It must be valid (`YamlTypes.TryParsePlainType`):
        `Line {N}: '# tswap: {tail}': '{name}' has the field plain-type '{FieldRules.Escape(v)}', which tswap can't read, so its value can't be written unquoted; nothing was filled. Fix it with 'tswap field set {name} plain-type=…'.`
        (GLM r2 M2)
     3. `YamlTypes.FitsPlain(value, plainType)` (D6, D9) must hold, for the value the token names (`:previous` included,
        as the design says).
     4. The text is the value itself.
   - **`single`:** `MarkerFill.SingleSafe(value)` (D6) must hold. The text is `'` + `value.Replace("'", "''")` + `'`.
     It is never double quotes.
   - The `plain` and `single` refusals each have one text, whatever the reason, so nothing about the value is said:
     - `Line {N}: '# tswap: {tail}': the value of '{token}' can't be written exactly as a plain YAML scalar of its plain-type ({plain-type}) in both YAML 1.2 and 1.1, so nothing was filled. Drop ':plain' to fill it quoted ('single' always reads as a string), or store a value of that type.`
     - `Line {N}: '# tswap: {tail}': the value of '{token}' can't be written exactly as a single-quoted YAML scalar (no line breaks, tabs or control characters), so nothing was filled. Drop ':single' to fill it double-quoted.`
   - The lone-surrogate and U+FEFF refusals belong to the two worded forms (D6, P2 and S1). A wordless marker keeps
     today's fill exactly (MiMo r2 I2).
6. **Write** each text over its placeholder's token span, last span first. Everything else is kept, line endings
   included: this engine does **not** turn CRLF into LF.
7. **Verify (D7).** When the whole fill fails `Verify`, the engine finds the culprit (GLM r2 M2).
   - It verifies again with one target filled at a time, in file order, and names the first marker whose fill alone
     fails.
   - If none fails alone, it names the first marker in file order.
   - The refusal text: the `plain` or `single` text above for a worded marker; otherwise
     `Line {N}: filling '# tswap: {tail}' changed the file's structure; nothing was filled.`
8. **Only then**, in file order:
   - the space-form warnings;
   - the burned warnings, with today's text (`:133-134`);
   - the report rows for `run`'s redaction: `(token, value, written)`, as today's `Report` (`:50-57`). `written` is the
     text without its outer quotes: for `plain` the value, for `single` the `''`-escaped text, for double quotes the
     escaped text.

**D5. The YAML layer is T72's; T73 consumes it.** T73 defines nothing in `TswapCore/Yaml/`. It adds one internal
helper, `TswapCore/Markers/MarkerYaml.cs`, which reads in T72's two passes:

```csharp
namespace TswapCore.Markers;

/// <summary>One parsing event, comments never among them. Start/End: a scalar's token span (TryFindScalar with the
/// event's Start.Index and End.Index; the event span would include anchors and tags). A scalar with no token follows
/// T72's rule (YamlScalarReader.cs:247-261): with properties (`key: &a`), zero-width where its last property token
/// ends; otherwise its event's zero-width span, clamped to the text's length. Any other event: its own marks.
/// UTF-16 code units of the text given (the BOM offset added).
/// Line: 1-based, of Start. Parent: the index in Nodes of the enclosing MappingStart or SequenceStart, -1 at document
/// level.</summary>
internal sealed record MarkerYamlNode(ParsingEvent Event, int Start, int End, int Line, int Parent);

/// <summary>One comment from YamlSource.ScanComments: Start/End in the text given (the BOM offset added), Line 1-based,
/// IsInline the library's value (compared by D7, never decided on).</summary>
internal sealed record MarkerYamlComment(int Start, int End, int Line, bool IsInline);

internal sealed record MarkerYamlDocument(IReadOnlyList<MarkerYamlNode> Nodes, IReadOnlyList<MarkerYamlComment> Comments);

internal static class MarkerYaml
{
    /// <summary>
    /// YamlSource.WithoutBom; YamlSource.Open (comments off); every event read into Nodes, counting open mappings and
    /// sequences: the MappingStart or SequenceStart that would make them YamlSource.MaxDepth + 1 throws D4.1's depth
    /// refusal. Then, only after that walk ended at StreamEnd without a failure, YamlSource.ScanComments over the same
    /// BOM-stripped text: null throws D4.1's incomplete-read refusal. Every exception is caught where it is raised and
    /// turned into one of D4.1's texts, as YamlScalarReader does (Read :18-36, Walk :80-170), with the same event bound
    /// (8 x length + 64; past it, the not-valid text without a position). Throws TswapException only.
    /// </summary>
    public static MarkerYamlDocument Read(string text);
}
```

`Read` parses the text once with comments off and scans its comments once; `Verify` (D7) calls it again for the filled
text. `MarkerYaml.cs` names YamlDotNet only in `using YamlDotNet.Core;` and `using YamlDotNet.Core.Events;` lines, and
never names `Scanner` (T72's guards). The empty-scalar rule needs `YamlScalarReader.LastProperty`
(`YamlScalarReader.cs:291-301`), which is `private` in `TswapCore/Extract/`, where T73 changes nothing: `MarkerYaml`
holds a copy of it, named in a comment as T72's (GLM r5 M3).

My probe (YamlDotNet 18.1.1, the version on main, 2026-12-06: `YamlSource.Open`'s comments-off parse, and a
`skipComments: false` Scanner standing in for `ScanComments`, which records the same tokens):
- `pin: ""  # tswap: pin:plain` gives the scalars `[0,3)` and `[5,7)` DoubleQuoted, and the comment `[9,27)`, line 1,
  `IsInline` true.
- `pin: 1234  # tswap: pin:plain` (filled) gives the comment `[11,29)`, `IsInline` true.
- `- k: ""`, `? pin⏎: ""`, a nested `b: ""` and `"a#b": ""`, each followed by `  # tswap: …`, give the comment
  `IsInline` true. A comment alone on its line (`# tswap: pin:plain`) gives `IsInline` false, and so does the comment
  `[8,26)` of `[a, b]  # tswap: pin:plain`, which follows content (as T72's row F5); under `k: [a, b]` it is true.
- `pin: ""  # tswap: pin:plain␍⏎x: y␍⏎` gives `x` at `[29,30)`, line 2; the comment ends at 27, before the CR.
- `pin: ""# tswap: pin:plain` is a parser error at 1:8.
- `pin:  # tswap: x` gives an empty plain scalar with the zero-width span `[4,4)`, before the comment `[6,16)`.
- `- ""  # tswap: x` gives a scalar in a `SequenceStart`.
- `a: ""  # tswap: a:plain # tswap: b` and `k: ""  # note # tswap: pin:plain` are each **one** comment.
- `k: |⏎  # tswap: o⏎j: ""  # tswap: pin:plain⏎`: the `# tswap: o` line is inside the literal scalar `[3,18)`; there
  is one comment, `[25,43)`.
- Written plain, as `pin: V  # tswap: pin:plain`:
  - `a #b` re-parses as `a` plus the comment `#b  # tswap: pin:plain`;
  - `x: y`, `- x`, `%x`, `@x` and `` `x `` are parse errors;
  - `x\u0085y` and `x\u2028y` are line breaks (a parse error at 2:1);
  - `?x`, `:x`, `-x`, `a,b[c]{d}` and `a\tb` re-parse as one plain scalar with the same text.

**D6. Plain-safe and single-safe** (parser-first).
- The sources: YAML 1.2.2's `ns-plain-first`, `ns-plain-safe(c)`, `nb-ns-plain-in-line` and `c-printable`, YAML
  1.1's line breaks, and the design's refusal row ("`plain-type` (B2)").
- Both are pre-filters; D7's re-parse decides. A value both pass can still be refused, never the other way round.

`MarkerFill.PlainSafe(v)` is for block context only, since B2 fills only block-mapping values:
- **P1:** not empty.
- **P2:** no character with `Apply.IsControlCharacter`, no U+FEFF and no lone surrogate (`UnicodeText.FindLoneSurrogate`).
  `IsControlCharacter` covers C0 (tab, CR and LF included), DEL, C1 (U+0085 included), U+2028, U+2029, U+FFFE and
  U+FFFF.
- **P3:** neither the first nor the last character is white space (`char.IsWhiteSpace`). YAML trims spaces, and a
  parser that counts U+00A0 as a space would differ.
- **P4:** the first character is none of the YAML 1.2 `c-indicator`s: `- ? : , [ ] { } # & * ! | > ' " % @` and the
  backtick.
  - The spec allows `-x`, `?x` and `:x`, and the probe shows they re-parse.
  - The design's refusal row names a leading `-` and `?`. Refusing a leading `:` as well is **my call, fail-closed**,
    beyond the design's row (MiMo r2 M3).
  - A value like `-abc` is filled single-quoted instead.
- **P5:** no `#` after a white-space character (`char.IsWhiteSpace`), no `:` before one, and no `:` at the end
  (GLM r2 M8: white space as P3 defines it, not only the space).

Flow indicators inside a value (`a,b[c]`) are allowed: in block context they are plain-safe in YAML 1.1 and 1.2.

`MarkerFill.SingleSafe(v)` is P2 alone, and the empty value is allowed (`''`). Tab is refused although YAML 1.2
allows it in quotes, as today's engine treats it (`:130-131`).

**D7. Verification (shape-independent).** Read the filled text with `MarkerYaml.Read`. Any refusal from that read is
a failure: `Verify` catches it and drops its text. Then compare the filled text's nodes and comments with the
original's (MiMo r1 I5, GLM r1 M16):
- **(a) Events:** the same count and, pairwise, the same event type.
- **(b) Scalars:**
  - the same `IsKey`, anchor, tag and start line;
  - every scalar that wasn't a target has the same value and style;
  - each target has the stored value (ordinal) and the written style (`Plain`, `SingleQuoted` or `DoubleQuoted`);
  - for `plain`, the target's source text `filled[Start..End)` equals the value.
- **(c) Collections and aliases:** `MappingStart` and `SequenceStart` keep their style, anchor and tag; `AnchorAlias`
  keeps its name.
- **(d) Comments:** the same count and, pairwise, the same source text (`text[Start..End)`), line and `IsInline`.
  `IsInline` is the library's value, compared as it is; D5's probe shows a fill keeps it.
- **(e) Untouched text:** with the placeholder text put back over each written span, the result equals the original
  (ordinal). This also catches a line-ending change inside an untouched multi-line scalar, which a value comparison
  can't see, because YamlDotNet folds CRLF.

`MarkerFill.Verify(original, filled, targets)` returns the index of the first target that fails, or -1. It is
`internal`, so tests can hand it a filled text that the pre-filters would never produce.

**D8. `check` learns the vocabulary.**
- `Check.ScanFile` reads each line's `MarkerSyntax.DottedMarker` and `AnyMarker` matches. A dotted match replaces
  the any-match at the same index.
- **A JSON file** (D3's rule, `CommentlessFiles.ByName`) holding marker-shaped text is read as D3 reads it: through
  `JsonScalarReader`, with its markers taken from string tokens, never from lines.
  - A read failure gives one `BadMarker` entry for the file, at the failure's line (line 0 when it has none), with
    `Tail` and `SecretName` empty and the problem `The file isn't valid JSON, so its markers can't be filled.`
    (`too-deep` and `internal-error` give the same problem: `check` only reports). Its text line is
    `  ✗ (line {N}) — BAD MARKER: {Problem}`, and its JSON entry has `Name` `""`.
  - Each marker string gives one entry, judged as below. Marker-shaped text that is no marker (inside a longer
    string, or in a JSONC comment) gives no entry, as `check` reports markers only.
  - A marker string with no `AnyMarker` match at index 0 (`"# tswap: :plain"`) gives a `BadMarker` entry, as D3.2
    refuses it: `Tail` is D3.2's tail for it, `SecretName` is empty, and `Problem` is D2's unknown-part reason. `Parse` is not called (D1's precondition;
    MiMo r5 I1). Today's `check` gives such a string no entry (`Check.cs:8` needs a name); no existing test has one.
- `MarkerRef` becomes
  `MarkerRef(FilePath, LineNumber, SecretName, UnderSecretData = false, string Tail = "", IReadOnlyList<string>? Words = null, string? Problem = null)`.
  - `Problem` is set when the match is dotted (`Fields aren't substituted.`), when a JSON marker string has no
    `AnyMarker` match (above), when `Parse` refuses the tail (D2's reason sentence), or when the file rules below
    refuse it. `Tail` is the tail as written, and `SecretName` is the
    name part.
  - For an accepted tail, `SecretName` is the name plus suffix, as today. `Words` is set when there are any, and
    `Tail` is the tail.
- **File rules** (the design's conflicts), by the scanned file's extension:
  - In a JSON file (D3's rule), a marker without `json` has the problem
    `A JSON file's marker carries ':json'.`
  - In any other file, a marker with `json` has the problem `':json' marks a JSON file's marker.`
- New status `SecretStatus.BadMarker`, decided before any vault lookup. It counts with the missing ones (exit 1).
- Text output: every status line prints `Printable(Tail)` where it printed the name (all four lines,
  `CheckCommand.cs:66-78`).
  - For every wordless marker in a file that isn't JSON, the tail equals `SecretName`, so today's lines are unchanged.
  - A bad marker prints `  ✗ {Printable(Tail)} (line {N}) — BAD MARKER: {Problem}`.
- JSON output (MiMo r1 M2, GLM r1 M4): `CheckEntry` gains `string? Words = null` (the words joined with `:`) and
  `string? Problem = null`. The context omits nulls (`CliJson.cs:59`), so wordless JSON output is byte-identical.
  - A bad marker gives `Name` = `Printable(Tail)` and `Status` = `"bad-marker"`, with `Problem` set and `Words`
    omitted.
  - A worded marker gives `Name` = name plus suffix, with `Words` set.
- `check` decrypts nothing. It doesn't test `plain-type`, and it doesn't check a marker's position (out of scope;
  GLM r2 M7).
- `check` judges grammar and the file rules only. So until B4, it reports `✓ pin:json` for a JSON marker that `apply`
  refuses with J6, and gives no entry for marker-shaped text in a JSONC comment, which J6 also refuses. This is by
  design and documented (Task 7); GLM r4 M3 is recorded, not changed.

**D9. `plain-type` (ruling R3).** A well-known field, stored as fields are (visible metadata, #311). Its value is
`<YAML 1.2 type>/<YAML 1.1 type>`.

- **Parts** (design, "Allowed parts"):
  - 1.2: `str`, `int`, `float`;
  - 1.1: `str`, `int`, `float`, `timestamp`.

  `FieldRules.Validate` refuses anything else:
  `Refused field 'plain-type': {shown} is not a plain-type (use <1.2 type>/<1.1 type>, such as int/int or str/str; the types are str, int and float, and timestamp in the YAML 1.1 part).`
  The value is checked by parsing it (`YamlTypes.TryParsePlainType`): exactly one `/`, and both parts lower case and
  allowed. Pairs no value can have, such as `int/float`, are accepted and are harmless: every value is then refused
  (GLM r2 M8).
- **Lookup.** `ISecretLookup` gains the default method `string? FieldValue(string name, string field) => null`, like
  `HasDiscardedValue` (`:36`).
  - `SecretsDb` overrides it from `Secret.Fields`.
  - `VaultView` overrides it from `Fields(name)?.Get(field)`: live entries only, metadata only.
  - `CommandValues` delegates to its inner lookup.
  - Test fakes keep the default, so none of them changes (GLM r1 C1).
- **Resolvers** (`TswapCore/Markers/YamlTypes.cs`, public). Every pattern is compiled anchored as `\A(?:…)\z` (.NET
  `$` also matches before a final `\n`; GLM r2 M8). Patterns are tried in the order given (int before float, because
  1.2's float pattern also matches integers). Anything else is `str`.
  - **YAML 1.2.2, section 10.3.2, the core schema table**, verbatim with the spec's spacing removed:
    - null: `null|Null|NULL|~` and the empty value;
    - bool: `true|True|TRUE|false|False|FALSE`;
    - int: `[-+]?[0-9]+`, `0o[0-7]+`, `0x[0-9a-fA-F]+`;
    - float: `[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?`, `[-+]?(\.inf|\.Inf|\.INF)`, `\.nan|\.NaN|\.NAN`.
  - **YAML 1.1, the "Regexp" of each yaml.org/type page.** I copied these on 2026-12-04, verbatim except for three
    widenings (MiMo r2 C1, C2; MiMo r3 C1), explained below:
    - null: `~|null|Null|NULL` and the empty value;
    - bool: `y|Y|yes|Yes|YES|n|N|no|No|NO|true|True|TRUE|false|False|FALSE|on|On|ON|off|Off|OFF`;
    - int: `[-+]?0b[0-1_]+`, `[-+]?0[0-7_]+`, `[-+]?(0|[1-9][0-9_]*)`, `[-+]?0x[0-9a-fA-F_]+`,
      `[-+]?[1-9][0-9_]*(:[0-5]?[0-9])+`;
    - float: `[-+]?([0-9][0-9_]*)?\.[0-9._]*([eE][-+][0-9]+)?` (the page has `[0-9.]*`),
      `[-+]?[0-9][0-9_]*(:[0-5]?[0-9])+\.[0-9_]*`, `[-+]?\.(inf|Inf|INF)`, `\.(nan|NaN|NAN)`;
    - timestamp: `[0-9][0-9][0-9][0-9]-[0-9][0-9]?-[0-9][0-9]?` (the page has `-[0-9][0-9]-[0-9][0-9]`) and
      `[0-9][0-9][0-9][0-9]-[0-9][0-9]?-[0-9][0-9]?([Tt]|[ \t]+)[0-9][0-9]?:[0-9][0-9]:[0-9][0-9](\.[0-9]*)?([ \t]*(Z|[-+][0-9][0-9]?(:[0-9][0-9])?))?`
      (the page has `(([ \t]*)Z|[-+][0-9][0-9]?(:[0-9][0-9])?)?`);
    - merge: `<<`; value: `=`.
  - **Why the three widenings.** Two pages' own regexps don't match their own Example 1, and one doesn't match its
    own definition. I checked each page's every example against its regexp on 2026-12-04; MiMo r3 re-ran them.
    - The float page's regexp misses `685.230_15e+03`, its "exponentioal" example: `[0-9.]*` stops at the `_`.
    - The timestamp page's regexp misses `2001-12-14 21:59:43.10 -5`, its "space separated" example: the `[ \t]*`
      before the zone sits inside the `Z` alternative only.
    - The timestamp page's definition says "the time part may be omitted altogether, resulting in a date format",
      and its timed alternative takes a one-digit month and day, but its date-only alternative demands two digits.
      So `2001-1-1` is `str` by the page's regexp, while go-yaml v2 (`2006-1-2`) reads a timestamp and Ruby's Psych a
      Date (MiMo r3 C1).

    The page's regexp alone would therefore resolve those values to `str`, so a `str/str` secret could be filled with
    them unquoted while a 1.1 reader sees a float or a timestamp: a type-changing fill. The widened patterns are
    supersets of the page's, and each matches every example on its page. Widening is the fail-closed direction: a
    value is `str` only when no reading of the page makes it something else. MiMo r2 reports PyYAML's 1.1 float
    fraction as `[0-9_]*`, which `[0-9._]*` also covers; MiMo r3 found the widened timestamp equal to PyYAML's and
    SnakeYAML's.

    The final design (ad39a01) still says "the page's `[0-9.]*` is kept as published … the fill only needs the same
    resolver before and after", and has the two-digit date. That holds for a value extract records itself, but not
    for a value that `ingest --rotate` or `add` stores later, whose type is judged by the same narrow resolver.
    **Ruling (controller, 2026-12-06): the three widenings and the number-shape rule stand** (a fail-closed
    tightening, the controller's call). This brief amends the design's resolver paragraph; "Design follow-up" lists
    the sentences.
  - **Not implicit:** `binary`. Its page's "Regexp" is prose ("Base64 including white space and line breaks"), and
    unlike the int page it doesn't say the expression "may also be used for implicit tag resolution". So `binary` is
    only ever an explicit `!!binary` (GLM r2 M1). The 1.1 `str`, `seq`, `map`, `omap`, `pairs` and `set` types
    resolve nothing from plain text.
  - The tests (Task 3) generate a row from every example on each page and from YAML 1.2.2's Example 10.9.
- **`YamlTypes.FitsPlain(value, plainType)`** is true when all of these hold:
  - `PlainSafe(value)`;
  - `Resolve12(value)` and `Resolve11(value)` equal the two halves of `plainType`. A `null`, `bool`, `merge` or `value`
    resolution can never equal an allowed part, so it is refused (design);
  - the value doesn't match `[-+]?0[0-9]+`, the design's leading-zero rule, for every pair (MiMo r2 M1 at design
    level): YAML 1.2 reads such a value as decimal, while 1.1 reads `0[0-7]+` as octal (another number) and `08` or
    `09` as a string (another type), so the two readers never agree (design, "Leading-zero integers"). So `08`, which
    resolves `int/str`, fits nothing (MiMo r3 minor 5);
  - for `str/str` only, the value isn't **number-shaped** (`YamlTypes.NumberShaped`, below).

  **The number-shape rule** (my call, fail-closed; MiMo r3 C2). The resolvers follow the specs, but readers in use
  read more spellings as numbers. MiMo r3 found `str/str` values that a `plain` fill would write unquoted while a
  reader gets a number: SnakeYAML takes an unsigned exponent (`1_0e5`, `1_e5`, `1.5_5e5`, `1_0.5e5`); go-yaml v2
  strips every `_` and then tries Go's integer and float parsers (`0_8`, `08_`, `1e5_5`), which also take `0X1A`,
  `0B1`, `0O7` and hex floats (`0x1p5`); Psych's integers allow `,` (`1,000`). Adding each spelling to the
  resolvers would chase readers one at a time (the brief-writer rules' "shape-independent safety net"), so a
  `str/str` value is refused when, with every `_` and `,` removed, it matches (anchored `\A(?:…)\z`,
  `RegexOptions.IgnoreCase | RegexOptions.CultureInvariant`):

  ```
  [-+]?(0[xob][0-9a-f.]*(p[-+]?[0-9]+)?|([0-9]+(\.[0-9]*)?|\.[0-9]+)(e[-+]?[0-9]+)?|[0-9]+(:[0-9]+)+(\.[0-9]*)?|\.(inf|nan))|[-+](inf(inity)?|nan)
  ```

  - In words: an optional sign, then a radix prefix, decimal digits with an optional fraction and exponent, or
    base 60; or `.inf`, `.nan`, or a signed `inf`, `infinity` or `nan` (Go's float parser, reached by go-yaml v2 for a
    sign). Every reader MiMo checked starts a number with a digit, a sign or `.`, so a letter-led value is never
    number-shaped, and `rotate`'s `str/str` values, which start with a letter, always pass.
  - It applies to `str/str` only. Every other pair already says the value is a number in at least one schema, and
    the fill writes the stored text, which those readers read as the record says.
  - Its cost falls on B3: an original plain `str/str` value such as `1,000` or `0_8` fails the trial fill and is
    left in place (`style-not-exact`).

  **The leading-zero rule replaces round 2's number-equality rule** (my call; MiMo r2 I1). With it, every value that
  is `int` in both schemas has the same number in both:
  - plain digits without a leading zero are decimal in both;
  - `0x…` without `_` is hex in both.

  Every value that is `float` in both has the same number in both: 1.1's float needs a `.`, and 1.2's float, `_`
  excluded, then reads the same digits. So no value has to be evaluated, and round 2's "can't be evaluated" row
  (`1.2.3`) is gone. `1.2.3` is `str/float` and fits that plain-type only: it was the original file's text, and both
  readers read it as before.

  Examples: `1234` fits `int/int`. `0123`, `017` and `08` fit nothing. `0o17` is `int/str`. `1e5` is `float/str`.
  `1_000` is `str/int`. `2001-12-14` and `2001-1-1` are `str/timestamp`. `yes` and `~` fit nothing (bool, null).
  `1_0e5` and `0_8` resolve `str/str` and fit nothing (number-shaped).
- **Write paths** (the design's table, as of ad39a01):

| Path | Rule |
|---|---|
| `rotate <name> [len]` | **Generates by type.** The `plain-type` is this call's edit when there is one (a value; an unset means none), else the stored live field. `int/int`: digits, the first from `123456789` and the rest from `0123456789`, length 1-15. `str/str`: the first from the 52 ASCII letters and the rest from the 62 letters and digits, length 8-4096 (`Validation.MaxGeneratedLength`, `Validation.cs:133`, made `public`: it is used from TswapCli, and TswapCore's only `InternalsVisibleTo` is TswapTests, `TswapCore.csproj:18`; GLM r4 I2, MiMo r1 M7). Sampling keeps today's exact uniformity: each set gets its own rejection ceiling, `(256 / n) * n` for its length `n`, as `CreateCommand.RejectionSampleChars` does for the 76-character set (`CreateCommand.cs:19`, `:153-165`; GLM r4 M1). Without `len`, the current value's length in Unicode scalars, counted from `ReadCurrentValue`'s bytes without making a string; those bytes are read **once**, for this and for the TOTP check (`RefuseTotpSeed`, `:62-78`), then zeroed. The refusals: <ul><li>`len` out of range: `Invalid length {n} for plain-type {pt}: such a value is {min} to {max} characters long.`</li><li>current value unreadable, or its length out of range: `Give a length: the current value of '{name}' can't set it for plain-type {pt} ({min} to {max} characters).`</li><li>any other valid type (design text): `'{name}' is a {pt} value written unquoted; tswap can't generate one. Store a new value with 'tswap ingest --rotate {name}'.`</li><li>a stored value that isn't a valid `plain-type`: `'{name}' has the field plain-type '{FieldRules.Escape(v)}', which tswap can't read; fix it with 'tswap field set {name} plain-type=…' or remove it with 'tswap field unset {name} plain-type'.` (GLM r1 I4)</li></ul> The report: for a `plain-type` secret the detail is `new random value of plain-type {pt}`, with no number, whatever the length's source (the design's "omits N for such a secret"). Without `plain-type` it is today's `new {length}-char random value`: there the length is `len` or the default 32 (`RotateCommand.cs:24`), never taken from the current value (MiMo r2 M2, rejected with this evidence). |
| `create <name> [len] --field plain-type=…` (or `--fields`) | Generates as `rotate` does. Without `len`: 15 for `int/int` (brief decision 4) and 32 for `str/str`. `len` is checked as above. Other types: `'{name}': tswap can generate only plain-type int/int or str/str.` The output line stays `✓ Secret 'NAME' created ({length} chars)`, because that length is the user's or the default, not one taken from a value. |
| `ingest --rotate`, `add`, `import`, `restore` | Stored anyway. When the effective `plain-type` is set and valid and `!FitsPlain(value, pt)`, stderr gets this after the commit: `Warning: '{name}' has plain-type {pt}; the new value can't be written unquoted as that type, so '{name}:plain' markers won't fill until the value or the field is changed.` This is the design's text, with "is of another type" widened to "can't be written unquoted as that type" because the trigger also covers a leading zero and the pre-filters (my call). The effective type: for `ingest --rotate` and `add`, the call's edit, else the stored field; for `import`, the imported record's fields; for `restore`, the stored field. `restore --discarded` (`RestoreCommand.cs:57-84`) gives no warning: it brings back a value a merge set aside, which the design's "No check" for merges covers; a `:plain` fill still refuses it (GLM r4 M7). `restore` checks the bytes `VaultWriter.Restore` already decrypts: `Restore(string name, Action<ReadOnlySpan<byte>>? inspect = null)` calls `inspect` before staging, and `RestoreCommand` passes it only for a valid `plain-type`, so there is no second decryption. |
| `ingest` (new), `field set plain-type=…` | Grammar only (`FieldRules.Validate`), per the design's table: the fill re-resolves every time. MiMo r2 M6 is rejected with the design's table as evidence. |
| `vault merge`, and other copies a merge brings in | No check, per the design's table: a merge doesn't judge values, and T73 adds nothing to it. A merged record's `plain-type` may therefore be unreadable or not fit its value; the fill refuses such a marker (D4.5) and `rotate` refuses such a secret (MiMo r3 I4). |

  - With no `plain-type`, `rotate` and `create` are unchanged. A `:plain` marker that names such a secret is refused
    by the fill (D4.5), loudly. That is R3's answer to MiMo r1 I4.
  - **Accepted disclosure** (the design's "Threat model"): `field set plain-type=…` needs no sudo, so an agent can
    probe a value's type with repeated `:plain` fills. It learns the type, never the value.
  - **Upgrade path** (GLM r1 I4, documented in Task 7):
    - a tswap older than T73 keeps `plain-type` as an ordinary field. Its `rotate` generates from the 76-character
      set, and the next `:plain` fill refuses.
    - an older tswap refuses every worded marker (Task 2's proof).

**D10. Nothing about a value leaves the process.**
- Every message above names lines, markers, tokens, fields and `plain-type` values only. The field's value is visible
  metadata, and the design's second deliberate disclosure.
- A value's own resolved type is never printed.
- Values are .NET strings in this engine, as in today's, and can't be zeroed. Byte arrays tswap owns are zeroed.
- Concurrent fills, and the atomicity of `run`'s copy, are today's behaviour and unchanged (MiMo r2 checklist).

## Task 1: `MarkerYaml` on T72's layer

T72 already put YamlDotNet into Renovate's security-critical rule (owner decision 4), so this task has no Renovate step
and no assertion change.

**Code:** `TswapCore/Markers/MarkerYaml.cs` (D5).

**Tests** (`TswapTests/Markers/MarkerYamlTests.cs`; the seam row runs in `[Collection(StaticSeamCollection.Name)]` and
resets `YamlSource.CommentScannerForTests` in `finally`)

| Input | Expected |
|---|---|
| `pin: ""  # tswap: pin:plain⏎` | nodes: key scalar `[0,3)`, value scalar `[5,7)` DoubleQuoted `""`, both line 1, `Parent` the `MappingStart`; one comment `[9,27)`, line 1, `IsInline` true |
| the same with `␍⏎`, then `x: y␍⏎` | the same first spans; `x` at `[29,30)`, line 2 (GLM r1 I3) |
| `base: &x s3cr3t⏎` | the value node's span is `[9,15)` (the token, not `&x`) |
| `\uFEFFpin: ""  # tswap: pin⏎` | every node span and the comment `[10,22)` shifted by one |
| `q: {x: &a v # c⏎}⏎` (T72's silent-drop row) | read; the comment `[12,15)`, line 1, which a comments-on parse would drop |
| `pin: ""# tswap: x⏎` | D4.1's not-valid text, line 1, column 8; `InnerException` is null |
| `[` × 64 then `]` × 64 / `[` × 65 then `]` × 65 | read / D4.1's depth text, line 1, column 65 (T72's `Depth64_IsRead_65_IsTooDeep`, `YamlScalarReaderTests.cs:322`) |
| `pin: ""  # tswap: pin:plain⏎` with `CommentScannerForTests` returning a scanner that throws on `MoveNext` | D4.1's incomplete-read text; `InnerException` is null |
| an invalid document with an evil value at the error position (each `EvilValues.Cases` value of 8 characters or more) | the message is exactly D4.1's not-valid text with its line and column, and holds none of `Redaction.Variants(value)` |
| `o: "a\uD800b"⏎` and `o: 'a\uD800b'⏎`, the lone surrogate raw (not an escape) | read; the value is the three code units as written, span `[3,8)` (probed, 18.1.1; a wordless lone-surrogate fill re-parses, GLM r4 M8) |
| `? ""  # tswap: pin:plain⏎: x⏎` | read; the scalar before the comment is a key (`IsKey`), used by Task 4's key row |
| `key: &a⏎next: x⏎` | the empty value is zero-width at `[7,7)`, where `&a` ends (T72's `EmptyValues` row, `YamlScalarReaderTests.cs:237`) |
| `---⏎` | one empty scalar, zero-width at `[4,4)`, clamped to the text's length (T72's row, `YamlScalarReaderTests.cs:401-403`) |

**Break-it-once**
- Use the event span instead of `TryFindScalar`: the `&x` row fails.
- Drop the depth counter: the 65 row fails.
- Keep the `YamlException` as `inner`: the null-inner assertion fails.
- Put the `YamlException`'s message into the refusal text: the evil-value row's exact-text assertion fails.
  (YamlDotNet 18.1.1's messages are fixed literals, so only the exact text can catch this; GLM r5 M2.)
- Use the event's span for `key: &a`: the `[7,7)` row fails. Drop the clamp: the `---⏎` row fails.
- Forget the BOM offset on comments (nodes kept right): the BOM row fails.
- Return no comments when `ScanComments` returns null: the seam row fails.
- Skip `ScanComments` and return no comments: the silent-drop row fails.

## Task 2: the marker grammar, its refusals, the warning, and 0.3.3's refusal of every word

**Code**
- `TswapCore/Markers/MarkerSyntax.cs`, public:
  - `Words` and `Suffixes`;
  - `sealed record ParsedMarker(string Name, string? Suffix, IReadOnlyList<string> Words)`, where `Token` is the name
    plus the suffix;
  - `Parse(string tail, out string? problem)` and `Refusal(string tail, int line, string problem)`;
  - `Format(string name, string? suffix, IEnumerable<string> words)`;
  - `UsesWords(string content)` and `SpaceFormWord(string restOfLine)`;
  - the `internal static` regexes `AnyMarker`, `DottedMarker` and `MarkerShaped` (D1), moved from `Apply.cs:14`,
    `:16` with their patterns unchanged.
- In `Apply.cs`: `:79-82` goes through `MarkerSyntax`, with D3's interim reason, and the line engine gives D2's
  warning.

**Tests**
- **`MarkerSyntaxTests`:**
  - Every row of D1's table gives its result, and every refusal gives D2's exact message. Use theory data, with values
    written as `\uXXXX` escapes.
  - `Format` round-trips through `Parse` for every suffix and every allowed word set.
- **Line-engine rows:**
  - `pin: ""  # tswap: pin:plain:plain` gives
    `Unknown marker '# tswap: pin:plain:plain' (line 1): the suffixes are ':previous', ':totp' and ':discarded'. Each word may appear once.`
  - `pin: ""  # tswap: pin plain`, `pin: ""  # tswap: pin :plain` and `pin: ""  # tswap: pin\uFF1Aplain` are filled
    exactly as without the word. D2's warning, with the suggestion `(# tswap: pin:plain)`, goes to the warnings
    writer.
  - `pin: ""  # tswap: pin  single sign-on` warns (`single`, then a space).
  - `pin: ""  # tswap: pin:plain  single sign-on` warns without a suggestion (it would conflict).
  - `pin: ""  # tswap: pin  singles` and `pin: ""  # tswap: pin  keep` don't warn: `keep` isn't a word in this
    version.
  - **Per line** (GLM r2 I2): `k: ""# tswap: pin⏎# tswap:⏎pin:plain⏎`.
    - Scanned per line, it holds one wordless marker, which the line engine fills (inserting the space), with no
      error.
    - Scanned as a whole text, `\s*` would span the line break and read `pin:plain`. The file would then go to the YAML
      engine and be refused as invalid YAML.
- **`Legacy033MarkerTests`** (the old-version proof; the design's "Old-version refusal (T73), frozen behaviour, not
  only the regexes"):
  - **The frozen copy.** `TswapTests/Markers/Legacy033Apply.cs` holds `TswapCore/Apply.cs` as at tag v0.3.3, the whole
    file verbatim except for exactly these lines, which make it compile in the test project (GLM r5 Important 1):
    - `namespace TswapCore;` becomes `namespace TswapTests.Markers;`, followed by `using TswapCore;` and
      `using Totp = TswapCore.Totp;`. The alias must sit **inside** the namespace: `Apply.cs:176` names
      `Totp.CommandValues`, and the test project declares `namespace TswapTests.Totp` (eight files under
      `TswapTests/Totp/`), which an enclosing-namespace lookup finds before any file-top `using` (CS0234 otherwise);
    - `public static class Apply` becomes `public static class Legacy033Apply`;
    - after the class, `public static class Legacy033Check` holds `Check.cs:8`'s regex verbatim, made
      `internal static readonly Regex MarkerRegex`.

    I compiled exactly this in TswapTests at b1f9065 on 2026-12-06: with `using TswapCore;` alone the build fails
    with CS0234 at the `Totp.CommandValues` line; with the alias it builds with no new warning. (The scratch file was
    deleted.) At b1f9065 both files are still identical to v0.3.3
    (`git diff v0.3.3 b1f9065 -- TswapCore/Apply.cs TswapCore/Check.cs` is empty), so the copy is today's file. A
    header comment says the copy stays v0.3.3: it is never updated and is **exempt from every later refactoring or
    style clean-up** (design; MiMo r3, GLM r3 M11 at design level).
  - **Outcome.** The test runs `Legacy033Apply.ApplySecretsReporting(input, lookup, warnings)` with a fake
    `ISecretLookup` that holds every name the inputs use, and classifies each input: `Refused` (a `TswapException`
    whose message starts with `Unknown marker` or is the dotted text), `Filled` (the content changed, no warning),
    `SkipsPopulated` (the "already populated" warning) or `NoMarker`.
  - **Inputs.** Generate every **worded** tail `MarkerSyntax.Format` can write that `Parse` accepts: each non-empty
    word set from `Words`, with no suffix and with every suffix, leaving out the combinations D1's conflicts refuse;
    B5's words then join automatically. Put each worded `{m}` in these lines, every one expected `Refused` (the
    three anchors below are the only other inputs; MiMo r4 1):
    - `k: ""  # tswap: {m}`, `k: ''  # tswap: {m}`, `k: ""  #tswap:{m}`, `k: ""  # tswap : {m}`;
    - the JSON forms `"k": "# tswap: {m}"` and `"k": "# tswap: {m}",`;
    - the order row `k: "x"  # tswap: {m}`: refused, not skipped, which shows the marker check runs before the
      populated check (design).
  - **Anchors:** `k: ""  # tswap: db-pw` is `Filled`; `k: ""  # tswap: db-pw:bogus` is `Refused`;
    `"k": "# tswap: db-pw"` is `SkipsPopulated`.
  - **The golden table** (design: "recorded once by running the released v0.3.3 binary over the same inputs"). Record
    each input's outcome once from a real v0.3.3 run and pin it beside the copy, in
    `TswapTests/Markers/Legacy033Golden.cs` (input, outcome), with a comment naming the commands used. The test
    asserts that the copy's outcome equals the golden outcome for every input, and that the golden table holds every
    generated input. How to record it:
    - The released binary can run `apply` only under sudo, on a real vault; both are forbidden here. Test mode
      (`TSWAP_TEST_KEY`) exists only in Debug builds (`CommandContext.cs:10-11`). So build **tag v0.3.3 in Debug** from
      an exported tree in `/tmp`, never a worktree (removing one is forbidden, and the harness writes only in the clone
      and `/tmp`; GLM r4 I1, MiMo r5 M4, GLM r5 M5). Run exactly this (bash), one input per file under `$S/in`, named
      `<n>.yaml` (v0.3.3 ignores the name), `<n>` the golden table's row index:

      ```bash
      S=/tmp/t73-v033; test ! -e "$S" || exit 1
      mkdir -p "$S/src" "$S/cfg" "$S/in"
      git archive v0.3.3 | tar -x -C "$S/src"
      dotnet build -c Debug "$S/src/TswapCli/TswapCli.csproj"
      B=$(find "$S/src/TswapCli/bin/Debug" -type f -name tswap -print -quit); test -x "$B" || exit 1
      export TSWAP_TEST_KEY=0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
      export TSWAP_TEST_SUDO_BYPASS=1 TSWAP_CONFIG_DIR="$S/cfg"
      P='correct horse battery staple'
      printf '%s\n%s\n' "$P" "$P" | "$B" init --tpm --password --no-recovery
      printf '%s\n' "$P" | TSWAP_TEST_TERMINAL=1 "$B" create db-pw
      # write each input to "$S/in/<n>.yaml", then:
      for f in "$S"/in/*.yaml; do
        printf '%s\n' "$P" | TSWAP_TEST_TERMINAL=1 "$B" apply "$f" >/dev/null 2>"$f.err"
        rc=$?; echo "${f##*/} exit=$rc"
      done
      ```

      `TswapCli.csproj` sets `RuntimeIdentifier`, so the build output has a RID folder: on 2026-12-06 I built tag
      v0.3.3 this way on Linux x64 and the binary was `TswapCli/bin/Debug/net11.0/linux-x64/tswap` (MiMo r6 I1; the
      `find` keeps the script independent of the RID, as `ci.yml` does). These are v0.3.3's own `AgentEndToEndTests` steps (`:45-50`, `:68-70` at that tag): `apply` and `create` unlock
      through the terminal password prompt, which refuses redirected stdin without `TSWAP_TEST_TERMINAL=1`
      (`TerminalPasswordProvider.cs:31-34`). stdout, which holds filled values, goes to `/dev/null`. Each outcome is
      read from the exit code and its `.err` file only: exit 1 with `Unknown marker` or the dotted text is `Refused`;
      exit 0 with "appears already populated" is `SkipsPopulated`; exit 0 with no warning is `Filled`. Never print a
      value or an `.err` file's other lines.
    - Then `rm -r /tmp/t73-v033`. If any step fails, stop and report.
    - **Ruling (controller, 2026-12-06): accepted.** The released binary can't be used: it runs `apply` only under
      sudo on a real vault, both forbidden here, and has no test mode. The Debug build runs the same `Apply.cs` source
      (the empty diff above), so its outcomes are v0.3.3's.
  - **Known gaps, recorded as facts:**
    - the frozen check regex reads `pin` from `# tswap: pin:plain`, so an old `check` says OK (it fills nothing);
    - a wordless JSON marker, `"k": "# tswap: db-pw"`, is `SkipsPopulated` (the anchor above). That is why `json` is
      required.
  - The design also runs the frozen copy over every file the generated extract tests write. Those tests are B3's;
    `Legacy033Apply` is `internal` to the test project so B3 can call it.

**Break-it-once**
- Let `Parse` accept a repeated word: the `pin:plain:plain` row fails.
- Drop the `totp`-with-`plain` conflict: the `pin:totp:plain` row fails.
- Drop the optional `:` from `SpaceFormWord`: the `pin :plain` warning row fails.
- Drop the direct `\uFF1A` alternative: the `pin\uFF1Aplain` row fails (GLM r2 I1).
- Give the suggestion without checking `Parse`: the `single sign-on` conflict row fails.
- In the frozen copy, make `ValidMarkerTail` accept `(?::[a-z]+)*`: the legacy test fails against the golden table,
  which shows it can fail. Revert.
- Drop one generated input from the golden table: the "holds every generated input" assertion fails.
- Scan the whole text in `UsesWords`: the per-line row fails.

## Task 3: `YamlTypes` and the `plain-type` field rule

**Code**
- `TswapCore/Markers/YamlTypes.cs` (D9): `Resolve12`, `Resolve11`, `PlainTypeOf`, `NumberShaped`, `FitsPlain` and
  `TryParsePlainType`.
- The `plain-type` case in `FieldRules.Validate`.
- `ISecretLookup.FieldValue` and its three overrides.

**Tests**
- **`YamlTypesSpecTests`, generated from the specs' examples** (the controller's ask). `TswapTests/Markers/YamlSpecExamples.cs`
  holds each example below **verbatim**, as a C# raw string, with the page's URL and the section in a comment. The test
  parses each example with YamlDotNet's parser (through T72's `YamlSource.Open`). It then asserts that **every plain
  scalar each bullet names** resolves to the type stated for it: the values, and the keys where a bullet names keys
  (the null page's key `~`, the merge page's `<<`, the value page's `=`; MiMo r3 minor 6). No example value is typed
  by hand outside the example text.
  If the page differs from the text below, the page wins: report it.
  - **yaml.org/type/int.html, Example 1:** every value is 1.1 `int`, and its number is 685230 (checked through the
    integer reading the resolver's alternative implies).

    ```yaml
    canonical: 685230
    decimal: +685_230
    octal: 02472256
    hexadecimal: 0x_0A_74_AE
    binary: 0b1010_0111_0100_1010_1110
    sexagesimal: 190:20:30
    ```
  - **yaml.org/type/float.html, Example 1:** every value is 1.1 `float`. The key `exponentioal` is the page's
    spelling.

    ```yaml
    canonical: 6.8523015e+5
    exponentioal: 685.230_15e+03
    fixed: 685_230.15
    sexagesimal: 190:20:30.15
    negative infinity: -.inf
    not a number: .NaN
    ```
  - **yaml.org/type/timestamp.html, Example 1:** every value is 1.1 `timestamp`.

    ```yaml
    canonical:        2001-12-15T02:59:43.1Z
    valid iso8601:    2001-12-14t21:59:43.10-05:00
    space separated:  2001-12-14 21:59:43.10 -5
    no time zone (Z): 2001-12-15 2:59:43.10
    date (00:00:00Z): 2002-12-14
    ```
  - **yaml.org/type/bool.html, Example 1:** every value is 1.1 `bool`.

    ```yaml
    canonical: y
    answer: NO
    logical: True
    option: on
    ```
  - **yaml.org/type/null.html, Example 1:** the page's three documents, verbatim.
    - 1.1 `null`: the values of `empty`, `canonical` and `english`; the sequence entries `~`, the empty one and `Null`;
      and the key `~`.
    - `str`: `null key`, `2nd entry` and `4th entry`.

    This page's example mixes types, so the expected type is given per scalar, in the same order as the example.
  - **yaml.org/type/merge.html and value.html:** every plain `<<` key in the merge example is `merge`, and every `=`
    key in the value example is `value`. The other scalars in those examples aren't asserted.
  - **YAML 1.2.2, Example 10.9 ("Core Tag Resolution"), verbatim:** the plain scalars under each key resolve, in 1.2,
    to:
    - `A null`, `Also a null`: null;
    - `Booleans`: bool;
    - `Integers`: int;
    - `Floats`, `Also floats`: float.

    `Not a null: ""` is quoted, so it isn't resolved and is skipped. The ints are also checked against the example's
    JSON column: 0, 7, 58, -19.
  - Also, from the design's extra list: `0o17` → `int/str`, `0b101` → `str/int`, `1:30` → `str/int`, `08` →
    `int/str`, `~` → `null/null`, `y` → `str/bool`, `on` → `str/bool`, `.inf` → `float/float`, `1e5` → `float/str`,
    `1_000` → `str/int`, `2001-12-14` → `str/timestamp`; and the design's value for every recordable pair: `1.5` →
    `float/float`, `1_0.5` → `str/float`, plus `2001-1-1` → `str/timestamp` (the third widening).
  - **The three widenings, both ways:** `685.230_15e+03`, `2001-12-14 21:59:43.10 -5` and `2001-1-1` must resolve as
    their pages' type with the brief's pattern. A second test runs the page's unwidened pattern and asserts it does
    **not** match them, so the reason for each deviation stays recorded.
- **`FitsPlain` table:**

| Value | `plain-type` | Result |
|---|---|---|
| `1234` | `int/int` | fits |
| `1234` | `str/str` | no |
| `0123`, `017`, `-0123`, `00` | `int/int` | no (leading zero) |
| `0o17` | `int/str` | fits |
| `1_000` | `str/int` | fits |
| `1e5` | `float/str` | fits |
| `685.230_15e+03` | `str/float` | fits |
| `685.230_15e+03` | `str/str` | no (the widening) |
| `2001-12-14`, `2001-1-1` | `str/timestamp` | fits |
| `2001-12-14 21:59:43.10 -5`, `2001-1-1` | `str/str` | no (the widenings, and P5 isn't involved: neither has `: `) |
| `08` | `int/str` | no (leading zero, whatever the pair) |
| `1.5` | `float/float` | fits |
| `1_0.5` | `str/float` | fits |
| `0b101`, `1:30` | `str/int` | fits |
| `1_0e5`, `1_e5`, `1.5_5e5`, `1_0.5e5`, `0_8`, `08_`, `1e5_5`, `0X1A`, `0x1p5`, `1,000`, `+inf`, `+Infinity`, `+nan` | `str/str` (each resolves so) | no (number-shaped) |
| `5f4dcc3b5aa765d61d8327deb882cf99`, `3abc1234`, `x12345678` | `str/str` | fits (digit-led or letter-led, not number-shaped) |
| `yes`, `~`, `<<`, `=` | `str/str`, and any allowed pair | no (bool, null, merge, value) |
| `1.2.3` | `str/float` | fits |
| `1.2.3` | `str/str` | no |
| `aB3dE5gH` | `str/str` | fits |
| `-x`, `a #b`, `a\u00A0#b` | `str/str` | no (P4; P5 with any white space) |

- **`FieldRules`:**
  - accepted: `int/int`, `str/timestamp`, `float/str`, `int/float`;
  - refused, each with the exact text: `timestamp/str`, `null/null`, `bool/str`, `Int/int`, `int`, `int/int/x`,
    `int/ int` and the empty value.

**Break-it-once**
- Use the page's float pattern unwidened: the `exponentioal` example fails.
- Use the page's timestamp pattern unwidened: the `space separated` example fails.
- Drop the base-60 alternative from 1.1 int: the `sexagesimal` int example fails.
- Drop the leading-zero rule: the `0123` row fails.
- Apply the leading-zero rule to `int/int` only: the `08` row fails.
- Use the page's date-only timestamp pattern: the `2001-1-1` rows fail.
- Remove only `_`, not `,`, in `NumberShaped`: the `1,000` row fails.
- Apply `NumberShaped` to every pair: the `0o17` (`int/str`) row fails.
- Resolve 1.1 `<<` as `str`: the merge example fails.
- Accept `bool` as a part: its field row fails.
- Use `^…$` instead of `\A…\z`: add the row `1234\n` (`int/int` → no) and it fails.

## Task 4: the YAML fill engine, and the JSON refusals

**Code**
- `TswapCore/Markers/MarkerFill.cs` (D4, D6, D7).
- In `Apply.cs`: the dispatch and the `fileName` parameter (D3).
- `ApplyCommand.cs:38` passes `filePath`, and `RunCommand.cs:222` passes `source`.

**Tests** (`MarkerFillTests`, through `Apply.ApplySecretsReporting`, with a `SecretsDb` built with `TestTime.Fixed`
and `plain-type` fields). `⏎` is LF and `␍⏎` is CRLF.

| File | Value (plain-type) | Result |
|---|---|---|
| `pin: ""  # tswap: pin:plain⏎` | `1234` (`int/int`) | `pin: 1234  # tswap: pin:plain⏎` |
| `pin: ''  # tswap: pin:plain␍⏎x: y␍⏎` | `1234` (`int/int`) | `pin: 1234  # tswap: pin:plain␍⏎x: y␍⏎` (CRLF kept) |
| `a:⏎  b: ""  # tswap: pin:single⏎` | `it's #1: x` | `a:⏎  b: 'it''s #1: x'  # tswap: pin:single⏎` |
| `- k: ""  # tswap: pin:plain⏎` | `abcDEF9x` (`str/str`) | filled |
| `? pin⏎: ""  # tswap: pin:plain⏎` | `1234` (`int/int`) | filled (D4.4) |
| `"a#b": ""  # tswap: pin:plain⏎` | `x12345678` (`str/str`) | filled |
| `pin: ""  # tswap: pin:previous:plain⏎` | previous `4321` (`int/int`) | filled with `4321` |
| `pin: ""  # tswap: pin:previous:plain⏎` | previous `0123` (`int/int`) | the plain refusal (`:previous` is checked too) |
| `pin: ""  # tswap: pin:plain⏎o: ''  # tswap: o⏎` | `1234`; o `a"b` | `o: 'a"b'` (a wordless marker keeps its quote character) |
| `pin: ""  # tswap: pin:plain⏎o: ""  # tswap: o⏎` | o holds a lone surrogate | `o` filled as today (no refusal for a wordless marker) |
| `pin: ""  # tswap: pin:plain⏎` | `1234`, no `plain-type` | the no-plain-type refusal |
| the same, through a `CommandValues` over a test vault with `RecordVaultStore.ValueDecrypted` counting (`WriteCommandDecryptionTests.cs:40-52`) | `1234`, no `plain-type` | the no-plain-type refusal, and **no** value decrypted (D4.5's order; GLM r5 M7) |
| `pin: ""  # tswap: pin:plain⏎` | `1234`, `plain-type` `hex` (written through the record API) | the unreadable-plain-type refusal (GLM r2 M2) |
| `pin: ""  # tswap: pin:plain⏎` | `0123` (`int/int`); `08` (`int/str`); `yes` (`str/str`); `~` (`str/str`); `685.230_15e+03` (`str/str`); `2001-1-1` (`str/str`); `1_0e5` (`str/str`); `0_8` (`str/str`) | the plain refusal |
| plain values `a #b`, `a\t#b`, `x: y`, `ends:`, ` lead`, `trail `, `-x`, `?x`, `:x`, `#x`, `&a`, `*a`, `!t`, `\|x`, `>x`, `'q`, `"q`, `%x`, `@x`, `` `x ``, `,x`, `[x`, `{x`, `a\tb`, `a\nb`, `a\u2028b`, `a\u0085b`, `\uFEFFa`, a lone surrogate, the empty value | `str/str` | the plain refusal, exact text |
| plain values `a,b[c]{d}x`, `\u00E9\U0001F600abcdefg`, `x\u00A0yabcdef` | `str/str` | filled, text identical |
| single values `a\nb`, `a\tb`, `a\u2028b`, `a\u0007b`, a lone surrogate | | the single refusal, exact text |
| `pin:  # tswap: pin:plain⏎`; `pin: "x"  # tswap: pin:plain⏎` | | the D4.4 refusal (an unquoted placeholder; a non-empty value) |
| `- ""  # tswap: pin:plain⏎`, `pin: &a ""  # …⏎`, `pin: !!str ""  # …⏎`, `{pin: ""  # tswap: pin:plain⏎}⏎`, `pin:⏎  ""  # tswap: pin:plain⏎`, `KEY=""  # tswap: pin:plain⏎` | | the D4.4 refusal (MiMo r1 M7 for `KEY=`) |
| `[a, b]  # tswap: pin:plain⏎` | | the D4.4 refusal: the comment follows content on its line, so it is a marker comment, although the library reports `IsInline` false here (D5's probe; T72's row F5) |
| `pin: ""# tswap: pin:plain⏎` | | D4.1, line 1, column 8 |
| `pin: "# tswap: x"⏎k: ""  # tswap: pin:plain⏎`; `# tswap: pin:plain⏎` alone; `k: ""  # note # tswap: pin:plain⏎`; `k: ""  # tswap: pin:plain # tswap: o⏎`; `k: \|⏎  # tswap: o⏎j: ""  # tswap: pin:plain⏎` | | the D4.3 refusal |
| `k: ""  # tswap: pin:json⏎` (no file name) | | the `json`-in-YAML refusal |
| `pin: "# tswap: x"⏎k: ""  # tswap: pin:json⏎` | | the `json`-in-YAML refusal, line 2 (step 2 runs before step 3) |
| `{"k": "# tswap: pin:json:plain"}` as `v.json`; the same as `V.JSONC`; `{"k": "# tswap: pin:previous:json"}` as `v.json` | | J6 (D3.3): the tails are read from the decoded strings, not the lines, where they would end in `"}` |
| `{"k": "# tswap: pin"}` as `v.json` | | `'# tswap: pin' in a JSON file needs the json word: "# tswap: pin:json" (line 1).` (design: no longer "already populated") |
| `{"k": "# tswap: pin:single"}` as `v.json` | | J5, without the suggestion (`pin:single:json` conflicts) |
| `{"k": "# tswap: db.username"}` as `v.json` | | the dotted text, `Apply.cs:69-77`, line 1 (MiMo r3 I3) |
| `{"k": "# tswap: pin:json:single"}` as `v.json` | | the conflict refusal (grammar before the json-word check) |
| `{"k": "use # tswap: pin:json"}` as `v.json`; `{"k": "x" /* # tswap: pin:json */}` as `v.jsonc` | | J6 (marker-shaped text that is no marker) |
| `{"k": "# tswap: :plain"}` as `v.json`, through `Apply` | | D2's refusal, unknown part, tail `:plain` (D3.2) |
| an invalid JSON document with an evil value at the error position, as `v.json` (each `EvilValues.Cases` value of 8 characters or more) | | J1; the message holds none of `Redaction.Variants(value)` |
| `? ""  # tswap: pin:plain⏎: x⏎` | | the D4.4 refusal (the scalar before the marker is a key) |
| `{"k": ""  # tswap: pin}` as `v.json` (an older `tocomment`'s form); `{"k": "# tswap: pin:json"` as `v.json` | | `v.json isn't valid JSON (line 1), so its markers can't be filled. Make it JSON, or give it an extension tswap fills line by line.` |
| `[` × 65, `"# tswap: pin:json"`, `]` × 65 as `v.json` | | J2, line 1 |
| `{"k": "# tswap: pin:json"}` as `x.json5`, as `x.ndjson` and as `x.json-seq` (each valid JSON) | | J6: JSON-family names take the JSON path |
| `{k: "# tswap: pin:json"}` (JSON5 syntax) as `x.json5` | | J1, line 1 |
| `{"k": "# tswap: pin:json"}⏎{"j": 1}⏎` as `events.jsonl` | | J1 (two top-level values) |
| `{"k": "# tswap: pin"}` as `events.ndjson` | | J4 |
| `k: ""  # tswap: pin⏎` as `values.json.tmpl` | | J1, line 1: never the line engine for a JSON-family name |
| `k: ""  # tswap: pin⏎` as `x.json.yaml` | `s3cr3t` | `k: "s3cr3t"  # tswap: pin⏎` (a YAML name: today's line engine) |
| `{"k": "x"}` as `v.json` (no marker) | | not refused: `ReadSource` has no markers (today's text, `RunCommand.cs:523`); `apply` prints it unchanged |
| a worded file of 4 MiB + 1 character | | the size refusal |
| `k: ""  # tswap: missing:plain⏎` | | today's "not found" text |
| a burned secret with `:plain`; then the same file with a refused second marker | `1234` | filled, with today's burned warning; **no** warning when refused |
| `\uFEFFpin: ""  # tswap: pin:plain⏎` | `1234` | `\uFEFFpin: 1234  # tswap: pin:plain⏎` |

For every refusal row:
- the message equals the expected text;
- the warnings writer is empty;
- nothing is returned.

`run` tests (in the style of `RunFileTokenTests`):
- A `:plain` file is filled into the copy with CRLF kept, and the child's output holding the value is redacted.
- A `:single` value holding `'`: the child's output holding its `''` form is redacted.
- A refused `:plain` file starts no child and creates no folder, as `RunFileToken_Refusals_WriteNothing` checks.
- A worded `.json` file is refused the same way, which proves that `run` passes `source`.
- `{"k": "# tswap: :plain"}` as `v.json` is refused with today's "has no '# tswap:' markers" text (`ReadSource`,
  `RunCommand.cs:523`), before the engine (MiMo r4 4).

`apply` tests (in the style of `ApplyTests.Apply_WithSudo_UnchangedOutput`, `ApplyTests.cs:295-302`; GLM r4 I3):
- With `pin` stored, `apply v.json` on `{"k": "# tswap: pin"}` exits 1 with J4 on stderr and an empty stdout.
  Without the file name the line engine would skip it as "already populated" with exit 0 (`pin` must exist, or the
  mutated run would stop at "not found" and exit 1; GLM r5 M8).
- `apply v.yaml` on a `:plain` file prints the plain fill.

`MarkerFillVerifyTests`: `Verify` is given an original and a filled text written by hand. It returns the culprit's
index, or -1.
- `a #b` written plain: index 0 (value).
- `x: y`: index 0 (structure).
- The marker comment moved to another line: refused.
- An untouched scalar changed elsewhere: refused.
- An alias renamed from `*a` to `*b`: refused.
- An anchor added to a mapping: refused.
- CRLF changed to LF inside an untouched double-quoted multi-line value: refused by (e).
- Two targets, the second broken: index 1.
- A correct fill: -1.
- `MarkerFill.StructureRefusal(line, tail)` gives D4.7's generic text exactly. That text is reachable only through
  `Verify`, because the pre-filters stop every public input first (GLM r2 M2).

**The invariant test (`MarkerFillInvariantTests`, one generated test).**

- **Generator**, deterministic: a fixed-seed `Random`, and no clock.
  - **Values:**
    - every `EvilValues.Cases` value, as ingest stores it;
    - 40 `int/int` and 40 `str/str` values, generated as `rotate` does;
    - every value in Task 3's `FitsPlain` table, and the plain-hostile values above.
  - **Words:** none, `plain`, `single`.
  - **The `plain-type` for `plain`** (MiMo r5 M5): a value whose own `PlainTypeOf` is an allowed pair gets two `plain`
    cases, one with that pair and one with a wrong allowed pair; a value whose pair isn't allowed (bool, null, merge
    or value in either half) gets one `plain` case whose secret has **no** `plain-type` field.
  - The case list is every value × word, plus those extra `plain` cases. Report the count.
  - **Each case's other dimensions are assigned, not drawn** (MiMo r2 I3, GLM r2 M5). Number the cases in each word
    stratum k = 0, 1, 2, …:
    - layout = k mod 6: a top-level key, a nested key, a key under `- `, the quoted key `"a#b"`, `? k⏎:`, or a
      trailing note (`# tswap: x:plain  # note`);
    - CRLF when (k / 6) is odd;
    - a BOM when (k / 12) is odd;
    - three documents (the marker in the second) when (k / 24) is odd;
    - suffix `previous` when (k / 48) is odd;
    - placeholder `''` when k mod 5 = 0.
  - **The template** always holds untouched siblings:
    - an anchor and alias pair (`base: &a x`, `copy: *a`);
    - a tag (`t: !!str 5`);
    - a duplicate key;
    - a single-quoted value with a comment;
    - a wordless marker.
- **For each case, exactly one of these holds:**
  - **I1 filled.** The test re-reads the result with `MarkerYaml.Read`, not through `Verify`:
    - the target has the stored value and the word's style;
    - for `plain`, `Resolve12` and `Resolve11` of the target's text equal the stored `plain-type`;
    - every other scalar is as in the template;
    - putting the placeholder back gives the input exactly.
  - **I2 refused.** The message is exactly one of these texts for that marker: the plain refusal, the no-plain-type
    refusal, or the single refusal. Neither the message nor the warnings writer contains:
    - any of `Redaction.Variants(value)` (values of 8 characters or more);
    - the value's single-quoted escaping;
    - `EscapeForDoubleQuotes(value)`;
    - its `JsonEncodedText` form.

    For a shorter value, the exact-text equality is the proof.
- **Liveness:**
  - every generated `int/int` and `str/str` value fills under `plain` with its own type;
  - every value that `SingleSafe` accepts fills under `single`;
  - every value fills with no word (wordless markers keep today's fill, D4.5).
- **Counters**, on filled cases only, each with a floor:
  - 18 counters, one per layout × word, each at least 10;
  - CRLF, BOM and three-document cases, each at least 50;
  - each of the three reachable refusal texts hit at least once.

  D4.1, D4.3 and D4.4 are covered by the table, not the generator (GLM r1 I3). A counter under its floor fails and
  names the counter.
- **Failure text:** report a failing case by its index and its shape names, never its value (GLM r1 M15). Use
  `Assert.True(cond, $"case {i} ({shape})")`, not `Assert.Equal` on texts.
- **Budget:** under 10 s on the dev machine; report the time.

**Break-it-once**
- Drop P5's white-space-`#` check **and** D7(b)'s value comparison: the `a #b` rows and I1 fail.
- Drop D7(d)'s line check: the moved-comment `Verify` row fails.
- Drop D7(e): the CRLF-inside-a-value `Verify` row fails.
- Turn CRLF into LF in this engine: the CRLF row fails.
- Write single as double when `SingleSafe` fails: the single refusal rows fail.
- Remove the safety net: the D4.3 rows fail.
- Skip the `plain-type` lookup: the no-plain-type row fails.
- Call `ResolveToken` before the `plain-type` lookup: the no-decryption row counts one decryption and fails.
- Require the key on the placeholder's line: the `? pin⏎:` row fails.
- Emit the burned warning before verifying: the "no warning when refused" row fails.
- Route by a case-sensitive extension: the `V.JSONC` row fails.
- Route by the extension `.json`/`.jsonc` instead of `CommentlessFiles.ByName`: the `.json5`, `.jsonl` and
  `values.json.tmpl` rows fail.
- Read a JSON marker's tail from its line: the `pin:json:plain` and `pin:previous:json` rows fail with an unknown part.
- Skip the dotted check on the JSON path: the `db.username` JSON row fails.
- Decide "follows content" from `IsInline`: the `[a, b]` row gives D4.3's text and fails.
- Let a wordless JSON marker reach the line engine: the "carries ':json'" rows fail.
- Don't pass `source` in `run`: the worded `.json` run test fails.
- Don't pass `filePath` in `apply` (`ApplyCommand.cs:38`): the `apply v.json` test fails (exit 0).
- Refuse a lone surrogate for wordless markers: the wordless lone-surrogate row fails.

## Task 5: `check` reports malformed markers

**Code:** D8, in `Check.cs`, `CheckCommand.cs` and `CliJson.cs:19`.

**Tests** (additions to `CheckTests`, with a test vault)

| File | Text line | JSON | Exit |
|---|---|---|---|
| `a.yaml`: `k: ""  # tswap: pin:plain` (pin exists) | `✓ pin:plain (line 1)` | `{"File":…,"Line":1,"Name":"pin","Status":"ok","Words":"plain"}` | 0 |
| `a.yaml`: `k: ""  # tswap: pin:previous:single` (it has a previous value) | `✓ pin:previous:single (line 1)` | `Name` `pin:previous`, `Words` `single` | 0 |
| `a.yaml`: `k: ""  # tswap: pin:bogus` | `✗ pin:bogus (line 1) — BAD MARKER: After the name …` | `Name` `pin:bogus`, `Status` `bad-marker`, `Problem` set, no `Words` | 1 |
| `a.yaml`: `k: ""  # tswap: db.username` | `✗ db.username (line 1) — BAD MARKER: Fields aren't substituted.` | `bad-marker`; no second entry for `db` | 1 |
| `a.yaml`: `k: ""  # tswap: pin:json` | `✗ pin:json (line 1) — BAD MARKER: ':json' marks a JSON file's marker.` | `bad-marker` | 1 |
| `a.json`: `{"k": "# tswap: pin"}` | `✗ pin (line 1) — BAD MARKER: A JSON file's marker carries ':json'.` | `bad-marker` | 1 |
| `a.JSON`: `{"k": "# tswap: pin:json"}` | `✓ pin:json (line 1)` | `Words` `json` | 0 |
| `a.json`: `{"k": "# tswap: pin:previous:json",` on line 1, `"j": 1}` on line 2 (pin has a previous value) | `✓ pin:previous:json (line 1)`: the tail comes from the string, not the line (where it would be `pin:previous:json",`) | `Name` `pin:previous`, `Words` `json` | 0 |
| `a.json`: `{"k": "# tswap: db.username"}` | `✗ db.username (line 1) — BAD MARKER: Fields aren't substituted.` | `bad-marker` | 1 |
| `a.json`: `{"k": "# tswap: :plain"}` | `✗ :plain (line 1) — BAD MARKER: After the name and suffix come marker words, …` (D2's unknown-part reason, exactly) | `Name` `:plain`, `bad-marker`, `Problem` set, no `Words` | 1 |
| `a.json`: `{"k": ""  # tswap: pin}` | `✗ (line 1) — BAD MARKER: The file isn't valid JSON, so its markers can't be filled.` | `Name` `""`, `bad-marker` | 1 |
| `a.yaml`: `k: ""  # tswap: pin` | today's line | JSON without `Words` or `Problem`, byte-identical to today's | 0 |
| `a.yaml`: `k: ""  # tswap: pin:x\u001b[2J` | the tail printed through `Printable` | | 1 |
| `a.yaml`: a burned secret with `:plain` | `⚠ pin:plain (line 1) — BURNED, needs rotation` | | 2 |

**Break-it-once**
- Map `BadMarker` to `ok` in `WriteJson`: the bad-marker JSON row fails.
- Let the any-match through at a dotted index: the `db.username` single-entry assertion fails.
- Print `SecretName` instead of the tail in the burned line: its row fails.
- Compare the extension case-sensitively: the `a.JSON` row fails.
- Read a JSON file's markers from its lines: the `pin:previous:json` row fails.
- Call `Parse` on `:plain` (an empty name): the `:plain` row gets the file-rule problem instead and fails.

## Task 6: `plain-type` on every write path

**Code:** the write-path table in D9.

**Tests**
- **`create`** (the CSPRNG path, a test vault):
  - `create pin 6 --field plain-type=int/int` stores a value matching `^[1-9][0-9]{5}$` that satisfies
    `FitsPlain(…, "int/int")`. Read it back through the test vault; never print it.
  - `create k --field plain-type=str/str` stores 32 characters matching `^[A-Za-z][A-Za-z0-9]*$`.
  - `create pin --field plain-type=int/int` stores 15 digits.
  - `create pin 16 --field plain-type=int/int` and `create k 7 --field plain-type=str/str` give the length refusal.
  - `--field plain-type=str/timestamp` gives the other-type refusal.
  - With no field: today's 76-character set.
- **The YubiKey path:**
  - `DeriveYubiKeyChars(FixedIkm, 300)` equals a vector recorded from b1f9065 before the change, so the default path
    stays byte-identical.
  - For both types over 200 fixed IKMs: position 0 is always in the first set, and the rest in the rest set.
  - Over 10,000 fixed IKMs, position 0 hits every character of the first set. This checks coverage; it is not a
    statistical test.
  - **Uniform by construction** (GLM r4 M1): for each set (9 first digits, 10 digits, 52 letters, 62 letters and
    digits), feeding each byte 0-255 once to that set's sampler accepts exactly `(256 / n) * n` bytes and maps the
    same number, `256 / n`, onto every character; every other byte is rejected. Break-it-once: use plain `b % n`
    without the ceiling, and this test fails.
- **`rotate`** (a burned secret, so no sudo is needed):
  - A stored `int/int` with the current value `123456` gives a new 6-digit value that doesn't start with `0`. The
    detail is `new random value of plain-type int/int`, with no number.
  - `rotate pin 4` gives the same detail: no number for a `plain-type` secret.
  - The call's `--field plain-type=str/str` wins over the stored field.
  - `--fields '{"plain-type": null}'` gives today's set, the default 32 and today's detail.
  - A stored `plain-type` of `hex`, written through the test vault's record API as a merge would write it, gives the
    unreadable-type refusal, naming both fixes.
  - A stored `float/str` gives the other-type refusal.
  - A 16-digit current value with no length gives "Give a length", with no number.
  - A TOTP seed with `plain-type` still refuses as today.
  - **Decrypt once:** with `RecordVaultStore.ValueDecrypted` (`WriteCommandDecryptionTests.cs:40-52`), `rotate` of a
    `plain-type` secret decrypts exactly one value (MiMo r1 M6).
- **Warnings:**
  - `ingest --rotate` with a stored `int/int` and the value `12a4` stores the value, writes the warning exactly to
    stderr and exits 0. The value `1234` gives no warning.
  - `add` with the call's `--field plain-type=int/int` and the value `0123` warns.
  - `ingest --rotate` with a stored `str/str` and the value `1_0e5` warns (number-shaped, D9).
  - `import` of a v3 file holding `int/int` and the value `yes` warns once, for that name.
  - `restore` to a previous value that doesn't fit warns, and `ValueDecrypted` counts exactly one decryption, the same
    as without `plain-type`.
  - `ingest new --field plain-type=int/int` with `12a4` stores the value without a warning (the design's table).
  - `vault merge` bringing in a record with `plain-type` `int/int` and the value `yes`, in the style of
    `VaultMergeTests`, stores it with no `plain-type` warning (the design's "No check").
- **No message in this task holds a value, or a length taken from a value:** assert each refusal and warning
  against its exact text.

**Break-it-once**
- Start `int/int` from the rest set: the first-digit assertion fails.
- Drop the stored-field lookup in `rotate`: the stored-type row fails.
- Print the length in the `plain-type` detail: the exact-text row fails.
- Decrypt again in `restore` instead of using `inspect`: the one-decryption assertion fails.
- Skip the warning in `import`: its row fails.

## Task 7: docs (last)

**Nothing goes inside the generated block.** `docs/commands.md:570-852` is generated from each command's `HelpUsage`
and `Description` (`TswapTests/Docs/CommandReference.cs`), and `CommandReferenceTests.CommandReferenceIsCurrent`
(`:45-56`) compares it verbatim. No command's `HelpUsage` or `Description` changes in this brief, so the block stays
as it is (MiMo r1 I1).

- **`docs/commands.md`:** a new section, "Marker words: `json`, `plain` and `single`", before "Fields". It covers:
  - the grammar, and D1's table in short;
  - what each word writes;
  - the YAML engine's rules: the file must be valid YAML; CRLF is kept; the placeholder is `""` or `''` after `key:`
    on its line; a non-empty value is refused; `.env` lines take no words;
  - the refusals, with no fallback to double quotes;
  - `plain-type`: the two schemas, the examples (`1234` is `int/int`, `0123` and `08` fit nothing, `yes` can't be
    `plain`), and that `single` always reads as a string;
  - how far the type check reaches, in both directions (MiMo r2 M7, MiMo r3 C2): the resolvers follow YAML 1.2.2
    and yaml.org's 1.1 type pages, widened where the pages' own examples and definition need it, and a `str/str`
    value that looks like a number to any common reader (D9's number-shape rule) is refused too. So tswap refuses
    some values a given parser would read as a string, which is the safe direction. A parser that reads a number
    spelling none of these rules covers can still see a number where `plain-type` says `str`: `single` is the form
    that reads as a string in every parser;
  - the JSON path: which names are JSON-family (D3's rule, the same as `tocomment`'s); JSON markers need `:json`; a
    JSON-family file holding marker-shaped text must be JSON (comments and trailing commas allowed), else it is
    refused with the way out; and such files are refused until B4 fills them;
  - `check`'s `bad-marker`, and that `check` doesn't verify a marker's position (GLM r2 M7); and that until B4 it
    reports a JSON file's `:json` marker OK although `apply` and `run` refuse the file (D8; GLM r5 M9);
  - the upgrade path (D9);
  - that 0.3.x refuses worded markers, and an older `check` reads `pin:plain` as `pin`.
- **The well-known fields table (`:296-302`):** a `plain-type` row, with the behaviour of `create`, `rotate`,
  `ingest --rotate`, `add`, `import` and `restore`, the ranges, and that `vault merge` copies it unchecked.
- **`docs/security-model.md`, "Files with secrets" (`:459-510`):** a paragraph on worded markers (the unquoted and
  single-quoted forms written and redacted, and the verify-or-refuse rule), and on `plain-type` as a visible field
  that says a secret's scalar type. It is the design's second deliberate disclosure, open to probing through
  `field set` (GLM r1 I4).

Write in British English; the spelling guard runs in the unit suite.

## Existing tests

**No assertion is expected to change.** T72 already made the one owner-sanctioned change (YamlDotNet in
`ReleasePackagingTests.Renovate_SecurityCriticalRule_NamesItsPackages_AndNeverAutomerges`, `:1938`). I checked each of
these at b1f9065, and they should pass unchanged:
- `RunTotpTests.cs:401` and `RunFileTokenTests.cs:709`, `:1083`: D2 keeps their text as the first sentence, and they
  use `Contains`.
- `FieldTokenRefusalTests.cs:136-155`: the dotted texts are unchanged.
- `ApplyTests` and `ApplyMultiLineTests`: wordless files that aren't JSON take today's engine, and the new `fileName`
  parameter is optional.
- `CreateCommandEntropyTests`: the default path is byte-identical.
- Every `check` test: the JSON output and text lines for wordless markers in files that aren't JSON are unchanged.
- The rotate report tests: without `plain-type`, today's detail.
- `CommandReferenceTests`: no `HelpUsage` or `Description` changes.
- **Wordless JSON markers:** the design changes their behaviour (D3, D8), from "already populated" to refused. I
  found no test that fills, runs or checks a JSON-family file holding a marker (I also searched for `.json5`,
  `.jsonl`, `.ndjson`, `.json-seq` and `.json.` names). The `.json` files in tests
  that also mention `# tswap` are vault, config, export and slot files, and `ShortValueRedactTests.cs:174`'s
  `sessions.json` for `redact`, none holding marker text. T75's `tocomment` tests (`ToCommentCommentlessRefusalTests`,
  `CommentlessFilesTests`) run no fill.
- **T72's tests:** `YamlDotNetUsageTests` keep passing because `MarkerYaml.cs` names YamlDotNet only in parser
  usings and never names `Scanner` (D5); T73 changes nothing in `TswapCore/Yaml/` or `TswapCore/Extract/`.
- **The space-form warning:** no test or doc has a marker followed by a space or `:` and then `json`, `plain` or
  `single`. I searched `TswapTests`, `TswapCore`, `TswapCli`, `docs`, `evals`, `contrib` and `README.md`.
- No test sets a field named `plain-type`.

Any other existing assertion that fails is a stop: list it in the report for the owner, and don't change it.

## Out of scope

- The JSON fill and the JSON sentinel's writes (B4).
- Block, chomping and indentation words (B5a); `node` words (B5b).
- Extract itself (B1, B3).
- `check --plaintext` (B6).
- `tocomment`, which still writes wordless markers (and refuses JSON files since T75).
- `check` testing a `:plain` secret's `plain-type`, or a marker's position.
- `# tswap: :plain` and `# TSWAP:` in the line and YAML engines, which ignore them, as today.
- B3's trial fill and its `style-not-exact` for number-shaped originals, and running the frozen v0.3.3 copy over
  extract's files (B3).
- Writing the release notes (D3 gives the text's substance; the controller writes them).
- The prompt text (`tswap prompt`). Recorded for the owner (GLM r4 M10): `Prompt.cs:167-168` tells agents a JSONC
  file can carry a `# tswap:` line for `{{@file}}`; after T73 such a file is refused until B4. Its update belongs with
  B4 or a prompt brief, since changing it changes the prompt's hash.
- Moving the line engine onto the parser (#470, B7).
- Concurrent fills and the atomicity of `run`'s copy: today's behaviour, unchanged.

## Report

- the commit list;
- each task's first failure, quoted;
- each break-it-once check: the line you changed and the test that failed;
- the invariant test's case count, final counters and run time;
- any spec pattern or example that differs from D9 or Task 3;
- how the golden table was recorded (the v0.3.3 commit, that Task 2's script ran as written, and that
  `/tmp/t73-v033` was deleted);
- the binary size before and after (`ls -l` of a local Release publish on Linux x64);
- `./runtests.sh`'s summary lines.

## Design follow-up (for the controller's design amendment)

This brief amends the design at ad39a01 in these places (rulings 2026-12-06):
- "`plain-type` (ruling R3)", YAML 1.1 resolvers: "(the type pages at yaml.org/type, as published)", the float
  pattern's `\.[0-9.]*` and the sentence "The page's `[0-9.]*` is kept as published, where PyYAML has `[0-9_]*`. The
  fill only needs the same resolver before and after.", and the date-only timestamp `[0-9]{4}-[0-9]{2}-[0-9]{2}` and
  the timed pattern's zone group `(([ \t]*)Z|…)?`: replace with D9's three widenings and their reason.
- "The fill", the `plain` bullet ("It must also resolve to the secret's recorded `plain-type` under both YAML 1.2 and
  1.1, and must not be a leading-zero integer"): add D9's number-shape rule for `str/str`.
- "The fill", "Engine choice": "**or when it is JSON by extension** (`.json`, `.jsonc`, ignoring case)", "A
  `.json`/`.jsonc` file that isn't JSON at all gets a message …" and "What this changes: a `.json`/`.jsonc` file …":
  replace with D3's JSON-family rule (`CommentlessFiles.ByName`), never the line engine for such a name.
- "Briefs", T73's "Consumes": add T72's `JsonScalarReader` and T75's `CommentlessFiles.ByName`.
- "Tests", "Old-version refusal (T73)": "recorded once by running the released v0.3.3 binary" becomes "a Debug
  test-mode build of tag v0.3.3 (the same `Apply.cs`)".
- The JSON-path texts of D3 that the design doesn't pin (too-deep, internal-error, the needs-json text without a
  suggestion, the whole-file refusal) can be added to its message list.
- Three departures the body calls its own (GLM r4 M6):
  - "Default position": the design's "ends with `:` or `=`" holds only in the line engine; the YAML engine refuses a
    `KEY=""` line (D4.4), because YAML reads it as one plain scalar;
  - "Write paths", the warning text: "the new value is of another type" becomes "the new value can't be written
    unquoted as that type" (D9);
  - the `plain` refusals: a leading `:` is refused as a first character (P4), and `:totp:plain` is a conflict (D1);
  - "Write paths", `restore`: the design warns on every stored value; `restore --discarded` (a merge's set-aside
    value) gives no warning here, as the design's "No check" for merges (D9; GLM r5 M1).

## Amendment history

- **2026-12-04, controller ruling:** the YAML layer is B1's (T72, `TswapCore/Yaml/`).
  - T73's own `YamlSpanReader`, `YamlScan` and `YamlReadException` are dropped.
  - T73 consumes `SpanRecordingScanner`, `YamlTokenSpan` and `YamlSource`, and asks T72 for A1 to A3: comments, the
    comment token kind, and one depth constant.
  - T73 keeps its node list in the internal `MarkerYaml` (D5, Task 1). Line numbers now come from the token spans.
- **2026-12-04, owner decisions (#171):**
  - YamlDotNet joins Renovate's security-critical rule, with the sanctioned change to
    `Renovate_SecurityCriticalRule_NamesItsPackages_AndNeverAutomerges` (owner decision 4, Task 1, "Existing tests").
  - `charset` was confirmed as drafted: digits default to 15, and `rotate` refuses an out-of-range current length
    without printing it.
- **2026-12-04, round 2** (GLM r1: 2 Critical, 4 Important, 21 Minor; MiMo r1: 1 Critical, 6 Important, 8 Minor),
  and design 7344d45 (rulings R1-R3):
  - `charset` became `plain-type`.
  - `json` became a word.
  - Wordless markers keep their quote character.
  - `? k` is accepted.
  - The fill uses per-line scans.
  - D7 gained (c) and (e).
  - Docs stay out of the generated block.
  - T73 consumes T72's layer only.
  - Every round-1 finding was folded in or rejected with evidence: MiMo r1's "`<<`, `=` are fine" was rejected.
- **2026-12-04, round 3** (GLM r2: 2 Important, 8 Minor; MiMo r2: 2 Critical, 3 Important, 8 Minor), and the design
  at 9d29bf0. The changes from the design's round 2 (aec9cd5): allowed parts without `null` or `bool`, the
  leading-zero rule, the write-path warning text, `rotate`'s detail without N, the JSON engine choice (a wordless JSON
  marker is refused, in `check` too) and `:previous:plain` checked. R4 touches nothing in B2.
  - **MiMo r2 C1:** the 1.1 float page's regexp misses its own example `685.230_15e+03`.
    - Fixed by widening the fraction class to `[0-9._]*`.
    - Every example on every page is now a generated test row.
    - The design deviation is flagged for the controller.
  - **MiMo r2 C2:** the timestamp page's regexp misses `2001-12-14 21:59:43.10 -5`. Fixed: the zone group is now
    `([ \t]*(Z|…))?`.
  - **MiMo r2 I1:** the `1.2.3` rule contradicted its table row. The equality rule is replaced by the design's
    leading-zero rule, with the argument why both-int and both-float values agree. The table is corrected.
  - **MiMo r2 I2:** the lone-surrogate and U+FEFF refusals are scoped to `plain` and `single`. Wordless markers keep
    today's fill, and liveness follows.
  - **MiMo r2 I3 and GLM r2 M5:** layouts and the other dimensions are assigned deterministically, with 18 counters
    at a floor of 10.
  - **MiMo r2 M1 and GLM r2 I1:** `\uFF1A` is accepted directly after the tail, with a row and a break-it-once.
  - **MiMo r2 M2:** rejected. Without `plain-type`, the rotate length is `len` or 32 (`RotateCommand.cs:24`), never
    the current value's. With `plain-type`, N is now never printed.
  - **MiMo r2 M3:** recorded as my call (a leading `:` is refused beyond the design's row).
  - **MiMo r2 M4 and GLM r2 M6:** confirmed. Round 2's file held raw U+2028, U+00A0, U+FEFF, U+200B and U+FF1A. All
    are now escapes, and the rules say so.
  - **MiMo r2 M5:** the message case is aligned (`so nothing was filled.`).
  - **MiMo r2 M6:** rejected, on the design's table: `ingest` (new) is grammar only. A row pins it.
  - **MiMo r2 M7:** docs on the resolvers' source and width.
  - **MiMo r2 M8:** D3's closing sentence is tightened.
  - **GLM r2 I2:** the per-line row is now one where a whole-text scan changes the engine.
  - **GLM r2 M1:** `binary` is not implicit (its page's "Regexp" is prose), stated in D9.
  - **GLM r2 M2:** the unreadable-plain-type text in full, with a row; the culprit algorithm; a test for the
    structure text.
  - **GLM r2 M3:** the `json` check runs in step 2, before the safety net, with a row.
  - **GLM r2 M4:** the suggestion is given only when `Parse` accepts it.
  - **GLM r2 M7:** `check` doesn't check position; this is out of scope and documented.
  - **GLM r2 M8:** `\A…\z` anchoring, P5 on any white space, and impossible pairs accepted as harmless.
  - **MiMo r2 checklist:** concurrency and the atomic write are noted as today's behaviour.
- **2026-12-06, round 4: design deltas, T72 merged APIs, MiMo r3** (MiMo r3: 2 Critical, 2 Important, 4 Minor, two
  checklist notes; GLM r3 failed on its quota, so there are no GLM r3 findings). Base b1f9065 (T72 merged), design
  ad39a01 (final).
  - **T72 merged APIs:**
    - Renovate and its sanctioned test change were done by T72 (`renovate.json5:118`, `ReleasePackagingTests.cs:1938`),
      so Task 1 lost its Renovate step and the brief has no assertion change.
    - Reading follows T72's amendment 1: `Open` parses with comments off and has no `withComments`; comments come
      from `ScanComments` after the walk; offsets are BOM-stripped; `IsInline` is the library's value and decides
      nothing. D5's `MarkerYaml.Read` now returns `MarkerYamlDocument` (nodes with `Parent`, and comments); D4.2
      decides "follows content" from the text; D4.4 finds the target by position; D7(d) compares comments by source
      text; D4.1 gained the unpositioned and incomplete-read texts. Probe re-run on YamlDotNet 18.1.1.
    - `TryFindScalar` is called with the event's start and end; T72's guards are named; citations moved to b1f9065
      (`Models.cs`, `Validation.cs`, `docs/commands.md`, `docs/security-model.md`).
  - **Design deltas since 9d29bf0:**
    - the depth rule counts open collections (already so);
    - a JSON marker is a string token whose decoded value starts with marker-shaped text; the wordless-JSON and
      not-valid-JSON texts (GLM r4 M7 at design level), so the JSON path reads the file with `JsonScalarReader`;
    - the leading-zero rule holds for every pair, `08` and `09` included;
    - one test value per recordable pair;
    - the frozen v0.3.3 copy is the decision path itself, exempt from clean-ups, checked against a golden table from
      a real v0.3.3 run (Task 2; accepted by ruling 3 below);
    - `vault merge` is "No check";
    - #496 has landed (T75), so `tocomment` no longer writes the JSON form.
  - **My own finding:** read from its line, a JSON marker's tail takes the closing quote (`pin:json"}`), so round 3's
    JSON rows (`a.JSON` OK, the JSON-file refusal) could not have passed. Tails are now read from the decoded string
    (D1, D3, D8), with rows and break-it-once checks.
  - **MiMo r3 C1** (date-only timestamps with a one-digit month or day): folded, a third widening with rows, a
    break-it-once check and docs.
  - **MiMo r3 C2** (`1_0e5`, `0_8` and the like are `str/str` but numbers to SnakeYAML or go-yaml v2): folded as the
    number-shape rule for `str/str` (my call, fail-closed; a shape-independent net rather than more resolver
    patterns), and Task 7's sentence now states both directions.
  - **MiMo r3 I3** (the JSON path skipped the dotted check): folded; the dotted check comes first, with a row.
  - **MiMo r3 I4** (`vault merge` mis-stated): folded; its own row, "No check", with a test.
  - **MiMo r3 minor 5** (`08`): folded per the final design: refused for every pair, with a row.
  - **MiMo r3 minors 6, 7 and 8:** folded (keys named in Task 3; ASCII `-19` and `-1`; D2's suggestion wording).
  - **MiMo r3 checklist 1** (the file write stays today's): folded as a sentence in D4.
  - **MiMo r3 checklist 4** (a rerun isn't idempotent): rejected. `apply` prints to stdout (`ApplyCommand.cs:38-39`)
    and `run` fills a private copy (`RunCommand.cs:222`); the source file is never written, so a rerun reads the same
    placeholders.
- **2026-12-06, round 4 rulings (controller):**
  - Ruling 1: the three resolver widenings and the number-shape rule stand (fail-closed); the brief amends the
    design's resolver paragraph, and "Design follow-up" lists the sentences.
  - Ruling 2: JSON files are the JSON family by T75's `CommentlessFiles.ByName`, not `.json`/`.jsonc` only; such a
    file never reaches the line engine, and one that isn't JSON gets J1. Rows for `.json5`, `.jsonl`, `.ndjson`,
    `.json-seq` and `values.json.tmpl`, a break-it-once check, and the release-notes consequence in D3.
  - Ruling 3: the golden table from a Debug test-mode build of tag v0.3.3 is accepted (same `Apply.cs`).
  - Ruling 4: T73 consumes `JsonScalarReader`; the design's "Briefs" table is in "Design follow-up".
  - Ruling 5: the JSON-path texts are pinned as D3's table J1-J6.
  - The "Open questions" section became "Design follow-up".
- **2026-12-06, round 5** (GLM r4: 0 Critical, 3 Important, 12 Minor; MiMo r4: 0 Critical, 1 Important, 5 Minor).
  - **MiMo r4 1:** the legacy inputs are the worded tails only; the wordless anchors are the only other inputs.
  - **GLM r4 I1:** the v0.3.3 build comes from `git archive v0.3.3 | tar -x`, never a second worktree, and the
    scratch folders are deleted.
  - **GLM r4 I2:** `Validation.MaxGeneratedLength` is made `public` (TswapCli uses it; TswapCore's only
    `InternalsVisibleTo` is TswapTests).
  - **GLM r4 I3:** `apply` tests on a JSON file and a `:plain` file, with a break-it-once check on `filePath`.
  - **MiMo r4 2-6:** the 76-character set has no `:`; D5 names T72's empty-scalar span rule (also GLM r4 M12);
    `# tswap: :plain` in JSON is scoped per entry point, with rows; the JSON path has no size cap, by design; the
    `YamlSource` members are paired with their lines.
  - **GLM r4 minors:** M1 per-set rejection sampling, with a byte 0-255 test; M2 `:totp:plain` is a conflict (my call,
    fail-closed: one code in ten has a leading zero); M3 recorded in D8, not changed; M4 the conflict warnings from
    `CommandValues` are named; M5 `EscapeForDoubleQuotes` is made `internal` and called; M6 three departures added to
    "Design follow-up"; M7 `restore --discarded` gives no warning; M8 raw lone-surrogate row (probed: it re-parses);
    M9 rows for a key target, `# tswap: :plain` in JSON and the JSON evil value; M10 the prompt's JSONC line recorded
    for the owner; M11 the `plain-type` lookup precedes decryption; M12 the clamp, `using TswapCore;` and the
    evil-value break-it-once.
- **2026-12-06, round 6** (GLM r5: 0 Critical, 1 Important, 9 Minor; MiMo r5: 0 Critical, 1 Important, 5 Minor).
  - **GLM r5 Important 1:** the frozen copy didn't compile: `Totp.CommandValues` binds to the test project's
    `TswapTests.Totp`. Task 2 now lists every deviation (namespace, `using TswapCore;`, the `Totp` alias inside the
    namespace, the class names, `Legacy033Check`); I compiled it in TswapTests at b1f9065 (CS0234 without the alias,
    clean with it) and deleted the file.
  - **MiMo r5 I1:** `Parse`'s precondition is stated (D1); `check` gives a JSON marker string with no `AnyMarker`
    match a `BadMarker` entry with D2's unknown-part reason (D8), with a Task 5 row and a break-it-once check.
  - **GLM r5 minors:** M1 `restore --discarded` added to "Design follow-up" (it has no warning, and a `:plain` fill
    refuses it); M2 the evil-value row asserts D4.1's exact text, since YamlDotNet's messages are literals; M3
    `MarkerYaml` copies T72's private `LastProperty`, with the `key: &a` and `---` rows; M4 as MiMo r5 I1; M5 the
    golden procedure is a literal script in `/tmp`, with `TSWAP_TEST_TERMINAL=1` and the password on stdin, and
    `mkdir -p`; M6 the Report line updated; M7 a no-decryption row for D4.5's order; M8 the `apply v.json` test
    stores `pin`; M9 Task 7 documents `check`'s `:json` OK until B4.
  - **MiMo r5 minors:** M1 as GLM M6; M2 the `SpanRecordingScanner` members paired with their lines; M3 the
    `plain-type` checks come after the "not found" checks; M4 the scratch is `/tmp`; M5 the generator gives a value
    whose pair isn't allowed one `plain` case with no `plain-type` field. The "wordless anchors" nit and the
    overstated "creating worktrees" parenthetical are reworded.
- **2026-12-06, round 7** (MiMo r6: 1 Important, 3 cosmetic Minors; GLM r6 ready).
  - **MiMo r6 I1:** the golden script's binary path lacked the RID folder. Verified by building tag v0.3.3 in Debug
    from `git archive` in `/tmp` (deleted after): `TswapCli/bin/Debug/net11.0/linux-x64/tswap`. The script now finds
    the binary under `bin/Debug` and checks it is executable.
  - **MiMo r6 minors:** D1's precondition names D2's synthetic suggestion tail; `MarkerRef`'s `Problem` list names the
    no-`AnyMarker` case; D8 cross-references D3.2's tail definition instead of repeating it.
