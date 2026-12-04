# Brief T73: Marker metadata: the fill writes plain and single-quoted values exactly (#171)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.4. Brief B2 of the #171 design, `docs/design/2026-12-171-bootstrap-design.md` on branch
`design/171-spike` at **9d29bf0**. The relevant sections are "The marker vocabulary", "`plain-type` (ruling R3)",
"Refusal table", "Briefs" and "Tests". The design's review rounds 1 and 2 (7344d45, aec9cd5) changed B2; R4 (9d29bf0)
touches only the detection rule files, not B2. Base `origin/main` at 1d59eab; branch `brief/t73`. Every code
citation is at 1d59eab.

**Built after T72 merges.** T73 consumes B1's YAML layer: `TswapCore/Yaml/` from brief T72 on `brief/t72` at
00dc98a, Task 2. That layer is `SpanRecordingScanner`, `YamlTokenSpan`, `YamlTokenKind.Comment` and `YamlSource`
(`WithoutBom`, `Open(…, withComments)`, `MaxDepth`). T73 also consumes T72's YamlDotNet reference and its guard,
`YamlDotNetUsageTests`. The brief-writer rules say a dependent brief is built after its dependency merges. If `main`
doesn't have T72's layer when you start, stop and report; the controller merges, not you.

Read AGENTS.md and CLAUDE.md first, then:
- the design sections above, and T72's brief (D3, D5, Tasks 1 and 2);
- `TswapCore/Apply.cs`:
  - the regexes `:10`, `:14`, `:16`, `:17`, `:20`, `:23`;
  - `ApplySecrets` `:33-34`;
  - `ApplySecretsReporting` `:45-168`: its #311 refusal `:69-77`, the unknown-marker refusal `:79-82`, the "not
    found" text `:95` and the "already populated" warning `:159-162`;
  - `EscapeForDoubleQuotes` `:216-233`, `IsControlCharacter` `:205-206`;
- the secret lookup:
  - `TswapCore/ISecretLookup.cs:10-37`, including the default method `HasDiscardedValue` at `:36`;
  - `TswapCore/Models.cs`: `SecretsDb` `:267`, `Secret.Fields` `:236`;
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
- `TswapCore/Validation.cs` (`Printable` `:63`, `MaxGeneratedLength` `:125`, `ValidateLength` `:181-187`) and
  `TswapCli/ValueWarnings.cs`;
- the tests:
  - `EvilValues.cs:73`, `CreateCommandEntropyTests.cs`, `ApplyTests.cs`;
  - `RunFileTokenTests.cs`: `:704-726`, `:1083`;
  - `Totp/RunTotpTests.cs:401`, `FieldTokenRefusalTests.cs:136-155`, `WriteCommandDecryptionTests.cs:40-52`;
  - `ReleasePackagingTests.cs:1922-1940`, `Docs/CommandReferenceTests.cs:45-56`;
- `renovate.json5:108-124`;
- `docs/commands.md`: the generated block `:520-802`, the fields table `:246-253`;
- `docs/security-model.md:421-448`;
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

**No existing test's assertion changes, except the one owner-sanctioned change in "Existing tests".** If any other
fails, stop and report.
- No message, and no custom test failure text, contains a secret value or anything derived from one: its length,
  prefix, hash, characters or resolved type.
- Tests use `TestTime.Fixed` or a fake `TimeProvider`, never the real clock, and no sleeps.
- In every table below, a non-ASCII or invisible character is written as a `\uXXXX` escape, never raw.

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
5. **`rotate` and `create` can't keep a value plain-safe.** Both draw from one 76-character set that includes `#`,
   `:`, `&`, `*`, `!`, `%` and `@` (`CreateCommand.cs:11`).

## Owner decisions and rulings this brief builds on (2026-12-04)

1. **#171 decision 4 and approval 1:** marker words are colon-joined (`pin:plain`, `pin:previous:plain`). `plain`
   writes unquoted only when the text re-parses as exactly one plain scalar with the same text; otherwise it refuses.
2. **#171 decision 3:** the YAML parser is accepted (YamlDotNet, +0.9 MB per binary).
3. **Ruling R3** (the design's "`plain-type`" section, as of 9d29bf0):
   - The field `plain-type`, written `<YAML 1.2 type>/<YAML 1.1 type>`, replaces the draft's `charset`.
   - Its parts are `str`, `int`, `float`, and `timestamp` in the 1.1 part only. `null`, `bool`, `merge` and `value`
     can never be recorded.
   - A `plain` fill resolves the value under both schemas and refuses unless both types equal the secret's
     `plain-type`.
   - It also refuses a leading-zero integer, and a secret without `plain-type`.
   - The design's table sets the rule for each write path.
4. **Owner brief decision, YamlDotNet in Renovate:**
   - YamlDotNet joins Renovate's security-critical, never-automerged rule, because it parses the files tswap fills
     with secrets.
   - The change this makes to the expected list in
     `ReleasePackagingTests.Renovate_SecurityCriticalRule_NamesItsPackages_AndNeverAutomerges` is
     **owner-sanctioned** (see "Existing tests").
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

`MarkerSyntax.Parse` reads the tail:
- Split the tail on `:` (ordinal). Part 0 is the name, `[a-zA-Z0-9_-]+`; the regex already guarantees that.
- Part 1 is the suffix when it is `previous`, `totp` or `discarded` (ordinal, lower case).
- Every later part is a **word** from the closed allow-list `MarkerSyntax.Words`, in the design table's order: `json`,
  `plain`, `single`. Words may come in any order; `Format` writes them in allow-list order.
- Refusals are decided **left to right**, and the first failing part gives the reason:
  - an empty part;
  - a suffix after a word, or a second suffix;
  - a part that is neither a suffix nor a word;
  - a repeated word.
- Then the conflicts, over the whole tail: `plain` with `single`, and `json` with `single`.
- The grammar leaves room for B5a and B5b: they add their words to `Words` and their conflicts to the table. **No
  other code path names a word.**

| Tail | Result |
|---|---|
| `pin`, `pin:previous`, `pin:totp`, `pin:discarded` | wordless: today's fill, unchanged |
| `pin:plain`, `pin:single`, `pin:previous:plain`, `pin:totp:plain`, `pin:discarded:single`, `pin:json`, `pin:json:plain`, `pin:plain:json` | worded |
| `pin:`, `pin::plain`, `pin:plain:`, `pin:previous:` | refused: an empty part |
| `pin:plain:previous`, `t:previous:totp`, `pin:totp:discarded`, `pin:plain:single:previous` (left to right, the suffix is decided first) | refused: a suffix out of place |
| `pin:Plain`, `pin:PLAIN`, `pin:JSON`, `pin:Previous`, `pin:literal`, `pin:node`, `pin:indent2`, `pin:bogus`, `pin:plain.x`, `pin:pIain`, `pin:plain,`, `pin:plain\u200B`, `pin:1` | refused: an unknown part |
| `pin:plain:plain` | refused: a repeated word |
| `pin:plain:single`, `pin:single:plain`, `pin:json:single` | refused: conflicting words |
| `pin plain`, `pin :plain`, `pin : plain`, `pin\uFF1Aplain` | tail `pin`, wordless, plus the space-form warning (D2) |
| `pin:plain#note`, `pin:plain see docs` | worded; the rest of the line is a note and is ignored |

What else the marker text can hold:
- A second marker on a line is a second match, judged on its own as today. The new engine refuses it (D4.3).
- Text after the tail is a note and is ignored, apart from D2's warning.
- A marker can't contain a line break.
- The prefix keeps today's rules: `#\s*tswap\s*:\s*`, case-sensitive. `# TSWAP: x` and `# tswap: :plain` stay
  invisible to every engine, as today (out of scope).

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

- `{suggestion}` is ` (# tswap: {tail}:{word lower-cased})`, given only when `Parse` accepts that tail.
- Otherwise it is empty. For `# tswap: pin:plain  single sign-on`, `pin:plain:single` would conflict, so there is
  no suggestion (GLM r2 M4).
- The fill goes on; the word is not applied.
- Only allow-list words are named (GLM r1 M8; MiMo r1 I3).

**D3. Which engine fills a file.**

`Apply.ApplySecrets` and `ApplySecretsReporting` gain a last optional parameter, `string? fileName = null`.
- `apply` passes its path (`ApplyCommand.cs:38`), and `run` passes `source` (`RunCommand.cs:222`).
- Null means not JSON.
- Tests and callers that pass nothing keep compiling.

`MarkerSyntax.UsesWords(content)` is true when any line has an `AnyMarkerRegex` match whose tail `Parse` accepts with
at least one word. A **JSON file** is a `fileName` whose extension is `.json` or `.jsonc`, ignoring case. The design's
engine choice:

- **A JSON file whose text holds marker-shaped text on any line** goes to the JSON path.
  1. Grammar and conflicts come first, line by line: D2's refusal.
  2. Then a marker without `json`:
     `Line {N}: '# tswap: {tail}': a JSON file's marker carries ':json' (# tswap: {tail}:json); nothing was filled.`
     The suggestion is given only when `Parse` accepts it; otherwise the parenthesis is left out.
  3. Then the whole file is refused:
     `'{Printable(file name)}': this version of tswap doesn't fill JSON markers yet; nothing was filled.`

  B4 replaces step 3 with the JSON fill. This is a behaviour change the design sanctions: today a wordless JSON
  marker (`"k": "# tswap: x"`) is skipped as "already populated" with exit 0, and `tocomment`'s `""  # tswap: x` form
  in a `.json` file is filled into JSON that is still invalid.
- **Otherwise, when `UsesWords` is false:** today's line engine runs, with three changes:
  - `ValidMarkerTail.IsMatch` (`:80`) becomes "`MarkerSyntax.Parse` accepts it with no words". This is identical on
    every tail it accepted or refused before.
  - Its refusal is D2's text.
  - It gives D2's warning.

  An accepted worded tail can't reach this engine once the dispatch exists. Between Tasks 2 and 4 it is refused with
  the reason `Marker words aren't filled by this engine.` (GLM r1 M9). CRLF is still turned into LF (`:58`).
- **Otherwise:** the YAML engine (D4) fills the whole file, wordless markers included.

So a file with no marker words that isn't a JSON file holding markers is decided exactly as today (MiMo r2 M8).
Helm templates, JSON5 and `.env` files without words keep working.

**D4. The YAML engine.**

Input is the file's decoded text. `File.ReadAllText` drops a UTF-8 BOM; a BOM still in the string is handled by
`YamlSource.WithoutBom` and kept in the output.
- "Byte for byte" below means the decoded text. `run` writes its copy as UTF-8 without a BOM, as today (GLM r1 M17).
- Nothing is filled, warned or reported unless every step passes.
- A refusal is a `TswapException`. The exception is today's "not found" text, which keeps its type (`Apply.cs:95`;
  GLM r1 M10).
- Every `{tail}` and file name in a message goes through `Validation.Printable` (GLM r1 M6).

0. **Size.** More than 4 MiB of text (4 × 1,048,576 characters), which is T72's cap (GLM r1 M18):
   `The file is larger than 4 MiB, too large for marker words; nothing was filled.`
1. **Read** with `MarkerYaml.Read` (D5).
   - Not valid YAML:
     `Line {L}, column {C}: the file isn't valid YAML, so its marker words can't be filled; nothing was filled.`
     L and C come from the `YamlException`'s `Start`. The parser's message is never shown, and the exception is never
     kept as `inner`.
   - Deeper than `YamlSource.MaxDepth`: `Line {L}, column {C}: the file nests deeper than 64 levels; nothing was filled.`
   - `key: ""# tswap: x:plain` (no space before `#`) is not valid YAML, so it is refused here. Today's engine inserts
     the space instead.
2. **Markers are comments.** A marker comment is a `Comment` event that:
   - is inline;
   - has source text (`text[Start..End)`) matching `^#\s*tswap\s*:\s*`;
   - is where its line's first `AnyMarkerRegex` match starts.

   For each marker comment, in file order: the dotted check (`Apply.cs:69-77` text), then `MarkerSyntax.Parse`
   (D2's refusal), then the `json` check:
   `Line {N}: '# tswap: {tail}': ':json' marks a JSON file's marker; this file is read as YAML, so nothing was filled.`
   This whole step runs before step 3 (GLM r2 M3).
3. **Safety net, shape-independent.**
   - Every `AnyMarkerRegex` and `DottedMarkerRegex` match, on every line, must start exactly where a marker comment
     starts.
   - Each marker comment must hold exactly one match (the design's "Several markers on one line").
   - Otherwise:
     `Line {N}: '# tswap:' text that isn't a marker comment after a value (inside a value, a second marker in one comment, or a comment on its own line); nothing was filled.`

   This covers marker-shaped text in quoted or block values, in comments after prose and on comment-only lines,
   whatever the layout.
4. **Target** (the design's default position, today's `EmptyValueRegex` form, `Apply.cs:20`).
   - The scalar event right before the marker comment event must be:
     - a mapping **value**, not a key;
     - style `DoubleQuoted` or `SingleQuoted`, value `""`, with no anchor and no tag;
     - inside a mapping whose `MappingStart` style is `Block`.
   - The text on its line before its token must end in `:`, followed only by spaces or tabs. That covers `key: ""`,
     `- key: ""` and `? k⏎: ""` (GLM r1 I2).
   - No line break may lie between the token's end and the comment's start (GLM r1 M5).
   - Otherwise:
     `Line {N}: '# tswap: {tail}' must follow an empty quoted value after 'key:' on its line (key: ""  # tswap: {tail}); nothing was filled.`
   - By design, this refuses:
     - an unquoted placeholder (`key:  # …`; in the probe its empty scalar has no token);
     - a non-empty value. Today that is "already populated", skipped with a warning (`:159-162`; MiMo r1 M3).
     - a sequence entry, an anchor or tag, a value on its own line, or a flow collection (B5b);
     - a `KEY=""` line. YAML parses `KEY=""` as one plain scalar, so `""` is no token. The design's `=` default
       position therefore applies only in today's line engine: a file whose markers carry words is read as YAML
       (GLM r1 I2).
5. **Values.** In file order, each marker's secret is resolved exactly as today: the "not found", unreadable and "no
   previous value" texts and `ResolveToken` (`:84-103`). Then its text is formed.
   - **No word:** exactly today's fill for that placeholder (design: wordless markers keep their quote character).
     - `""` gives `"` + `EscapeForDoubleQuotes(value)` + `"`.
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
helper, `TswapCore/Markers/MarkerYaml.cs`:

```csharp
namespace TswapCore.Markers;

/// <summary>One parsing event. Start/End: a scalar's token span (TryFindScalar; the event span would include anchors and
/// tags), any other event's own marks; UTF-16 code units of the text given (the BOM offset added). Line: 1-based, of Start.</summary>
internal sealed record MarkerYamlNode(ParsingEvent Event, int Start, int End, int Line);

internal static class MarkerYaml
{
    /// <summary>YamlSource.WithoutBom, then YamlSource.Open(text, out scanner, withComments: true), every event read into
    /// nodes, counting open mappings and sequences: the event that would make them YamlSource.MaxDepth + 1 throws D4.1's
    /// depth refusal. A YamlException throws D4.1's not-valid refusal (its Start only). Nothing else is caught.</summary>
    public static IReadOnlyList<MarkerYamlNode> Read(string text);
}
```

T72's `CommentsOnAndOff_GiveTheSameScalars` proves that parsing with comments on keeps every scalar event and span, so
this engine parses once.

My probe (YamlDotNet 18.1.0, 2026-12-04, the Parser over a recording scanner with comments on):
- `pin: ""  # tswap: pin:plain` gives the scalar `[5,7)` DoubleQuoted, then an inline `Comment` event `[9,27)`.
- `pin: ""# tswap: pin:plain` is a parser error at 1:8.
- `pin:  # tswap: x` gives the comment **before** an empty plain scalar `[4,4)`.
- `- ""  # tswap: x` gives a scalar in a `SequenceStart`.
- `a: ""  # tswap: a:plain # tswap: b` is **one** comment.
- Written plain:
  - `a #b` re-parses as `a` plus a comment;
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

**D7. Verification (shape-independent).** Read the filled text with `MarkerYaml.Read`. It must parse. Then compare
it with the original's nodes (MiMo r1 I5, GLM r1 M16):
- **(a) Events:** the same count and, pairwise, the same event type.
- **(b) Scalars:**
  - the same `IsKey`, anchor, tag and start line;
  - every scalar that wasn't a target has the same value and style;
  - each target has the stored value (ordinal) and the written style (`Plain`, `SingleQuoted` or `DoubleQuoted`);
  - for `plain`, the target's source text `filled[Start..End)` equals the value.
- **(c) Collections and aliases:** `MappingStart` and `SequenceStart` keep their style, anchor and tag; `AnchorAlias`
  keeps its name.
- **(d) Comments:** the same text, `IsInline` and line.
- **(e) Untouched text:** with the placeholder text put back over each written span, the result equals the original
  (ordinal). This also catches a line-ending change inside an untouched multi-line scalar, which a value comparison
  can't see, because YamlDotNet folds CRLF.

`MarkerFill.Verify(original, filled, targets)` returns the index of the first target that fails, or −1. It is
`internal`, so tests can hand it a filled text that the pre-filters would never produce.

**D8. `check` learns the vocabulary.**
- `Check.ScanFile` reads each line's `DottedMarkerRegex` and `AnyMarkerRegex` matches. A dotted match replaces the
  any-match at the same index.
- `MarkerRef` becomes
  `MarkerRef(FilePath, LineNumber, SecretName, UnderSecretData = false, string Tail = "", IReadOnlyList<string>? Words = null, string? Problem = null)`.
  - `Problem` is set when the match is dotted (`Fields aren't substituted.`), when `Parse` refuses the tail (D2's
    reason sentence), or when the file rules below refuse it. `Tail` is the tail as written, and `SecretName` is the
    name part.
  - For an accepted tail, `SecretName` is the name plus suffix, as today. `Words` is set when there are any, and
    `Tail` is the tail.
- **File rules** (the design's conflicts), by the scanned file's extension:
  - In a JSON file (`.json` or `.jsonc`, ignoring case), a marker without `json` has the problem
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
  - **YAML 1.1, the "Regexp" of each yaml.org/type page.** I copied these on 2026-12-04, verbatim except for two
    widenings (MiMo r2 C1, C2), explained below:
    - null: `~|null|Null|NULL` and the empty value;
    - bool: `y|Y|yes|Yes|YES|n|N|no|No|NO|true|True|TRUE|false|False|FALSE|on|On|ON|off|Off|OFF`;
    - int: `[-+]?0b[0-1_]+`, `[-+]?0[0-7_]+`, `[-+]?(0|[1-9][0-9_]*)`, `[-+]?0x[0-9a-fA-F_]+`,
      `[-+]?[1-9][0-9_]*(:[0-5]?[0-9])+`;
    - float: `[-+]?([0-9][0-9_]*)?\.[0-9._]*([eE][-+][0-9]+)?` (the page has `[0-9.]*`),
      `[-+]?[0-9][0-9_]*(:[0-5]?[0-9])+\.[0-9_]*`, `[-+]?\.(inf|Inf|INF)`, `\.(nan|NaN|NAN)`;
    - timestamp: `[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]` and
      `[0-9][0-9][0-9][0-9]-[0-9][0-9]?-[0-9][0-9]?([Tt]|[ \t]+)[0-9][0-9]?:[0-9][0-9]:[0-9][0-9](\.[0-9]*)?([ \t]*(Z|[-+][0-9][0-9]?(:[0-9][0-9])?))?`
      (the page has `(([ \t]*)Z|[-+][0-9][0-9]?(:[0-9][0-9])?)?`);
    - merge: `<<`; value: `=`.
  - **Why the two widenings.** Two pages' own regexps don't match their own Example 1. I checked each page's every
    example against its regexp on 2026-12-04.
    - The float page's regexp misses `685.230_15e+03`, its "exponentioal" example: `[0-9.]*` stops at the `_`.
    - The timestamp page's regexp misses `2001-12-14 21:59:43.10 -5`, its "space separated" example: the `[ \t]*`
      before the zone sits inside the `Z` alternative only.

    The page's regexp alone would therefore resolve those values to `str`, so a `str/str` secret could be filled with
    them unquoted while a 1.1 reader sees a float or a timestamp: a type-changing fill. The widened patterns are
    supersets of the page's, and each matches every example on its page. Widening is the fail-closed direction: a
    value is `str` only when no reading of the page makes it something else. MiMo r2 reports PyYAML's 1.1 float
    fraction as `[0-9_]*`, which `[0-9._]*` also covers.

    The design at 9d29bf0 says "the page's `[0-9.]*` is kept as published … the fill only needs the same resolver
    before and after". That holds for a value extract records itself, but not for a value that `ingest --rotate`
    stores later, whose type is judged by the same narrow resolver. **This brief deviates on purpose; the controller
    should amend the design's resolver paragraph to match.**
  - **Not implicit:** `binary`. Its page's "Regexp" is prose ("Base64 including white space and line breaks"), and
    unlike the int page it doesn't say the expression "may also be used for implicit tag resolution". So `binary` is
    only ever an explicit `!!binary` (GLM r2 M1). The 1.1 `str`, `seq`, `map`, `omap`, `pairs` and `set` types
    resolve nothing from plain text.
  - The tests (Task 3) generate a row from every example on each page and from YAML 1.2.2's Example 10.9.
- **`YamlTypes.FitsPlain(value, plainType)`** is true when all of these hold:
  - `PlainSafe(value)`;
  - `Resolve12(value)` and `Resolve11(value)` equal the two halves of `plainType`. A `null`, `bool`, `merge` or `value`
    resolution can never equal an allowed part, so it is refused (design);
  - the value doesn't match `[-+]?0[0-9]+`, the design's leading-zero rule (MiMo r2 M1 at design level): in 1.1 it is
    octal, in 1.2 decimal.

  **The leading-zero rule replaces round 2's number-equality rule** (my call; MiMo r2 I1). With it, every value that
  is `int` in both schemas has the same number in both:
  - plain digits without a leading zero are decimal in both;
  - `0x…` without `_` is hex in both.

  Every value that is `float` in both has the same number in both: 1.1's float needs a `.`, and 1.2's float, `_`
  excluded, then reads the same digits. So no value has to be evaluated, and round 2's "can't be evaluated" row
  (`1.2.3`) is gone. `1.2.3` is `str/float` and fits that plain-type only: it was the original file's text, and both
  readers read it as before.

  Examples: `1234` fits `int/int`. `0123` and `017` fit nothing. `0o17` is `int/str`. `1e5` is `float/str`.
  `1_000` is `str/int`. `2001-12-14` is `str/timestamp`. `yes` and `~` fit nothing (bool, null).
- **Write paths** (the design's table, as of 9d29bf0):

| Path | Rule |
|---|---|
| `rotate <name> [len]` | **Generates by type.** The `plain-type` is this call's edit when there is one (a value; an unset means none), else the stored live field. `int/int`: digits, the first from `123456789` and the rest from `0123456789`, length 1-15. `str/str`: the first from the 52 ASCII letters and the rest from the 62 letters and digits, length 8-4096 (`Validation.MaxGeneratedLength`, made `internal`; MiMo r1 M7). Without `len`, the current value's length in Unicode scalars, counted from `ReadCurrentValue`'s bytes without making a string; those bytes are read **once**, for this and for the TOTP check (`RefuseTotpSeed`, `:62-78`), then zeroed. The refusals: <ul><li>`len` out of range: `Invalid length {n} for plain-type {pt}: such a value is {min} to {max} characters long.`</li><li>current value unreadable, or its length out of range: `Give a length: the current value of '{name}' can't set it for plain-type {pt} ({min} to {max} characters).`</li><li>any other valid type (design text): `'{name}' is a {pt} value written unquoted; tswap can't generate one. Store a new value with 'tswap ingest --rotate {name}'.`</li><li>a stored value that isn't a valid `plain-type`: `'{name}' has the field plain-type '{FieldRules.Escape(v)}', which tswap can't read; fix it with 'tswap field set {name} plain-type=…' or remove it with 'tswap field unset {name} plain-type'.` (GLM r1 I4)</li></ul> The report: for a `plain-type` secret the detail is `new random value of plain-type {pt}`, with no number, whatever the length's source (the design's "omits N for such a secret"). Without `plain-type` it is today's `new {length}-char random value`: there the length is `len` or the default 32 (`RotateCommand.cs:24`), never taken from the current value (MiMo r2 M2, rejected with this evidence). |
| `create <name> [len] --field plain-type=…` (or `--fields`) | Generates as `rotate` does. Without `len`: 15 for `int/int` (brief decision 4) and 32 for `str/str`. `len` is checked as above. Other types: `'{name}': tswap can generate only plain-type int/int or str/str.` The output line stays `✓ Secret 'NAME' created ({length} chars)`, because that length is the user's or the default, not one taken from a value. |
| `ingest --rotate`, `add`, `import`, `restore` | Stored anyway. When the effective `plain-type` is set and valid and `!FitsPlain(value, pt)`, stderr gets this after the commit: `Warning: '{name}' has plain-type {pt}; the new value can't be written unquoted as that type, so '{name}:plain' markers won't fill until the value or the field is changed.` This is the design's text, with "is of another type" widened to "can't be written unquoted as that type" because the trigger also covers a leading zero and the pre-filters (my call). The effective type: for `ingest --rotate` and `add`, the call's edit, else the stored field; for `import`, the imported record's fields; for `restore`, the stored field. `restore` checks the bytes `VaultWriter.Restore` already decrypts: `Restore(string name, Action<ReadOnlySpan<byte>>? inspect = null)` calls `inspect` before staging, and `RestoreCommand` passes it only for a valid `plain-type`, so there is no second decryption. |
| `ingest` (new), `field set plain-type=…`, `vault merge` | Grammar only, per the design's table: the fill re-resolves every time. MiMo r2 M6 is rejected with the design's table as evidence. |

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

## Task 1: Renovate, and `MarkerYaml` on T72's layer

**Code**
- **Renovate (owner decision 4).** In the last `packageRules` entry of `renovate.json5` (the security-critical rule,
  `:108-124`):
  - append `'YamlDotNet',` after `'Otp.NET',` in `matchPackageNames` (`:111-118`);
  - add "YamlDotNet (parses the files tswap fills with secrets)" to its `description` (`:109`), before "Never
    automerged";
  - keep the rule last.

  Test first: change the expected list in
  `ReleasePackagingTests.Renovate_SecurityCriticalRule_NamesItsPackages_AndNeverAutomerges` (`:1936-1937`) to end
  `"'Otp.NET',", "'YamlDotNet',"`. Run it and quote the failure, then edit `renovate.json5`. Update the test's summary
  (`:1923-1924`) to name YamlDotNet. The commit message says this is the owner-sanctioned assertion change.
- `TswapCore/Markers/MarkerYaml.cs` (D5).

**Tests** (`TswapTests/Markers/MarkerYamlTests.cs`)

| Input | Expected |
|---|---|
| `pin: ""  # tswap: pin:plain\n` | nodes: key scalar `[0,3)`, value scalar `[5,7)` DoubleQuoted `""`, inline comment `[9,27)`, all on line 1 |
| the same with `\r\n`, then `x: y\r\n` | the same first spans; `x` at `[29,30)`, line 2 (GLM r1 I3) |
| `base: &x s3cr3t\n` | the value node's span is `[9,15)` (the token, not `&x`) |
| `\uFEFFpin: ""  # tswap: pin\n` | every span shifted by one |
| `pin: ""# tswap: x\n` | D4.1's not-valid text, line 1, column 8; `InnerException` is null |
| 64 nested `[` closed by 64 `]` / 65 nested | read / D4.1's depth text, line 1, column 65 (as T72's row) |
| an invalid document with an evil value at the error position (each `EvilValues.Cases` value of 8 characters or more) | the message holds none of `Redaction.Variants(value)` |

**Break-it-once**
- Use the event span instead of `TryFindScalar`: the `&x` row fails.
- Drop the depth counter: the 65 row fails.
- Keep the `YamlException` as `inner`: the null-inner assertion fails.
- Forget the BOM offset: the BOM row fails.
- Renovate: remove the new line again, and the sanctioned test fails.

## Task 2: the marker grammar, its refusals, the warning, and 0.3.3's refusal of every word

**Code**
- `TswapCore/Markers/MarkerSyntax.cs`, public:
  - `Words` and `Suffixes`;
  - `sealed record ParsedMarker(string Name, string? Suffix, IReadOnlyList<string> Words)`, where `Token` is the name
    plus the suffix;
  - `Parse(string tail, out string? problem)` and `Refusal(string tail, int line, string problem)`;
  - `Format(string name, string? suffix, IEnumerable<string> words)`;
  - `UsesWords(string content)` and `SpaceFormWord(string restOfLine)`.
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
- **`Legacy033MarkerTests`** (the old-version proof):
  - `TswapTests/Markers/Legacy033Markers.cs` holds a **frozen copy**, verbatim as at 1d59eab, of `Apply.cs:10`, `:14`,
    `:16`, `:17`, `:20`, `:23` and `Check.cs:8`, with a comment saying they must never be updated.
  - It also holds `Decide(line)`, mirroring `Apply.cs:61-84` and `:113-162`:
    - `NoMarker` when `MarkerRegex` doesn't match;
    - `Refused` when there is a dotted match, or any `AnyMarkerRegex` tail fails `ValidMarkerTail`;
    - otherwise `Fills(name)` when `EmptyValueRegex` or `UnquotedRegex` matches the text before the marker;
    - otherwise `SkipsPopulated`.
  - Generate every combination `MarkerSyntax.Format` can write: each allowed word set from `Words`, with every
    suffix. B5's words then join automatically. Put each in these lines; `Decide` must give `Refused` for every one:
    - `k: ""  # tswap: {m}`, `k: ''  # tswap: {m}`, `k: ""  #tswap:{m}`, `k: ""  # tswap : {m}`;
    - the JSON forms `"k": "# tswap: {m}"` and `"k": "# tswap: {m}",`.
  - Anchors: `Decide` fills `db-pw` on `k: ""  # tswap: db-pw` and refuses `db-pw:bogus`.
  - Two facts record known gaps:
    - the frozen check regex reads `pin` from `# tswap: pin:plain`, so an old `check` says OK (it fills nothing);
    - a wordless JSON marker, `"k": "# tswap: db-pw"`, is `SkipsPopulated`. That is why `json` is required.

**Break-it-once**
- Let `Parse` accept a repeated word: the `pin:plain:plain` row fails.
- Drop the optional `:` from `SpaceFormWord`: the `pin :plain` warning row fails.
- Drop the direct `\uFF1A` alternative: the `pin\uFF1Aplain` row fails (GLM r2 I1).
- Give the suggestion without checking `Parse`: the `single sign-on` conflict row fails.
- In the frozen copy, make `ValidMarkerTail` accept `(?::[a-z]+)*`: the legacy test fails, which shows it can fail.
- Scan the whole text in `UsesWords`: the per-line row fails.

## Task 3: `YamlTypes` and the `plain-type` field rule

**Code**
- `TswapCore/Markers/YamlTypes.cs` (D9): `Resolve12`, `Resolve11`, `PlainTypeOf`, `FitsPlain` and
  `TryParsePlainType`.
- The `plain-type` case in `FieldRules.Validate`.
- `ISecretLookup.FieldValue` and its three overrides.

**Tests**
- **`YamlTypesSpecTests`, generated from the specs' examples** (the controller's ask). `TswapTests/Markers/YamlSpecExamples.cs`
  holds each example below **verbatim**, as a C# raw string, with the page's URL and the section in a comment. The test
  parses each example with YamlDotNet's parser (through T72's `YamlSource.Open`). It then asserts that **every plain
  scalar value** in it resolves to the type stated for it. No example value is typed by hand outside the example text.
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
    JSON column: 0, 7, 58, −19.
  - Also, from the design's extra list: `0o17` → `int/str`, `0b101` → `str/int`, `1:30` → `str/int`, `08` →
    `int/str`, `~` → `null/null`, `y` → `str/bool`, `on` → `str/bool`, `.inf` → `float/float`, `1e5` → `float/str`,
    `1_000` → `str/int`, `2001-12-14` → `str/timestamp`.
  - **The two widenings, both ways:** `685.230_15e+03` and `2001-12-14 21:59:43.10 -5` must resolve as their pages'
    type with the brief's pattern. A second test runs the page's unwidened pattern and asserts it does **not** match
    them, so the reason for the deviation stays recorded.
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
| `2001-12-14` | `str/timestamp` | fits |
| `2001-12-14 21:59:43.10 -5` | `str/str` | no (the widening, and P5 isn't involved: it has no `: `) |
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
| `pin: ""  # tswap: pin:plain⏎` | `1234`, `plain-type` `hex` (written through the record API) | the unreadable-plain-type refusal (GLM r2 M2) |
| `pin: ""  # tswap: pin:plain⏎` | `0123` (`int/int`); `yes` (`str/str`); `~` (`str/str`); `685.230_15e+03` (`str/str`) | the plain refusal |
| plain values `a #b`, `a\t#b`, `x: y`, `ends:`, ` lead`, `trail `, `-x`, `?x`, `:x`, `#x`, `&a`, `*a`, `!t`, `\|x`, `>x`, `'q`, `"q`, `%x`, `@x`, `` `x ``, `,x`, `[x`, `{x`, `a\tb`, `a\nb`, `a\u2028b`, `a\u0085b`, `\uFEFFa`, a lone surrogate, the empty value | `str/str` | the plain refusal, exact text |
| plain values `a,b[c]{d}x`, `\u00E9\U0001F600abcdefg`, `x\u00A0yabcdef` | `str/str` | filled, text identical |
| single values `a\nb`, `a\tb`, `a\u2028b`, `a\u0007b`, a lone surrogate | | the single refusal, exact text |
| `pin:  # tswap: pin:plain⏎`; `pin: "x"  # tswap: pin:plain⏎` | | the D4.4 refusal (an unquoted placeholder; a non-empty value) |
| `- ""  # tswap: pin:plain⏎`, `pin: &a ""  # …⏎`, `pin: !!str ""  # …⏎`, `{pin: ""  # tswap: pin:plain⏎}⏎`, `pin:⏎  ""  # tswap: pin:plain⏎`, `KEY=""  # tswap: pin:plain⏎` | | the D4.4 refusal (MiMo r1 M7 for `KEY=`) |
| `pin: ""# tswap: pin:plain⏎` | | D4.1, line 1, column 8 |
| `pin: "# tswap: x"⏎k: ""  # tswap: pin:plain⏎`; `# tswap: pin:plain⏎` alone; `k: ""  # note # tswap: pin:plain⏎`; `k: ""  # tswap: pin:plain # tswap: o⏎`; `k: \|⏎  # tswap: o⏎j: ""  # tswap: pin:plain⏎` | | the D4.3 refusal |
| `k: ""  # tswap: pin:json⏎` (no file name) | | the `json`-in-YAML refusal |
| `pin: "# tswap: x"⏎k: ""  # tswap: pin:json⏎` | | the `json`-in-YAML refusal, line 2 (step 2 runs before step 3) |
| `{"k": "# tswap: pin:json:plain"}` as `v.json`; the same as `V.JSONC` | | the JSON-file refusal |
| `{"k": "# tswap: pin"}` as `v.json`; `{"k": ""  # tswap: pin}` as `v.json` | | the "carries ':json'" refusal, with the suggestion (design: no longer "already populated") |
| `{"k": "# tswap: pin:json:single"}` as `v.json` | | the conflict refusal (grammar first) |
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

`MarkerFillVerifyTests`: `Verify` is given an original and a filled text written by hand. It returns the culprit's
index, or −1.
- `a #b` written plain: index 0 (value).
- `x: y`: index 0 (structure).
- The marker comment moved to another line: refused.
- An untouched scalar changed elsewhere: refused.
- An alias renamed from `*a` to `*b`: refused.
- An anchor added to a mapping: refused.
- CRLF changed to LF inside an untouched double-quoted multi-line value: refused by (e).
- Two targets, the second broken: index 1.
- A correct fill: −1.
- `MarkerFill.StructureRefusal(line, tail)` gives D4.7's generic text exactly. That text is reachable only through
  `Verify`, because the pre-filters stop every public input first (GLM r2 M2).

**The invariant test (`MarkerFillInvariantTests`, one generated test).**

- **Generator**, deterministic: a fixed-seed `Random`, and no clock.
  - **Values:**
    - every `EvilValues.Cases` value, as ingest stores it;
    - 40 `int/int` and 40 `str/str` values, generated as `rotate` does;
    - every value in Task 3's `FitsPlain` table, and the plain-hostile values above.
  - **Words:** none, `plain`, `single`.
  - **The `plain-type` for `plain`:** the value's own `PlainTypeOf` when it is an allowed pair, and also one wrong
    allowed pair.
  - The case list is every value × word, plus the extra `plain` case with the wrong pair. Report the count.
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
- Require the key on the placeholder's line: the `? pin⏎:` row fails.
- Emit the burned warning before verifying: the "no warning when refused" row fails.
- Route by a case-sensitive extension: the `V.JSONC` row fails.
- Let a wordless JSON marker reach the line engine: the "carries ':json'" rows fail.
- Don't pass `source` in `run`: the worded `.json` run test fails.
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
| `a.yaml`: `k: ""  # tswap: pin` | today's line | JSON without `Words` or `Problem`, byte-identical to today's | 0 |
| `a.yaml`: `k: ""  # tswap: pin:x\u001b[2J` | the tail printed through `Printable` | | 1 |
| `a.yaml`: a burned secret with `:plain` | `⚠ pin:plain (line 1) — BURNED, needs rotation` | | 2 |

**Break-it-once**
- Map `BadMarker` to `ok` in `WriteJson`: the bad-marker JSON row fails.
- Let the any-match through at a dotted index: the `db.username` single-entry assertion fails.
- Print `SecretName` instead of the tail in the burned line: its row fails.
- Compare the extension case-sensitively: the `a.JSON` row fails.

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
  - `DeriveYubiKeyChars(FixedIkm, 300)` equals a vector recorded from 1d59eab before the change, so the default path
    stays byte-identical.
  - For both types over 200 fixed IKMs: position 0 is always in the first set, and the rest in the rest set.
  - Over 10,000 fixed IKMs, position 0 hits every character of the first set. This checks coverage; it is not a
    statistical test.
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
  - `import` of a v3 file holding `int/int` and the value `yes` warns once, for that name.
  - `restore` to a previous value that doesn't fit warns, and `ValueDecrypted` counts exactly one decryption, the same
    as without `plain-type`.
  - `ingest new --field plain-type=int/int` with `12a4` stores the value without a warning (the design's table).
- **No message in this task holds a value, or a length taken from a value:** assert each refusal and warning
  against its exact text.

**Break-it-once**
- Start `int/int` from the rest set: the first-digit assertion fails.
- Drop the stored-field lookup in `rotate`: the stored-type row fails.
- Print the length in the `plain-type` detail: the exact-text row fails.
- Decrypt again in `restore` instead of using `inspect`: the one-decryption assertion fails.
- Skip the warning in `import`: its row fails.

## Task 7: docs (last)

**Nothing goes inside the generated block.** `docs/commands.md:520-802` is generated from each command's `HelpUsage`
and `Description` (`TswapTests/Docs/CommandReference.cs`), and `CommandReferenceTests.CommandReferenceIsCurrent`
(`:45-56`) compares it verbatim. No command's `HelpUsage` or `Description` changes in this brief, so the block stays
as it is (MiMo r1 I1).

- **`docs/commands.md`:** a new section, "Marker words: `json`, `plain` and `single`", before "Fields". It covers:
  - the grammar, and D1's table in short;
  - what each word writes;
  - the YAML engine's rules: the file must be valid YAML; CRLF is kept; the placeholder is `""` or `''` after `key:`
    on its line; a non-empty value is refused; `.env` lines take no words;
  - the refusals, with no fallback to double quotes;
  - `plain-type`: the two schemas, the examples (`1234` is `int/int`, `0123` fits nothing, `yes` can't be
    `plain`), and that `single` always reads as a string;
  - that the YAML 1.1 resolvers follow yaml.org's type repository, widened where its own examples need it, so a
    real 1.1 parser may see a string where tswap refuses; that direction is fail-closed (MiMo r2 M7);
  - `check`'s `bad-marker`, and that `check` doesn't verify a marker's position (GLM r2 M7);
  - that JSON markers need `:json`, and that JSON files holding markers are refused until B4 fills them;
  - the upgrade path (D9);
  - that 0.3.x refuses worded markers, and an older `check` reads `pin:plain` as `pin`.
- **The well-known fields table (`:246-253`):** a `plain-type` row, with the behaviour of `create`, `rotate`,
  `ingest --rotate`, `add`, `import` and `restore`, and the ranges.
- **`docs/security-model.md`, "Files with secrets" (`:421-448`):** a paragraph on worded markers (the unquoted and
  single-quoted forms written and redacted, and the verify-or-refuse rule), and on `plain-type` as a visible field
  that says a secret's scalar type. It is the design's second deliberate disclosure, open to probing through
  `field set` (GLM r1 I4).

Write in British English; the spelling guard runs in the unit suite.

## Existing tests

**One owner-sanctioned change (owner decision 4, #171, 2026-12-04):**
`ReleasePackagingTests.Renovate_SecurityCriticalRule_NamesItsPackages_AndNeverAutomerges` (`:1926-1940`). Its expected
`matchPackageNames` list (`:1936-1937`) gains `"'YamlDotNet',"` as its last entry (Task 1). Nothing else in that test
changes.

**No other assertion is expected to change.** I checked each of these, and they should pass unchanged:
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
  found no test that fills, runs or checks a `.json` or `.jsonc` file holding a marker. The only `.json` files in the
  fill, run and check tests are vault and config files (`config.json`, exports), which hold no `# tswap:` text.
- **The space-form warning:** no test or doc has a marker followed by a space or `:` and then `json`, `plain` or
  `single`. I searched `TswapTests`, `TswapCore`, `TswapCli`, `docs`, `evals`, `contrib` and `README.md`.
- No test sets a field named `plain-type`.

Any other existing assertion that fails is a stop: list it in the report for the owner, and don't change it.

## Out of scope

- The JSON fill and the JSON sentinel's writes (B4).
- Block, chomping and indentation words (B5a); `node` words (B5b).
- Extract itself (B1, B3).
- `check --plaintext` (B6).
- `tocomment`, which still writes wordless markers.
- `check` testing a `:plain` secret's `plain-type`, or a marker's position.
- `# tswap: :plain` and `# TSWAP:`, which every engine ignores, as today.
- The prompt text (`tswap prompt`).
- Moving the line engine onto the parser (#470, B7).
- Concurrent fills and the atomicity of `run`'s copy: today's behaviour, unchanged.

## Report

- the commit list;
- each task's first failure, quoted;
- each break-it-once check: the line you changed and the test that failed;
- the invariant test's case count, final counters and run time;
- any spec pattern or example that differs from D9 or Task 3;
- the binary size before and after (`ls -l` of a local Release publish on Linux x64);
- `./runtests.sh`'s summary lines.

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
