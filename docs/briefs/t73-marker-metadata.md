# Brief T73: Marker metadata: the fill writes plain and single-quoted values exactly (#171)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.4. Brief B2 of the approved #171 design (`docs/design/2026-12-171-bootstrap-design.md` on branch
`design/171-spike` at 3beb235, "The marker vocabulary", "Briefs"; owner approval on #171, 2026-12-04). Base
`origin/main` at 1d59eab; branch `brief/t73`; every citation is at 1d59eab unless it names the design branch.

Read AGENTS.md and CLAUDE.md first, then: the design's sections "The marker vocabulary", "Refusal table" and "Tests",
and the spike record's section 1 (`docs/design/2026-12-171-bootstrap-spike.md` on the same branch); T72's brief (`docs/briefs/t72-extract-detect.md` on `brief/t72` at 2d01640: "Interfaces", D3, D5, Tasks 1 and 2, whose `TswapCore/Yaml/` layer this brief consumes); `TswapCore/Apply.cs`
(the regexes `:10`, `:14`, `:16`, `:17`, `:20`, `:23`; `ApplySecretsReporting` `:45-168`, its #311 refusal `:69-77`
and unknown-marker refusal `:79-82`; `EscapeForDoubleQuotes` `:216-233`; `IsControlCharacter` `:205-206`);
`TswapCore/Check.cs` (`MarkerRegex` `:8`, `MarkerRef` `:15`, `ScanFile` `:24-53`, `SecretStatus` `:144`,
`CheckMarkers` `:152-183`); `TswapCli/Commands/CheckCommand.cs` (`:13-129`); `TswapCli/CliJson.cs:19`;
`TswapCli/Commands/RunCommand.cs` (`:222`, `ReadSource` `:507-526`); `TswapCli/Commands/ApplyCommand.cs:38`;
`TswapCli/Commands/CreateCommand.cs` (`Charset` `:11`, `GenerateValue` `:83-106`, `DeriveYubiKeyChars` `:129-143`,
`RejectionSampleChars` `:153-165`); `TswapCli/Commands/RotateCommand.cs` (`:18-78`);
`TswapCli/Commands/IngestCommand.cs` (`:12-70`); `TswapCli/SecretRotation.cs` (`Report` `:59-66`);
`TswapCli/ValueCommandFields.cs` (`Take` `:59-111`, `Stage` `:125-164`); `TswapCore/Fields/FieldRules.cs`
(`KnownKinds` `:24-25`, `Validate` `:83-100`); `TswapCore/VaultWriter.cs` (`ReadCurrentValue` `:70-83`, `Fields`
`:143-148`); `TswapCore/Validation.cs` (`Printable` `:63`, `MaxGeneratedLength` `:125`, `ShortValueLength` `:168`,
`ValidateLength` `:181-187`); `TswapCli/ValueWarnings.cs`; `TswapTests/EvilValues.cs` (`Cases` `:73`),
`TswapTests/CreateCommandEntropyTests.cs`, `TswapTests/ApplyTests.cs`, `TswapTests/RunFileTokenTests.cs` (`:704-726`,
`:1083`), `TswapTests/Totp/RunTotpTests.cs:401`, `TswapTests/FieldTokenRefusalTests.cs` (`:136-155`); `docs/commands.md`
(well-known fields `:246-253`, `### create` `:546`, `### rotate` `:562`, `### check` `:618`).

One commit per task, test first, a break-it-once check per key test (name in the commit message which line you
changed and which test failed), `./runtests.sh --unit` after each task, the full `./runtests.sh` at the end. No
hardware suites, `ykman`, `sudo`, real YubiKeys or `~/.config/tswap`. Commits end with
`Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`, explicit-path commits (`git commit -F msg -- <paths>`), no
push, merge or rebase. Stop and report when the brief can't be built as written. **No existing test's assertion
changes except the one owner-sanctioned change named in "Existing tests"**; if another fails, stop and report. No message and no custom test failure text contains a
secret value or anything derived from one (length, prefix, hash). Tests use `TestTime.Fixed` or a fake
`TimeProvider`, never the real clock, and no sleeps.

**Test first, every task:** write the task's tests, run them and quote the failures in your report, then write the
code. A test that pins behaviour that already holds passes when written; its break-it-once mutation is the evidence.

## What is wrong (evidence)

1. **The fill writes every value double-quoted, so a non-string value comes back a string.** A marker line is filled
   by `Apply.ApplySecretsReporting` (`Apply.cs:45-168`), the one path behind `apply` (`ApplyCommand.cs:38`) and
   `run … {{@file}}` (`RunCommand.cs:222`). A `""` placeholder or no placeholder is filled double-quoted (`:117-139`,
   `:144-156`); a `''` placeholder is filled single-quoted, but silently switches to double quotes when the value holds
   a control character (`:130-131`). `pin: ""  # tswap: pin` with value `1234` becomes `pin: "1234"`, a string where
   the file had a number (spike, section 1, "Types change"). Extract (B3) can't convert a plain or single-quoted value
   exactly until the marker can say how to write it (owner decision 4, 2026-12-04).
2. **The owner's space-separated spelling would not fail closed.** `AnyMarkerRegex` (`Apply.cs:14`) ends a marker at
   white space, so in `# tswap: pin plain` the word is invisible: 0.3.3 fills `pin` double-quoted. A colon-joined word
   (`pin:plain`) is refused by 0.3.3 (`Apply.cs:79-82`, `ValidMarkerTail` `:17`). The design's table ("Colon-joined,
   not the space-separated form") and the owner's ruling (#171, 2026-12-04, answer 1) fix the colon form.
3. **`check` doesn't read suffixes.** `Check.MarkerRegex` (`Check.cs:8`) matches `pin` inside `pin:bogus`, so
   `check` reports a marker `apply` refuses as OK. With marker words it must know the vocabulary.
4. **`rotate` and `create` can't keep a value plain-safe.** Both draw from one 76-character set that includes `#`,
   `:`, `&`, `*`, `!`, `%` and `@` (`CreateCommand.cs:11`), so rotating a secret that a `:plain` marker uses would
   give a value the plain fill must refuse (owner decision 4: "Rotation must keep `plain` values plain-safe").

## Owner decisions this brief builds on (#171, 2026-12-04)

1. Marker words are colon-joined: `pin:plain`, `pin:previous:plain`.
2. `plain`: the fill writes the value unquoted only when it re-parses as exactly one plain scalar with the same text;
   otherwise it refuses. Older versions refuse the unknown marker. Rotation keeps `plain` values plain-safe.
3. A YAML parser dependency (YamlDotNet, +0.9 MB per binary) is accepted.
4. YamlDotNet joins Renovate's security-critical, never-automerged rule (it parses the files tswap fills with
   secrets). The resulting change to the expected list in
   `ReleasePackagingTests.Renovate_SecurityCriticalRule_NamesItsPackages_AndNeverAutomerges` is **owner-sanctioned**
   ("Existing tests").
5. `charset` as D9 states it: `digits` defaults to 15 digits; `rotate` without a length refuses when the current
   value's length is outside the charset's range, and never prints that length.

## Design decisions

**D1. The marker grammar (parser-first).** The marker text is found as today: `AnyMarkerRegex`
(`#\s*tswap\s*:\s*([a-zA-Z0-9_-]+(?::[^\s#]*)*)`, `Apply.cs:14`, unchanged), whose group 1 is the **tail**, ending at
white space (.NET `\s`, which includes U+00A0 and the Unicode spaces) or `#`. The `#311` dotted check
(`DottedMarkerRegex`, `:16`) still runs first on each line and keeps its messages. The tail is then read by
`MarkerSyntax.Parse`:

- Split the tail on `:` (ordinal). Part 0 is the name: `[a-zA-Z0-9_-]+` (it already is, by the regex).
- Part 1, when it is `previous`, `totp` or `discarded` (ordinal, lower case), is the suffix.
- Every later part is a **word** from the closed allow-list `MarkerSyntax.Words`: in this brief `plain` and `single`.
  Words may come in any order after the name and suffix; `Format` writes them in allow-list order.
- Refused, each with the reason sentence below: an empty part (`pin:`, `pin::plain`, `pin:plain:`); a suffix after a
  word or a second suffix (`pin:plain:previous`, `t:previous:totp`); a part that is neither (any case other than
  lower: `Plain`, `PLAIN`; a B5 word such as `literal`, `node`, `indent2` in this version; lookalikes such as `pIain`
  or `plain` followed by U+200B, which `[^\s#]` keeps in the tail); a word given twice (`pin:plain:plain`); a
  conflicting pair (`pin:plain:single`, `pin:single:plain`).
- The grammar leaves room for B5: B5 adds its words to `Words` and its conflicts to the conflict table (`plain` with
  `single` is the only row here); no other code path names words.

| Tail | Result |
|---|---|
| `pin`, `pin:previous`, `pin:totp`, `pin:discarded` | wordless (today's fill, unchanged) |
| `pin:plain`, `pin:single`, `pin:previous:plain`, `pin:totp:plain`, `pin:discarded:single` | worded |
| `pin:`, `pin::plain`, `pin:plain:` | refused, empty part |
| `pin:plain:previous`, `t:previous:totp`, `pin:totp:discarded` | refused, suffix out of place |
| `pin:Plain`, `pin:PLAIN`, `pin:literal`, `pin:node`, `pin:bogus`, `pin:plain.x`, `pin:pIain`, `pin:plain​` (U+200B) | refused, unknown part |
| `pin:plain:plain` | refused, repeated word |
| `pin:plain:single`, `pin:single:plain` | refused, conflicting words |
| `pin plain` (space) | tail `pin`, wordless; the space-form warning (D2) |

What else the marker text can hold, and what happens to it: a second marker on the same line is a second regex match
and is read and judged on its own, as today (in the new engine, D4, it is refused); text after the tail (a note) is
ignored, as today, except D2's warning; a line break can't occur (lines are split first). The prefix keeps today's
spelling rules (`#\s*tswap\s*:\s*`, case-sensitive `tswap`).

**D2. Refusal and warning texts.** The refusal for a malformed tail keeps today's text as its first sentence and adds
one reason sentence (so `RunTotpTests.cs:401` and `RunFileTokenTests.cs:709`, `:1083`, which assert the first part
with `Contains`, are unchanged):

```
Unknown marker '# tswap: {Printable(tail)}' (line {N}): the suffixes are ':previous', ':totp' and ':discarded'. {reason}
```

| Reason | Text |
|---|---|
| empty part | `Every ':' must be followed by a suffix or a word.` |
| suffix out of place | `One suffix at most, right after the name.` |
| unknown part | `After the name and suffix come marker words, lower case and joined with ':': 'plain' and 'single' (# tswap: NAME:plain, # tswap: NAME:previous:single).` |
| repeated word | `Each word may appear once.` |
| conflicting words | `'plain' and 'single' can't be combined.` |

The **space-form warning** (my call, a warning, not a refusal, because free text after a marker is legal today): when
the text right after a tail is white space followed by a word that equals, ignoring case, one of `plain`, `single`,
`literal`, `folded`, `strip`, `keep`, `node`, `node1`…`node9`, `indent1`…`indent9`, and that word ends at white space,
`#` or the end of the line, both engines write to `warnings`:
`Warning: line {N}: '# tswap: {tail} {word}': a word after a space isn't read; marker words are joined with ':' (# tswap: {tail}:{word lower-cased}).`
The fill goes on as today (the word is not applied).

**D3. Which engine fills a file.** `ApplySecretsReporting` first runs `MarkerSyntax.UsesWords(content)`: true when any
`AnyMarkerRegex` match on any line has a tail that `Parse` accepts **with at least one word**. Then:

- **false:** today's line engine runs, unchanged except that `ValidMarkerTail.IsMatch` (`:80`) becomes
  `MarkerSyntax.Parse(…) is { Words.Count: 0 }` (identical on every tail it accepted or refused before; a worded tail
  can't reach it) with D2's message, plus D2's warning. CRLF is still turned into LF (`:58`).
- **true:** the new engine, `MarkerFill.Fill` (D4), fills the whole file, wordless markers included.

So every file that fills today, and every file that fails today, is decided as before (no file holds a worded marker
yet), and Helm templates and other non-YAML files keep working.

**D4. The new engine (YAML only; JSON is B4).** Input is the file's text as read (`File.ReadAllText`, which drops a
UTF-8 BOM). Nothing is written, warned or reported unless every step passes; any refusal is a `TswapException` and
nothing is filled.

1. **Read** with `MarkerYaml.Read` (D5). Not valid YAML: `Line {L}, column {C}: the file isn't valid YAML, so its
   marker words can't be filled; nothing was filled.` (L and C from the exception's position; the parser's own message
   is never shown: it can carry input, design "Parsing"). Deeper than 64 (B1's rule: the event that would make the
   open mappings and sequences 65): `Line {L}, column {C}: the file nests deeper than 64 levels; nothing was filled.` Note that `key: ""# tswap: x:plain` (no space before `#`) is not valid YAML (probe
   below), so it is refused here, where today's engine inserts the space.
2. **Markers are comments.** A marker comment is an inline comment event whose source text (`text[Start..End)`)
   matches `^#\s*tswap\s*:\s*` and whose first `AnyMarkerRegex` match starts at the comment's start. For each: the
   dotted check (`Apply.cs:69-77` text), then `MarkerSyntax.Parse` (D2 refusal).
3. **Safety net, shape-independent:** every `AnyMarkerRegex` and `DottedMarkerRegex` match in the whole text must
   start exactly at a marker comment's start, and each marker comment holds one match. Otherwise:
   `Line {N}: '# tswap:' text that isn't a marker comment after a value (inside a value, a second marker in one comment, or a comment on its own line); nothing was filled.`
   This covers marker-shaped text in quoted or block values, in comments after prose, and on comment-only lines,
   whatever the layout.
4. **Target.** The scalar event right before the marker comment event must be: not a key; style `DoubleQuoted` or
   `SingleQuoted`; value `""`; no anchor and no tag; inside a mapping whose `MappingStart` style is `Block`; preceded
   by its key, a scalar with `IsKey` that starts on the same line; and its token ends on the comment's line. Line
   numbers are the 1-based `Line` of the token spans (B1's `YamlTokenSpan.Line`) and of the comment event's `Start`.
   Otherwise:
   `Line {N}: '# tswap: {tail}' must follow an empty quoted value of a key on the same line (key: ""  # tswap: {tail}); nothing was filled.`
   (A sequence entry, a value on its own line, `? k`, flow collections, anchors and tags are B5's `node` words.)
5. **Values.** In file order, each marker's secret is resolved exactly as today (`:84-103`: the "not found",
   unreadable and "no previous value" texts, `ResolveToken`), then its text is formed:
   - **no word:** as today for that placeholder: `""` → `"` + `EscapeForDoubleQuotes(value)` + `"`; `''` →
     single-quoted with `''` escaping, or double-quoted when `HasControlCharacter(value)` (`:130-132`).
   - **`plain`:** refused unless `MarkerFill.PlainSafe(value)` (D6); the text is the value itself.
   - **`single`:** refused unless `MarkerFill.SingleSafe(value)` (D6); the text is `'` + `value.Replace("'", "''")` +
     `'`. Never double quotes.
   The `plain` and `single` refusals (one text each, whatever the reason, so nothing about the value is said):
   - `Line {N}: '# tswap: {tail}': the value of '{token}' can't be written exactly as a plain YAML scalar, so nothing was filled. Drop ':plain' to fill it quoted, or give the secret a plain-safe value (the field charset, docs/commands.md).`
   - `Line {N}: '# tswap: {tail}': the value of '{token}' can't be written exactly as a single-quoted YAML scalar (no line breaks, tabs or control characters), so nothing was filled. Drop ':single' to fill it double-quoted.`
6. **Write** each text over its placeholder's token span (`""` or `''`), last span first. Everything else, line
   endings included, is kept byte for byte (CRLF is **not** turned into LF in this engine).
7. **Verify (D7)**; on failure the refusal names the first marker in file order whose fill alone fails: the
   `plain`/`single` texts above for a worded marker, else
   `Line {N}: filling '# tswap: {tail}' changed the file's structure; nothing was filled.`
8. Then, in file order, the burned warnings with today's text (`:133-134`), and the report rows for `run`'s redaction:
   `(token, value, written)` where written is the text without its outer quotes (plain: the value; single: the
   `''`-escaped text; double: the escaped text), as today's `Report` (`:50-57`).

**D5. The YAML layer is B1's (T72); T73 consumes it.** Controller ruling (2026-12-04): T72 owns
`TswapCore/Yaml/` (T72 brief `docs/briefs/t72-extract-detect.md` on `brief/t72` at 2d01640, Task 2): `YamlTokenKind`,
`YamlTokenSpan(Kind, Start, End, Line, Column)`, `SpanRecordingScanner` (with `Tokens` and
`TryFindScalar(long endIndex, out int tokenIndex)`), `YamlSource.WithoutBom` and `YamlSource.Open`, the depth cap of 64
and message-free errors. T73 defines no reader, scan or exception type of its own in `TswapCore/Yaml/`. It needs three
**additions to that layer**, which the controller carries to T72 (interface requirements on T72):

- **A1, comments.** `YamlSource.Open(string textWithoutBom, out SpanRecordingScanner scanner, bool withComments = false)`:
  `skipComments: !withComments`. The default keeps B1's behaviour exactly. With comments on, YamlDotNet's parser emits
  `Comment` events (with `Start`/`End` marks and `IsInline`) between the other events, and the scalar events and their
  token spans are the same (probe below).
- **A2, the comment token kind.** `YamlTokenKind.Comment` (appended last), so `Tokens` labels a `Tokens.Comment` as
  such and not `Other`. `TryFindScalar` is unaffected.
- **A3, one depth constant.** `YamlSource.MaxDepth = 64`, used by B1's own depth check, so B1 and T73 can't drift.

T73's own helper, `TswapCore/Markers/MarkerYaml.cs` (internal), on top of that layer:

```csharp
namespace TswapCore.Markers;

/// <summary>One parsing event, with the span of its token for a scalar (B1's TryFindScalar: the token, not the event,
/// which would include anchors and tags) and of the event otherwise; Start/End in UTF-16 code units of the text read,
/// Line 1-based.</summary>
internal sealed record MarkerYamlNode(ParsingEvent Event, int Start, int End, int Line);

internal static class MarkerYaml
{
    /// <summary>YamlSource.WithoutBom, then YamlSource.Open(text, out scanner, withComments: true), every event read
    /// into nodes (indices against the original text). A YamlException, or an event that would make the open mappings
    /// and sequences more than YamlSource.MaxDepth, throws MarkerYaml.Invalid(line, column, tooDeep), a TswapException
    /// carrying D4.1's text: the parser's message and the exception are never kept (not even as inner).</summary>
    public static IReadOnlyList<MarkerYamlNode> Read(string text);
}
```

Every read also runs with comments off (B1's default `Open`) and must give the same non-comment events with the same
spans; a difference refuses as not valid YAML (a guard against the comment mode parsing differently from the mode B1
detects with). The reflection serialiser (`YamlDotNet.Serialization`) is never used; B1's `YamlDotNetUsageTests` guards
that.

Probe (YamlDotNet 18.1.0, a throwaway console run on 2026-12-04, Parser over a recording scanner with comments on):
`pin: ""  # tswap: pin:plain` gives the scalar `[5,7)` DoubleQuoted then a `Comment` event `[9,27)` inline; the
same over CRLF keeps offsets; `pin: ""# tswap: pin:plain` is a parser error at 1:8; `pin:  # tswap: x` gives the
comment **before** an empty plain scalar `[4,4)` (so D4.4 refuses it: no placeholder token); `- ""  # tswap: x`
gives a scalar in a `SequenceStart` (D4.4 refuses); `a: ""  # tswap: a:plain # tswap: b` is **one** comment
(D4.3 refuses); written plain, `a #b` re-parses as `a` plus a comment, `x: y`, `- x`, `%x`, `@x`, `` `x `` are parse
errors, `x<U+0085>y` and `x<U+2028>y` are line breaks (parse error at 2:1), and `?x`, `:x`, `-x`, `a,b[c]{d}`, `a<TAB>b`
re-parse as one plain scalar with the same text. **A `Scanner` iterated on its own (without the parser) did not
terminate on `pin: x: y`**: only ever use the scanner under the `Parser`.

**Merge order with T72.** Whichever of T72 and T73 merges first adds YamlDotNet (`[18.1.0]` in `TswapCore.csproj`,
written exactly as T72's Task 1 fixes the line, and the three regenerated `packages.lock.json`, AGENTS.md "Lock
files"). If T72 has merged when T73 is built, merge `main` first and add only A1 to A3 (if T72 already has them, add
nothing to `TswapCore/Yaml/`). If T73 is built first, Task 1 creates `TswapCore/Yaml/SpanRecordingScanner.cs` and
`YamlSource.cs` with exactly T72's Task 2 signatures and behaviour plus A1 to A3, and T72 then merges `main` and drops its
own copies of those two files. Either way there is one scanner in the code base. If T72's layer as merged can't give
D4 and D7 what they need, stop and report.

**D6. Plain-safe and single-safe (parser-first: YAML 1.2.2 `ns-plain-first`, `ns-plain-safe(c)`, `nb-ns-plain-in-line`,
`c-printable`, and YAML 1.1's line breaks).** Both are pre-filters; D7's re-parse is authoritative, so a value both
pass can still be refused, never the other way round.

`PlainSafe(v)`, block context only (B2 fills only block-mapping values):
- P1 not empty;
- P2 no character with `Apply.IsControlCharacter` (C0 including tab, CR and LF, DEL, C1 including U+0085, U+2028,
  U+2029, U+FFFE, U+FFFF), no U+FEFF, no lone surrogate (`UnicodeText.FindLoneSurrogate`);
- P3 neither the first nor the last character is white space (`char.IsWhiteSpace`: YAML trims spaces, and a parser
  that counts U+00A0 as space would differ);
- P4 the first character is none of `, [ ] { } # & * ! | > ' " % @` and backtick (the YAML 1.2 `c-indicator`s other
  than `- ? :`); if it is `-`, `?` or `:`, the value has a second character (P3 makes it non-space), as
  `ns-plain-first` allows;
- P5 it contains neither `": "` nor `" #"`, and doesn't end with `:`.

Flow indicators inside the value (`a,b[c]`) are allowed: plain-safe in block context in YAML 1.1 and 1.2.

`SingleSafe(v)`: S1 = P2 (an empty value is allowed: `''`). Tab is refused although YAML 1.2 allows it in quotes, as
today's engine treats it (`:130-131`).

**D7. Verification (shape-independent).** Read the filled text with `MarkerYaml.Read`. It must parse, and pairwise with
the original's nodes: the same count and the same event type; scalars with the same `IsKey`, anchor and tag; mapping
and sequence starts with the same style; comments with the same text and `IsInline`, each on the same line as before;
every scalar that wasn't a target with the same value and style; each target scalar with the stored value (ordinal),
the written style (`Plain`, `SingleQuoted` or `DoubleQuoted`), on the same line as its key, and, for `plain`, its source
span text equal to the value. `MarkerFill.Verify(original, filled, targets)` is `internal` so tests can hand it a filled
text the pre-filters would never produce.

**D8. `check` learns the vocabulary.** `Check.ScanFile` reads each line's `DottedMarkerRegex` and `AnyMarkerRegex`
matches (a dotted match replaces the any-match at the same index): a dotted one, or a tail `MarkerSyntax.Parse`
refuses, is a `MarkerRef` with `Problem` set (the reason sentence of D2, or `Fields aren't substituted.` for a dotted
one); an accepted tail is a `MarkerRef` with `SecretName` = name plus suffix (as today) and `Words`. New status
`SecretStatus.BadMarker`, decided before any vault lookup. Text: `  ✗ {Printable(tail)} (line {N}) — BAD MARKER: {problem}`;
JSON status `bad-marker`; it counts with the missing ones (exit 1). `CheckEntry` gains `string? Words = null` (the words
joined with `:`, only when there are any; the context already omits nulls, `CliJson.cs:59`), so wordless JSON is
byte-identical. The text line for a worded marker prints the tail (`✓ pin:plain (line 3)`); for every wordless marker
the tail equals `SecretName`, so today's lines are unchanged. Check doesn't decrypt anything and doesn't test whether a
value is plain-safe (that would need the value).

**D9. The `charset` field.** A well-known field, stored as fields are (plain metadata, #311): `digits` or `alnum`.

- `FieldRules.Validate` refuses any other value:
  `Refused field 'charset': {shown} is not a known charset (use digits or alnum).` A merged or imported record may
  still carry another value; commands that read it refuse then (below).
- `TswapCore/ValueCharset.cs`: `public enum ValueCharset { Digits, Alnum }` and `public static class ValueCharsets` with
  `Parse(string text)` (null when unknown), `Fits(string value, ValueCharset)` (Digits: non-empty, ASCII `0-9` only;
  Alnum: non-empty, ASCII letters and digits only), `First(c)` (`123456789`; the 52 ASCII letters), `Rest(c)`
  (`0123456789`; the 62 ASCII letters and digits), `MinLength(c)` (1; 8), `MaxLength(c)` (15;
  `Validation.MaxGeneratedLength`), `DefaultLength(c)` (15; 32). Why: no leading zero (YAML 1.1 octal, dropped in 1.2),
  at most 15 digits (exact as a double), an alnum value starting with a letter and 8 or more long can't read as a
  number, boolean or null in YAML 1.1 or 1.2 (the longest 1.1 boolean, `false`, has 5 letters).
- **Generation.** `CreateCommand.GenerateValue(ctx, config, length, ValueCharset? charset = null)`: null is today's
  path, unchanged. With a charset, position 0 is drawn uniformly from `First`, every other position from `Rest`, on both
  paths: the CSPRNG path with `RandomNumberGenerator.GetItems`; the YubiKey path with
  `DeriveYubiKeyChars(ikm, length, first, rest)`, rejection-sampling position 0 against `first`'s own ceiling and the
  rest against `rest`'s, over the same HKDF stream. `DeriveYubiKeyChars(ikm, length)` calls it with `Charset, Charset`
  and gives byte-identical output to today's (a test pins a fixed-IKM vector taken from the code before the change).
- **`create`**: the charset is this call's `charset` field (`--field charset=…`/`--fields`); an explicit length outside
  `MinLength..MaxLength` is refused: `Invalid length {n} for charset '{c}': a {c} value is {min} to {max} characters long.`;
  no length gives `DefaultLength`. The output line stays `✓ Secret 'NAME' created ({length} chars)`.
- **`rotate`**: the charset is this call's `charset` edit when it has one (a value, or an unset: then none), else the
  stored live field (`writer.Fields(name)`). An unknown stored value refuses:
  `'{name}' has the field charset '{FieldRules.Escape(v)}', which isn't digits or alnum; fix it with 'tswap field set {name} charset=digits' (or alnum) first.`
  An explicit length is checked as for `create`. Without a length and with a charset, the length is the current
  value's, in Unicode scalars, counted from the bytes `ReadCurrentValue` returns without making a string; rotate reads
  those bytes **once** for this and the TOTP check (`RefuseTotpSeed`, `:62-78`), then zeroes them (AGENTS.md "rotate
  only the current value, once"). Unreadable current value, or a length outside the range:
  `Give a length: the current value of '{name}' can't set it for charset '{c}' ({min} to {max} characters).` The report
  never prints that length (ValueWarnings' rule: never a value's length): detail
  `new random value from charset {c}, as long as the old one`; with an explicit length,
  `new {length}-char random value from charset {c}`; without a charset, today's `new {length}-char random value`.
- **`ingest` and `ingest --rotate`**: after the commit, when the effective charset (this call's edit, else for
  `--rotate` the stored field) is set and `!Fits(value, c)`, stderr gets
  `Warning: the value of '{name}' has characters outside its charset ({c}); a ':plain' marker fills it only if it is plain-safe, and 'rotate' will generate from {c}.`
  It still stores (owner: warnings over refusals; the fill refuses what isn't plain-safe anyway). An unknown stored
  charset gives no warning here (rotate refuses it).
- `add`, `import`, `field set` and merges don't check values against the charset (they don't decrypt for it).

**D10. Nothing about a value leaves the process.** Every message above names lines, markers, tokens and fields only.
Values are .NET strings in this engine, as in today's (not zeroable); byte arrays tswap owns are zeroed.

## Task 1: B1's YAML layer with comments, and `MarkerYaml`

Code: per "Merge order with T72" (D5): YamlDotNet and the lock files if they aren't on `main`; A1 to A3 in
`TswapCore/Yaml/` (or T72's Task 2 files plus A1 to A3 when T73 goes first); `TswapCore/Markers/MarkerYaml.cs`.
Renovate (owner decision 4), whichever brief added the package: in `renovate.json5`'s last `packageRules` entry (the
security-critical rule, `:108-124`), append `'YamlDotNet',` after `'Otp.NET',` in `matchPackageNames` (`:111-118`) and
add "YamlDotNet (parses the files tswap fills with secrets)" to its `description` (`:109`) before "Never automerged";
the rule stays last. Test first: change the expected list in
`ReleasePackagingTests.Renovate_SecurityCriticalRule_NamesItsPackages_AndNeverAutomerges` (`:1936-1937`) to end
`"'Otp.NET',", "'YamlDotNet',"`, run it and quote the failure, then edit `renovate.json5`; update the test's summary
(`:1923-1924`) to name YamlDotNet. This is the one sanctioned assertion change (owner decision 4); the Task 1 commit
message says so.

Tests (`TswapTests/Markers/MarkerYamlTests.cs`; when T73 goes first, also T72's Task 2 scanner tests for the files it
adds, copied from T72's brief):

| Input | Expected |
|---|---|
| `pin: ""  # tswap: pin:plain\n` | nodes: key scalar `[0,3)`, value scalar `[5,7)` DoubleQuoted `""`, comment `[9,27)` inline, all line 1 |
| the same with `\r\n` and a second line `x: y\r\n` | the same first spans; `x` at `[30,31)`, line 2 |
| `base: &x s3cr3t\n` | the value node's span is `[9,15)` (the token, not `&x`) |
| `\uFEFFpin: ""  # tswap: pin\n` | spans shifted by one (indices against the original text) |
| `pin: ""# tswap: x\n` | D4.1's not-valid text, line 1, column 8, and no inner exception |
| 64 nested `[` closed / 65 nested | read / D4.1's depth text |
| an invalid document holding an evil value at the error position (`EvilValues.Cases`, each) | the message holds no `Redaction.Variants` of the value |
| every probe row of D5 and every template of Task 3's invariant generator | comments-on and comments-off reads give the same non-comment events and spans |
| A1: `YamlSource.Open(text, out scanner)` (default) on `a: b  # c` | no comment event, no `Comment` token (B1's behaviour) |

Break-it-once: use the event span instead of `TryFindScalar` (the `&x` row fails); drop the depth counter (the nesting
row fails); keep the `YamlException` as inner (the no-inner assertion fails); make A1's default `withComments: true`
(the A1 row fails).

## Task 2: the marker grammar, its refusals, the space-form warning, and 0.3.3's refusal of every word

Code: `TswapCore/Markers/MarkerSyntax.cs` (public: `Words`, `Suffixes`, `record ParsedMarker(string Name, string?
Suffix, IReadOnlyList<string> Words)` with `Token` = name plus suffix, `Parse(string tail, out string? problem)`,
`Refusal(string tail, int line, string problem)`, `Format(string name, string? suffix, IEnumerable<string> words)`,
`UsesWords(string content)`, `SpaceFormWord(string restOfLine)`); `Apply.cs` `:79-82` through it (D3), D2's warning in
the line engine.

Tests:
- `MarkerSyntaxTests`: every row of D1's table → its result and, for refusals, the exact D2 message (theory data).
  `Format` round-trips through `Parse` for every suffix × word.
- Apply (line engine) rows: `pin: ""  # tswap: pin:plain:plain` → `Unknown marker '# tswap: pin:plain:plain' (line 1): the suffixes are ':previous', ':totp' and ':discarded'. Each word may appear once.`;
  `pin: ""  # tswap: pin plain` → filled `"…"` exactly as without ` plain`, and the D2 warning on the warnings writer;
  `pin: ""  # tswap: pin  single sign-on` → the warning (`single` followed by a space); `pin: ""  # tswap: pin  singles`
  → no warning.
- **`Legacy033MarkerTests`** (the old-version proof): `TswapTests/Markers/Legacy033Markers.cs` holds a **frozen copy** of
  `Apply.cs:10`, `:14`, `:16`, `:17` and `Check.cs:8` as they are at 1d59eab (verbatim, with a comment saying they
  must never be updated) and `Decide(line)`: `NoMarker` when `MarkerRegex` doesn't match, else `Refused` when a dotted
  match exists or any `AnyMarkerRegex` tail fails `ValidMarkerTail`, else `Fills(group 1)` (`Apply.cs:61-84`). For every
  combination `MarkerSyntax.Format` can write from `Words` (each single word, each with every suffix: generated from
  the allow-list, so B5's words join automatically) in the lines `k: ""  # tswap: {m}`, `k: ''  # tswap: {m}`,
  `k: ""  #tswap:{m}`, `k: ""  # tswap : {m}`: `Decide` is `Refused`. Anchors: `Decide` fills `db-pw` on
  `k: ""  # tswap: db-pw` and refuses `db-pw:bogus`. A second fact records the known harmless gap: the frozen check
  regex reads `pin` from `# tswap: pin:plain` (old `check` says OK; it fills nothing).

Break-it-once: let `Parse` accept a repeated word (the `pin:plain:plain` row fails); in the frozen copy, make
`ValidMarkerTail` accept `(?::[a-z]+)*` (the legacy test fails, showing it can fail).

## Task 3: the new fill engine (`apply`, `run {{@file}}`)

Code: `TswapCore/Markers/MarkerFill.cs` (D4, D6, D7), the dispatch in `ApplySecretsReporting` (D3). `apply` and `run`
need no change (both call `ApplySecretsReporting`).

Tests (`MarkerFillTests`, through `Apply.ApplySecretsReporting` with a `SecretsDb` built with `TestTime.Fixed`):

| File (`⏎` LF, `␍⏎` CRLF) | Value | Result |
|---|---|---|
| `pin: ""  # tswap: pin:plain⏎` | `1234` | `pin: 1234  # tswap: pin:plain⏎` |
| `pin: ''  # tswap: pin:plain␍⏎x: y␍⏎` | `1234` | `pin: 1234  # tswap: pin:plain␍⏎x: y␍⏎` (CRLF kept) |
| `a:⏎  b: ""  # tswap: pin:single⏎` | `it's #1: x` | `a:⏎  b: 'it''s #1: x'  # tswap: pin:single⏎` |
| `- k: ""  # tswap: pin:plain⏎` | `abc-DEF.9` | `- k: abc-DEF.9  # tswap: pin:plain⏎` |
| `"a#b": ""  # tswap: pin:plain⏎` | `x1` | filled |
| `pin: ""  # tswap: pin:previous:plain⏎` | previous `4321` | `pin: 4321  # tswap: pin:previous:plain⏎` |
| `pin: ""  # tswap: pin:plain⏎other: ""  # tswap: o⏎` | `1234`; o `a"b` | `pin: 1234  …⏎other: "a\"b"  # tswap: o⏎` (wordless marker filled as today) |
| plain values `a #b`, `x: y`, `ends:`, ` lead`, `trail `, `-`, `- x`, `#x`, `&a`, `*a`, `!t`, `\|x`, `>x`, `'q`, `"q`, `%x`, `@x`, `` `x ``, `,x`, `[x`, `{x`, `a⇥b`, `a⏎b`, `a b`, `a\u0085b`, `﻿a`, a lone surrogate, `` (empty) | | the D4.5 plain refusal, exact text |
| plain values `?x`, `:x`, `-x`, `a,b[c]{d}`, `é😀`, `x y`, `0123`, `true`, `null` | | filled, text identical (the fill reproduces text; type is the original file's business) |
| single values `a⏎b`, `a⇥b`, `a b`, `a\u0007b`, a lone surrogate | | the D4.5 single refusal, exact text |
| `pin:  # tswap: pin:plain⏎` | | D4.4 refusal |
| `- ""  # tswap: pin:plain⏎`, `pin: &a ""  # tswap: pin:plain⏎`, `pin: !!str ""  # …⏎`, `{pin: ""  # tswap: pin:plain⏎}⏎`, `? pin⏎: ""  # tswap: pin:plain⏎`, `pin:⏎  ""  # tswap: pin:plain⏎` | | D4.4 refusal |
| `pin: ""# tswap: pin:plain⏎` | | D4.1 refusal, line 1, column 8 |
| `pin: "# tswap: x"⏎k: ""  # tswap: pin:plain⏎`; `# tswap: pin:plain⏎` alone; `k: ""  # note # tswap: pin:plain⏎`; `k: ""  # tswap: pin:plain # tswap: o⏎`; `k: \|⏎  # tswap: o⏎j: ""  # tswap: pin:plain⏎` | | D4.3 refusal |
| `k: ""  # tswap: missing:plain⏎` | | today's "not found" text |
| a burned secret, `:plain` | `1234` | filled, today's burned warning; with a refused second marker in the same file, **no** warning |

For every refusal row: the exception message equals the expected text, the warnings writer is empty, and nothing is
returned. `run`: one `RunFileTokenTests`-style test that a `:plain` file is filled into the copy with CRLF kept and that
the child's output holding the value is redacted; one that a refused `:plain` file starts no child and creates no
folder (as `RunFileToken_Refusals_WriteNothing`).

`MarkerFillVerifyTests`: `Verify` given an original and a filled text written by hand: `a #b` written plain (refused:
value differs), `x: y` (refused: structure), a value that moves the marker comment to another line (refused), an
untouched scalar changed elsewhere (refused), a correct fill (accepted).

**The invariant test (`MarkerFillInvariantTests`, one generated test).** A deterministic generator (fixed seed, no
clock) crosses: values (every `EvilValues.Cases` value as ingest stores it, 50 `digits` and 50 `alnum` values from
`ValueCharsets` with a seeded `Random`, and the plain-hostile rows above) × word (none, `plain`, `single`) × suffix
(none, `previous`) × placeholder (`""`, `''`) × layout (top-level key; nested key; key under `- `; quoted key
`"a#b"`; a trailing note `# tswap: x:plain  # note`) × line ending (LF, CRLF) × documents (one; the marker in the
second of three, split by `---`). The file also holds an untouched sibling `other: 'o''x'  # unrelated` and a
wordless marker. For each case exactly one holds:

- **I1 filled:** the result, re-read by the test with `MarkerYaml.Read` (not through `Verify`), has the target with the
  stored value and the word's style (`Plain`, `SingleQuoted`; no word: as D4.5), every other scalar as in the template,
  and the text outside the placeholder's span byte-identical to the input;
- **I2 refused:** the message is exactly one of D4's texts for that marker, and contains no `Redaction.Variants` of
  the value (values of 8 or more characters) and equals the text computed with the value replaced by another (shorter
  values: the exact-text equality is the proof).

Liveness: every generated `digits` and `alnum` value is filled under `plain`; every value `SingleSafe` accepts is filled
under `single`; every value without a control character is filled with no word. Per-shape counters with floors (each
layout × word filled at least 20 times, each refusal text hit at least once, CRLF and three-document cases at least
100 each); a counter under its floor fails the test with the counter's name.

Break-it-once: drop P5's `" #"` check **and** D7's value comparison together (the `a #b` rows and the invariant's I1
fail); drop D7's line check (the moved-comment `Verify` row fails); turn CRLF into LF in the new engine (the CRLF row
fails); write single as double when `SingleSafe` fails instead of refusing (the single refusal rows fail); remove the
safety net (the D4.3 rows fail).

## Task 4: `check` reports malformed markers

Code: D8 in `Check.cs`, `CheckCommand.cs`, `CliJson.cs:19`.

Tests (`CheckTests` additions, a test vault):

| File | Text line | JSON | Exit |
|---|---|---|---|
| `k: ""  # tswap: pin:plain` (pin exists) | `✓ pin:plain (line 1)` | `{"File":…,"Line":1,"Name":"pin","Status":"ok","Words":"plain"}` | 0 |
| `k: ""  # tswap: pin:previous:single` (has a previous value) | `✓ pin:previous:single (line 1)` | `Name` `pin:previous`, `Words` `single` | 0 |
| `k: ""  # tswap: pin:bogus` | `✗ pin:bogus (line 1) — BAD MARKER: After the name …` | `bad-marker` | 1 |
| `k: ""  # tswap: db.username` | `✗ db.username (line 1) — BAD MARKER: Fields aren't substituted.` | `bad-marker`, no second entry for `db` | 1 |
| `k: ""  # tswap: pin` | unchanged line | JSON without `Words` (byte-identical to today's) | 0 |
| `k: ""  # tswap: pin:x\u001b[2J` | the tail printed through `Printable` | | 1 |

Break-it-once: map `BadMarker` to `ok` in `WriteJson` (the bad-marker JSON row fails); let the any-match at a dotted
index through (the `db.username` row's single-entry assertion fails).

## Task 5: the `charset` field, `create`, `rotate`, `ingest`

Code: D9.

Tests:
- `FieldRules`: `charset=digits`, `charset=alnum` accepted; `Digits`, `hex`, `` (empty), `digits ` refused with the
  exact text.
- `ValueCharsets`: `Fits` table (`0123` digits yes; `12a` digits no; `Ab9` alnum yes; `a-b`, `é`, `` alnum no).
- Generation, CSPRNG path through `create` in a test vault: `create pin 6 --field charset=digits` → stored value
  matches `^[1-9][0-9]{5}$` and `PlainSafe` (read back through the test vault, never printed); `create k --field
  charset=alnum` → 32 characters, `^[A-Za-z][A-Za-z0-9]*$`; `create pin 16 --field charset=digits`, `create k 7 --field
  charset=alnum` → the length refusal; no charset → today's charset (unchanged).
- YubiKey path: `DeriveYubiKeyChars(FixedIkm, 300)` equals a vector recorded from 1d59eab before the change (pins
  byte-identity); with `First`/`Rest` for both charsets over 200 fixed IKMs: position 0 always in `First`, the rest in
  `Rest`; and position 0 over 10,000 fixed IKMs hits every `First` character (a coverage check, no statistics on time).
- `rotate` (burned secret, no sudo needed): stored `charset=digits`, current value `123456` → new value 6 digits,
  first not `0`, report `new random value from charset digits, as long as the old one` (no number); `rotate pin 4` →
  `new 4-char random value from charset digits`; `--field charset=alnum` on the call wins over the stored `digits`;
  `--fields '{"charset": null}'` → today's charset and default 32; a stored `charset=hex` (written through the test
  vault's record API, as a merge would) → the D9 refusal; current value of 16 digits and no length → the "Give a
  length" refusal; a TOTP seed with a charset still refuses as today, and the current value is decrypted once (count it
  through the existing `FormatTwoDecoded`-style seam or a counting test store if one exists; if none exists, say so in
  the report and assert the zeroing instead).
- `ingest --rotate` with stored `charset=digits` and value `12a4` → stored, the warning on stderr exactly, exit 0;
  value `1234` → no warning; `ingest new --field charset=alnum` with `a-b` → warning.
- No message in this task holds a value or its length: assert each refusal and warning against its exact text.

Break-it-once: start digits from `Rest` (the first-digit assertion fails); drop the stored-field lookup in `rotate`
(the stored-charset row fails); print the length in the "as long as the old one" detail (the exact-text row fails).

## Task 6: docs

`docs/commands.md`: a section "Marker words: `plain` and `single`" (before "Fields"): the grammar and D1's table in
short, what each word writes, the refusals (no fallback to double quotes), that a file with any word is filled by the
YAML engine (valid YAML required, CRLF kept, the placeholder must be `""` or `''` after a key on its line), that 0.3.x
refuses these markers and an older `check` reads `pin:plain` as `pin`; the `charset` row in the well-known fields
table (`:246-253`) with the `create`/`rotate`/`ingest` behaviour; `### check`'s `bad-marker` status; `### create` and
`### rotate` the charset lengths. British English (the spelling guard runs in the unit suite).

## Existing tests

None changes its assertion. The ones closest to this change, all expected to pass unchanged: `RunTotpTests.cs:401` and
`RunFileTokenTests.cs:709`, `:1083` (D2 keeps their text as the first sentence; `Contains`);
`FieldTokenRefusalTests.cs:136-155` (the dotted texts are unchanged); `ApplyTests` (wordless files take today's engine);
`CreateCommandEntropyTests` (the default path is byte-identical); every `check` test (wordless JSON and text lines are
unchanged); the rotate report tests (no charset: today's detail).

**One sanctioned change (owner decision 4, #171, 2026-12-04):**
`ReleasePackagingTests.Renovate_SecurityCriticalRule_NamesItsPackages_AndNeverAutomerges` (`:1926-1940`): its expected
`matchPackageNames` list (`:1936-1937`) gains `"'YamlDotNet',"` as its last entry (Task 1). Nothing else in that test
changes. Any other existing assertion that fails: stop and report.

## Out of scope

JSON fills and the JSON sentinel (B4); block, chomping, indentation and `node` words (B5); extract itself (B1, B3);
`check --plaintext` (B6); `tocomment` (writes wordless markers as today); checking in `check` whether a `:plain` secret
has a `charset` field; `add`/`import`/`field set` value checks; the prompt text (`tswap prompt`); moving the line engine
onto the parser (#470, B7).

## Report

The commit list, each task's quoted first failure, each break-it-once (line changed, test failed), the counters' final
values from the invariant test, the binary size before and after (`ls -l` of a local Release publish on Linux x64), and
`./runtests.sh`'s summary lines.

## Amendment history

- 2026-12-04, controller ruling: the YAML layer is B1's (T72, `TswapCore/Yaml/`). T73's own `YamlSpanReader`,
  `YamlScan` and `YamlReadException` are dropped; T73 consumes `SpanRecordingScanner`, `YamlTokenSpan` and
  `YamlSource`, asks T72 for A1 to A3 (comments, the comment token kind, one depth constant), and keeps its node list in
  the internal `MarkerYaml` (D5, Task 1). Line numbers now come from the token spans.
- 2026-12-04, owner decisions (#171): YamlDotNet joins Renovate's security-critical rule, with the sanctioned change
  to `Renovate_SecurityCriticalRule_NamesItsPackages_AndNeverAutomerges` (owner decision 4, Task 1, "Existing
  tests"); `charset` confirmed as drafted (owner decision 5: digits default 15, rotate refuses an out-of-range current
  length without printing it).
