# Brief T72: the YAML layer and the YAML and JSON readers for `tswap extract` (#171)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.4. The first half of brief B1 of the #171 design; **T72b** (`docs/briefs/t72b-extract-detect-report.md`) is
the second half and is built after this one merges. Base `origin/main` at 62b4565 (T76 merged); branch `brief/t72`;
every citation is at 1d59eab, and none of the cited files changed between 1d59eab and 62b4565 (checked with
`git diff --stat`). Read first: AGENTS.md and CLAUDE.md; the design `docs/design/2026-12-171-bootstrap-design.md` and the
spike `docs/design/2026-12-171-bootstrap-spike.md` (branch `design/171-spike` at 7344d45:
`git show 7344d45:docs/design/2026-12-171-bootstrap-design.md`), sections "Parsing", "Briefs" and "Tests"; issue #171's
comments of 2026-12-04 (the owner's decisions). Then: `TswapCli/CliRunner.cs` (`:23-34`, `PrintError` `:46-47`),
`TswapCore/TswapCore.csproj`, `TswapCli/TswapCli.csproj` (`:22`, `:35-37`), `TswapCore/packages.lock.json`,
`renovate.json5:108-124`, `TswapTests/ReleasePackagingTests.cs:1922-1940`, `TswapTests/Build/AotWarningTests.cs`,
`TswapTests/Build/DependencyPinningTests.cs`, `TswapTests/EvilValues.cs`.

One commit per task, test first, a break-it-once check per key test (name in the commit message which line you changed
and which test failed), `./runtests.sh --unit` after each task, the full `./runtests.sh` at the end. No hardware suites,
`ykman`, `sudo`, real YubiKeys or `~/.config/tswap`. Commits end with
`Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`, explicit-path commits (`git commit -F msg -- <paths>`), no push,
merge or rebase. Stop and report when the brief can't be built as written. **No existing test changes except the two
named in "Existing tests"** (one assertion, one test-data row). No message and no custom test failure text contains a
value from a parsed file. No real clock, no sleeps.

**Test first, every task:** write the task's tests, run them and quote the failures in your notes, then write the
code. A test that pins behaviour that already holds passes as soon as it is written; its break-it-once mutation is then
the evidence.

## Why, and what this brief provides

tswap has no YAML parser, and nothing reads a config file as YAML or JSON: `tocomment` guesses YAML block headers with
regular expressions (`ToCommentProcessor.cs:142`, `:245`), and docs/commands.md:135 says markers are not for JSON.
`extract` (#171) and the marker fill (T73, B2) both need exact source spans. This brief adds YamlDotNet and the layer
both read through. It adds no command and changes nothing a user sees.

**Every parser and decoder message is treated as value-bearing** (design, "Parsing"). Probed by the brief writer on
.NET SDK 11.0.100 and YamlDotNet 18.1.0, and confirmed from source by both reviewers:

- `Utf8JsonReader` on `{"a": SECRETXYZ}` throws "'S' is an invalid start of a value. …". For a literal that doesn't
  match (`tru…`), .NET 11 puts **the rest of the input** in the message (`ThrowInvalidLiteral` passes
  `_buffer.Slice(_consumed)`; GLM r1 I7), so `{"debug": tru, "password": "s3cret"}` throws a message holding `s3cret`.
- `GetString()` throws `InvalidOperationException` for a lone surrogate escape. For `"x\uD800"` the message is the
  code-free "Cannot read incomplete UTF-16 JSON text as string with missing low surrogate."; for a lone low surrogate
  (`"\uDC00"`) it names the code (`'0xDC00'`; .NET 11 `JsonReaderHelper.Unescaping.cs:451-478`, GLM r3 M2, MiMo r3 F1).
  Either way the message is dropped.
- YamlDotNet throws a bare `ArgumentOutOfRangeException`, not a `YamlException`, for an escaped pair that isn't a
  valid surrogate pair: `pw: "\uD800\u0041"` and `pw: "\uDC00\uDC00"` (`char.ConvertToUtf32`; GLM r1 M3; probed).
  A lone surrogate escape followed by anything else (`pw: "\uD800A"`, `pw: "\uDC00"`, `pw: "x\uD800"`) is a
  positioned `SyntaxErrorException` at the opening quote (probed; MiMo r2 I1). (r2's text showed `\uD800A` for the
  first case: the brief's `\u0041` had been turned into `A` when the file was written.)
- `CliRunner.cs:29-34` prints any exception's message. So no exception from YamlDotNet or `Utf8JsonReader` may leave
  the readers: each call is caught where it is made (D5).

**Consumers** (the controller holds these together):

- **T72b** (B1's detection, rules, names, command and report) consumes the readers (D1-D5). It owns the file bytes,
  so it carries and tests their zeroing and the strict UTF-8 decode (MiMo r2 M12, M7).
- **T73** (B2, the fill) consumes the shared YAML layer of Task 2 (`SpanRecordingScanner`, `YamlTokenSpan`,
  `YamlComment`, `YamlSource.WithoutBom`/`Open`/`ScanComments`/`MaxDepth`) and the guard of Task 1. T72 owns
  that layer (controller ruling 2026-12-04); T73 defines nothing in `TswapCore/Yaml/`. `TryFindScalar` now takes the
  event's start too (D3); T73 should call it that way.
- **B7** (#470, `tocomment` on the parser) consumes the scanner.
- **T73 and B7 must read comments the same way** (post-implementation amendment 1): structure from `Open` (comments
  off), comments from `YamlSource.ScanComments` after that parse (and their own walk) ended without a failure. `Open`
  no longer takes `withComments`; a Parser with comments on fails on valid YAML, or drops a comment (D3). For offsets
  see the **Offsets** rule (Task 2); `IsInline` is the library's value, which is false for some inline comments (row
  F5; GLM a1 M-9).

## Design decisions

**D1. Scope.** Task 1 adds YamlDotNet, its guard and its Renovate rule. Task 2 adds the shared YAML layer and the YAML
reader, Task 3 the JSON reader, Task 4 the readers' generated invariant test. Nothing here reads files from disk, walks
folders, detects secrets, names anything or prints: those are T72b's.

**D2. What the readers take and return.** `YamlScalarReader.Read(string decoded)` takes the file's text, decoded with
strict UTF-8 by the caller, a leading U+FEFF kept. `JsonScalarReader.Read(ReadOnlySpan<byte> bytes)` takes the file's
bytes, a UTF-8 BOM kept. The caller owns the bytes and zeroes them; the readers keep no byte array of their own.
Decoded strings are managed and can't be zeroed, as the design's threat model says. Both readers return a `ReadResult`
and **never throw** for anything in the input:

```csharp
namespace TswapCore.Extract;

// Public: T72b's command lives in TswapCli, and TswapCore's internals are visible to TswapTests only
// (TswapCore.csproj:18; MiMo r2 M11). The YAML layer in TswapCore/Yaml stays internal: T73 uses it inside TswapCore.
public enum ScalarPosition { KeyLine, Properties, OwnLine, SequenceEntry, Flow, DocumentRoot, Json }
/// YamlDotNet's ScalarStyle mapped to tswap's own enum, so no YamlDotNet type is on TswapCore's public surface and
/// TswapCli needs no YamlDotNet using (GLM r3 M4). Mapped by name, never by number (YamlDotNet's enum starts with
/// Any): Plain, SingleQuoted, DoubleQuoted, Literal and Folded to the same names; Any and ForcePlain to Plain. The
/// 18.1.0 parser emits neither of those two (its empty scalars are Plain), so their mapping is defensive and is pinned
/// by a direct test over all seven values. Null for JSON.
public enum ScannedStyle { Plain, SingleQuoted, DoubleQuoted, Literal, Folded }
public readonly record struct KeySegment(string? Text, int? Index, bool Complex = false, bool Alias = false, bool Undecodable = false);

/// A key path shared between scalars (each node points at its parent), so memory grows with the number of keys, not
/// keys times depth (GLM r1 M17).
public sealed class KeyPath
{
    public static KeyPath Root { get; }
    public KeyPath? Parent { get; }
    public KeySegment? Segment { get; }            // null only for Root
    public KeyPath Append(KeySegment segment);
    public IReadOnlyList<KeySegment> Segments();   // root first, made on demand
}

/// Start/End: YAML, UTF-16 code units in the decoded text (BOM included); JSON, bytes of the input (BOM included).
/// Line and Column are 1-based; Column counts UTF-16 code units and never the BOM.
public sealed record ScannedScalar(int Start, int End, int Line, int Column, int Document, KeyPath Path, bool IsKey,
    string? Value, bool Empty, ScannedStyle? Style, string? Tag, string? Anchor, ScalarPosition Position,
    bool DuplicateKey, string? PairName, JsonTokenType? JsonType);

public sealed record ScannedComment(int Start, int End, int Line, int Column, string Text);

// ScannedScalar, ScannedComment, KeySegment and KeyPath override ToString() to print positions and kinds only, never
// Value, Text, PairName, Tag, Anchor or a key's text, so a whole-record Assert.Equal or a failing list comparison can't
// print a value (GLM r4 M8). Tested by Model_ToString_PrintsNoValue (Task 2).

/// Why the input couldn't be read: "parse-error", "too-deep" or "internal-error"; Line/Column only when known.
public sealed record ReadFailure(string Reason, int? Line, int? Column);

/// Either Failure is null and the read completed over the whole input, or Failure is set and both lists are empty.
public sealed record ReadResult(IReadOnlyList<ScannedScalar> Scalars, IReadOnlyList<ScannedComment> Comments, ReadFailure? Failure);
```

- `Value` is null only for a JSON string that can't be decoded (D4).
- `Empty` marks a YAML scalar with no token (D3).
- `PairName` is set on a value scalar whose own key is `value` (ignoring case) when the same mapping has a scalar
  sibling under the key `name` or `key` (ignoring case). It holds that sibling's value: the first such sibling, before
  or after. T72b judges it as key words (GLM r1 C1, MiMo r1 F5: `env: [{name: DB_PASSWORD, value: …}]`).

**D3. YAML reading** (design "Parsing"; Task 2).

- **BOM.** `YamlSource.WithoutBom` strips one leading U+FEFF. Every index the model reports is in the original text,
  with the stripped length added back; columns don't count the BOM.
- **Two passes** (post-implementation amendment 1). **Scalars come only from the Parser with comments off**
  (`YamlSource.Open`); that parse is authoritative for scalars, spans, positions and failures. **Comments come from a
  second pass**, `YamlSource.ScanComments`, run **only after the first pass (the comments-off parse and tswap's walk,
  depth check included) ended without a failure** (GLM a1 M-4, MiMo a1 minor 1).
  - **Why.** YamlDotNet 18.1.0's Parser with comments on throws `SemanticErrorException` on valid YAML when a comment
    token is the next token one of three look-aheads reads, bypassing the Parser's comment handling: after a flow
    sequence's `]` (rows F1-F9 and the every-kind row), after a scalar with an anchor (`a: &x v # c⏎`, 1:9), and after
    a flow-mapping value (`q: {x: y # c⏎}⏎`, 1:10) (probed; GLM a1 M-1, MiMo a1 minor 7). Worse, two look-aheads in a
    row can **drop a comment silently**: `q: {x: &a v # c⏎}⏎` parses with comments on, with 3 scalars and **no**
    `Comment` event, while `ScanComments` finds it at `[12,15)`, 1:13 (probed; GLM a1r2 M-1). Filed upstream as
    YamlDotNet/YamlDotNet#1171, whose report covers the flow-sequence case; its first follow-up comment names all three
    look-ahead sites and its second reports the silent drop (checked with `gh issue view`; MiMo a1r3 M-1, GLM a1r3
    minor 2). Related:
    #1004 (open) and #260 (closed). r6's single comments-on parse would have refused valid files and missed comments.
  - **`ScanComments`** runs a bare `Scanner(reader, skipComments: false)` over the same text (BOM stripped) and records
    each `Tokens.Comment`'s span, line, column, `Value` and `IsInline`. **One `catch (Exception)` wraps its whole
    body**: the `Scanner` constructor, the seam's delegate, every `MoveNext` and `Current`, and every token property
    read. Any exception there returns null, so `ScanComments` **never throws**, for the reader and for T73 and B7
    alike (controller ruling, amendment 1 round 3: one catch, not per-call catches plus an outer one, whose inner
    catches no test could tell apart). It **stops** at the first `Tokens.Error` token, at any exception, or after `8 × (text length) + 64`
    moves (computed in `long`); any of the three returns null, and the reader then fails the **whole read** with
    `internal-error`, never "no comments". This fails closed: a file the Parser accepted but the comment pass can't
    read is a library inconsistency, and a missed comment could hide a secret from T72b's comment scan. The reader's
    call to `ScanComments` also sits **inside its outer catch** (D5) (MiMo a1 I2, GLM a1 I-1). Probed by the implementer on the nine failing inputs and on 46 others: the
    Scanner alone never throws or emits `Error` on input the comments-off parse accepts; its comment index, line and
    column are exact against an independent count over LF, CR, CRLF, U+0085, U+2028 and U+2029; the comments-on
    Parser's comments, wherever that Parser succeeds, are a subset of the Scanner's with equal spans (equal sets but on
    the silent-drop row; GLM a1r3 minor 1). On malformed input a bare Scanner emits `Error` tokens
    without end (138, 162 and 8,294 before a bound), but such input never reaches the comment pass, since its
    comments-off parse already failed.
  - **Text** is the library's own value. YAML: the comment token's `Value`, the rest of the line after `#` with the
    spaces that follow `#` removed: only spaces, so `#⇥c` gives `⇥c` (probed; MiMo a1 minor 6, GLM a1 M-11); the span
    covers the whole comment from `#` up to the line break, a CR included in the break (probed: `pw: s # note` gives
    `Text` `note`, span `[6,12)`; `a: b # c␍⏎` gives `[5,8)`). JSON: `GetComment()`, without the `//` or `/* */` delimiters (probed: `// c` gives ` c`, `/* x */` gives
    ` x `) (MiMo r2 M1).
  - A code comment at `ScanComments` names the bug (YamlDotNet/YamlDotNet#1171; related #1004, #260), its three
    look-ahead sites, the rows F1-F9 and the anchored and flow-mapping rows that fail with comments on, and the
    silent-drop row `q: {x: &a v # c⏎}⏎`, which loses its comment without failing (GLM a1r3 minor 3).
    (TokenSwap has no workarounds register; the comment and the `ParserWithComments_StillFails` tripwire below stand in
    for one.)
- **Spans.** A value's span is its `Tokens.Scalar` token's span, found by `TryFindScalar`: the token whose `End`
  equals the event's `End.Index` **and whose `Start` is not before the event's `Start.Index`**.
  - The table is the oracle for blocks. A block token runs from its indicator through every line break and empty line
    after its content, whatever the chomping (`[5,14)` for `key: |-⏎  l1⏎⏎next: x⏎`; MiMo r1 F15).
- **A scalar with no token** (`key:`, `- `, the value of `? a` with no `:`, `key: &a`) is recorded with
  `Empty = true`, `Value = ""` and a zero-width span (GLM r1 I5, MiMo r1 F16; probed).
  - When the event's own span is zero-width, that span is used.
  - Otherwise the span is the end of its last property token. This is the case with properties: `key: &a`'s event
    spans `[5,8)`, up to the next line.
- **Structure, not `IsKey`.** Each mapping alternates key node, value node, and the parser always emits a value node:
  an empty scalar when the value is missing (probed: `? a⏎? b⏎: c⏎` gives `a`, `""` at `[4,4)`, `b`, `c`).
  `Scalar.IsKey` is not used, because it is false for scalars inside a complex key (`? [a, b]`, probed). This answers
  MiMo r1 M16 with evidence; both rows are in the table.
- **Walking** is iterative (an explicit stack, no recursion). Each scalar gets:
  - its key path: each scalar key's value as a segment, a sequence's index, a complex key marked `Complex`, an alias
    key marked `Alias`;
  - its document number (1-based) and whether it is a key;
  - its style, tag and anchor (`!AnchorName.IsEmpty`, `!TagName.IsEmpty`);
  - `PairName` (D2);
  - its position:

| Position | When |
|---|---|
| `KeyLine` | a value of a **block** mapping, without anchor or tag, whose token comes right after the mapping's `Value` token (`:`) on the same line (`key: v`, `? k⏎: v`, `- key: v`, multi-line plain and quoted values) |
| `Properties` | a value with an anchor or a tag |
| `OwnLine` | a block mapping value whose `:` is on an earlier line |
| `SequenceEntry` | an entry of a block sequence |
| `Flow` | anything inside a flow mapping or flow sequence, at any depth |
| `DocumentRoot` | a document's root node |

- **Precedence of positions** (MiMo r2 M2, GLM r2 M2): the first row of the table that applies, in this order: `Flow`,
  `Properties`, `DocumentRoot`, `SequenceEntry`, `OwnLine`, `KeyLine`. So `{a: &x v}` is `Flow` and `--- &a v` is
  `Properties`. Empty scalars take positions by the same table (`key:` is `KeyLine`, `- ` is `SequenceEntry`).
- **Key scalars** (MiMo r2 M3, GLM r2 M3): `IsKey = true`; `Path` is the path of the mapping that holds the key (not
  including the key's own segment); position `Flow` inside a flow collection, otherwise `KeyLine`. T72b judges keys
  without using their position. A complex key's segment is `KeySegment(Text: null, Index: null, Complex: true)`; the
  scalars inside a complex key are keys (`IsKey = true`) with the holding mapping's path.
- **`KeySegment`** has exactly one kind: `Text` set (a scalar key), `Index` set (a sequence index), or one of
  `Complex`, `Alias`, `Undecodable` with both null.
- **`Tag`** is YamlDotNet's `TagName.Value` as reported: `!!str` reads `tag:yaml.org,2002:str`, `!t` reads `!t`.
- **`PairName`** is null when the sibling's value is empty.
- **Bounds:** YamlDotNet's marks are `long`; the model is `int`, converted with `checked`. In the walker an overflow is
  `internal-error`; inside `SpanRecordingScanner` it happens under the parser's call and so is `parse-error` (GLM r3
  M18). Neither is reachable: T72b never passes more than 4 MiB (MiMo r2 M5).
- **Order** (GLM r3 M11): `Scalars` and `Comments` are each in source order (by `Start`).
- **Empty and odd inputs** (GLM r3 M12, probed on 18.1.0):
  - `Read("")` gives no document, no scalar and no failure.
  - `---⏎` alone, or a trailing `---⏎`, gives one `Empty` document-root scalar whose event span is YamlDotNet's
    look-ahead mark (`[5,5)` for `---⏎`, past the text's end). A zero-width span is clamped to the text's length;
    `Line` and `Column` are YamlDotNet's, not clamped (line 2, column 2 for `---⏎`; GLM r4 M7): consumers place
    things by the span.
  - The value of `? a⏎` with no `:` has no `Value` token, so it is `OwnLine` (GLM r3 M10).
  - A simple key over 1,024 characters is `parse-error` at the key's end (probed: a 1,025-character key gives line 1,
    column 1026).
  - `{[a]: v}` **parses** in 18.1.0: `a` is a key inside a complex flow key, `v` its value, both `Flow` (probed; GLM r3
    M12's "parse-error" doesn't hold).
- **Aliases.** An `AnchorAlias` event gives no scalar.
- **Duplicate keys.** In each mapping, scalar keys are compared by value (ordinal). Each value scalar whose key occurs
  more than once there is `DuplicateKey`; the key scalars themselves are not flagged (MiMo r2 M10).
- **Depth** is the number of open mappings and sequences. The event that would make it `YamlSource.MaxDepth + 1` (65)
  ends the read (D5).
- **Line breaks.** U+0085, U+2028 and U+2029 are line breaks to YamlDotNet (probed: with U+0085, `pw: a⏎b: c` reads
  `a`, `b`, `c`; MiMo r1 F4, GLM r1 M22). Lines and columns are YamlDotNet's `Mark`s, and rows pin them.

**D4. JSON reading** (Task 3).

- **BOM.** A UTF-8 BOM is skipped before the reader. Offsets stay in the input's bytes; columns don't count the BOM.
- **Reader options**, the same for `.json` and `.jsonc`, since the design gives both the JSONC options:
  `JsonReaderOptions { CommentHandling = JsonCommentHandling.Allow, AllowTrailingCommas = true, MaxDepth = 128 }`.
  - `Allow` makes comments into tokens. The reader collects them as `ScannedComment`s (`GetComment()`, in its own
    catch) and otherwise skips them. A comment's span starts at `TokenStartIndex`; for `//` it ends at
    `TokenStartIndex + 2 + ValueSpan.Length`, before the line break that `BytesConsumed` includes, and for `/* */` at
    `BytesConsumed` (probed: `// c⏎` is `[0,4)` with `BytesConsumed` 5; GLM r3 M5).
  - **This deviates from the design**, whose "Parsing" says `CommentHandling = Skip` (MiMo r3 F5). With `Skip` the
    reader never shows a comment, and T72b's comment scan (GLM r1 C2) would be impossible. `Allow` accepts exactly
    the documents `Skip` does (.NET 11 `Utf8JsonReader.cs:1757-1770`). `MaxDepth = 128` is new too: tswap's own depth
    check at 65 fires first. The controller aligns the design's "Parsing" line; no later brief may set `Skip` back.
  - A U+2028 or U+2029 inside a `//` comment is a reader error, so the file is `parse-error` (probed; `/* */` comments
    may hold them; GLM r3 M6).
  - The reader is built with `new Utf8JsonReader(bytes, options)`, whose span constructor sets `isFinalBlock: true`, so
    a truncated input is a parse error (GLM r2 M7).
  - tswap's own depth check (open objects and arrays; the token that would make the depth 65) fires before the
    reader's `MaxDepth`.
- **Strings.** A string token's span is `[TokenStartIndex, BytesConsumed)`, read right after it (quotes included).
  - Strings are decoded with `GetString()` in its own catch. Any exception there (an `InvalidOperationException` for a
    lone surrogate escape, and also for invalid UTF-8 inside the string, which the reader accepts when the caller didn't
    decode strictly; probed, MiMo r2 M14) makes the value `null` (T72b: `not-storable`), or the key segment
    `Undecodable`.
  - No exception or message is kept.
- **Other values.** Numbers keep their raw text (`ValueSpan`, decoded as ASCII). `true`, `false` and `null` are scalars
  with their `JsonType`.
- **Positions.** Line and column (1-based) come from the byte offset: lines are counted on LF, and the column is the
  UTF-16 length of the line's bytes before the token, plus one, counted with a decoder that replaces invalid bytes
  (`Encoding.UTF8`, never the strict one), so counting can't throw (MiMo r2 M6). **Counting is incremental**: the
  reader keeps the line number, the line's start, and the UTF-16 count from the current line's start up to the last
  token, and advances them over the bytes between tokens only (at each LF the count restarts at zero; GLM r4 M4), so the whole read is linear in the input; it never decodes a line's prefix again (GLM r3
  I2: a one-line 4 MiB minified file has hundreds of thousands of tokens). The same counter gives a failure's column.
- **Property names are scalars** (MiMo r2 M8, GLM r2 M4): `IsKey = true`, `JsonType = PropertyName`, `Value` the
  decoded name (null when undecodable), `Path` the object's path (not including the name itself), position `Json`.
- **Every JSON scalar** has `Document = 1`, position `Json`, `Empty = false`, and `Style`, `Tag` and `Anchor` null.
  Every YAML scalar has `JsonType` null (GLM r4 M6).
- **Order:** as in YAML, `Scalars` and `Comments` are each in source order (GLM r4 M6).
- **Duplicate property names** (ordinal, decodable names only) flag the values under them, as in D3.
- **Two top-level values** are a parse error (`AllowMultipleValues` is false by default).
- **Empty inputs** (GLM r3 M12, probed): an empty input is `parse-error`, line 1, column 1; white space alone is
  `parse-error` at the end of it; an input of comments alone is read, with no scalar.

**D5. Failures.** The design says a file that fails to parse is not read (exit 2 in T72b), and that "every call into
YamlDotNet, `Utf8JsonReader` and the strict UTF-8 decoder is wrapped in its own catch". The strict UTF-8 decode is the
caller's (D2): T72b catches it and lists the file as `not-utf8` (MiMo r2 M7); the readers make no decoder call.

- Each call into YamlDotNet in the parse pass (`YamlSource.Open`, `Parser.MoveNext`, `Current`) and into
  `Utf8JsonReader` (its
  constructor, `Read`, `GetString`, `GetComment`, `ValueSpan`) has its own `catch (Exception)` (GLM r2 M6). The comment
  pass is different: `ScanComments` has the one whole-body catch of D3, and the reader's call to it sits inside the
  reader's outer catch too. Reading an
  event's or token's own properties (`Value`, `Style`, `Anchor`, `Tag`, `Start`, `End`, `IsInline`) parses nothing; it
  runs inside the reader's outer catch, which maps anything to `internal-error`.
- `GetString` maps **any** exception to an undecodable string (D4), not to `parse-error`: the token was read, only its
  value can't be decoded (GLM r2 M6). `GetComment` maps any exception to `parse-error`: a comment that can't be decoded
  means the input isn't the JSON the reader agreed to (GLM r2 M14).
- **Progress bound** (GLM r2 M14): a read that produces more than `8 × (input length) + 64` parser events or reader
  tokens ends as `parse-error`, no line or column. Every event and token consumes input except YAML's empty scalars and
  structure ends, which are bounded by the input too, so no valid file reaches it. It stops a library that keeps
  producing events; it can't stop a loop inside one library call (GLM r3 M15).
- The readers return a `ReadFailure` and keep no exception, message or inner exception:

| Cause | `ReadFailure` |
|---|---|
| a `YamlException` whose `Start` and `End` are not both `Mark.Empty` (`Mark` is a struct, compared by value; `Mark.Empty` is line 1, column 1, index 0) | `parse-error`, its `Start.Line`, `Start.Column` as they are: YamlDotNet's marks are already 1-based (probed: index 4 is column 5; GLM r2 M1 rejected) |
| a `YamlException` whose `Start` and `End` are both `Mark.Empty`: YamlDotNet's positionless constructors, such as "found invalid tab as indentation", which would read as line 1, column 1 for a tab on line 2 (GLM r1 M2, probed). A real error at offset 0 whose exception also carries no end (`}` at the start of a file) loses a position that would have been line 1, column 1 (GLM r2 M5, MiMo r2 M4) | `parse-error`, no line or column |
| any other exception from a YamlDotNet call in the parse pass (`ArgumentOutOfRangeException` for `"\uD800\u0041"`); the comment pass has its own row below (MiMo a1r2 M-2) | `parse-error`, no line or column |
| a `JsonException` from `Read` | `parse-error`, line `LineNumber + 1` and the column computed as in D4 from `BytePositionInLine`; every reader `JsonException` in .NET 11 carries both, and when one is null the result has neither |
| any other exception from a `Utf8JsonReader` call | `parse-error`, no line or column |
| depth (D3, D4) | `too-deep`, the line and column of the event or token that would open level 65 |
| an exception from tswap's own walking code (a bug) | `internal-error`, no line or column |
| the YAML comment pass stops (`ScanComments` returns null: an `Error` token, an exception, the move bound), or anything escapes it | `internal-error`, no line or column, both lists empty (MiMo a1 minor 4, GLM a1 M-4) |

A reader's result never holds a string taken from an exception. (The readers take no cancellation token; r3's
sentence about `OperationCanceledException` is dropped, GLM r3 M15.)

## Tasks

### Task 1: YamlDotNet, its guard, its Renovate rule

1. **The package.** Add to `TswapCore/TswapCore.csproj`, after the Otp.NET group, with a comment in the file's style.
   The comment says: brief T72, #171; the low-level parser only; MIT, no dependencies; the reflection serialiser gives
   trim and AOT warnings (the spike measured 35, design/171-spike section 1) and is never referenced;
   `YamlDotNetUsageTests` is the guard.

   ```xml
   <PackageReference Include="YamlDotNet" Version="[18.1.1]" />
   ```

   Regenerate the three lock files on Linux x64 with `dotnet restore TokenSwap.slnx` (AGENTS.md, "Lock files"). The
   diff adds YamlDotNet 18.1.1 (Direct in TswapCore, transitive in TswapCli and TswapTests) and nothing else.
2. **Renovate (owner brief decision 3 on #171, 2026-12-04).** YamlDotNet joins the security-critical, never-automerged
   rule.
   - First change `ReleasePackagingTests.Renovate_SecurityCriticalRule_NamesItsPackages_AndNeverAutomerges`: its
     expected list (`:1936-1937`) ends `"'Otp.NET',", "'YamlDotNet',"`, and its summary (`:1922-1925`) names the YAML
     parser.
   - Run it and quote the failure.
   - Then append `'YamlDotNet',` after `'Otp.NET',` in `renovate.json5`'s last rule (`:117`), and add "YamlDotNet (it
     parses files holding secrets; extract's spans depend on its version)" to that rule's description. The rule stays
     last.
   - This lands here, with the package, so main never holds YamlDotNet outside the rule (GLM r1 I1, MiMo r1 F1). T73's
     Task 1 drops its copy of this step; the controller re-points T73.
3. **The guard**, new `TswapTests/Build/YamlDotNetUsageTests.cs`:
   - `ProductCode_NamesYamlDotNetOnlyInParserUsings` scans every `.cs` file `MarkdownLinks.AllTracked` lists under
     `TswapCore/` and `TswapCli/` (it lists untracked, not ignored files too, which is stricter). Under `TswapCli/`
     no line may name YamlDotNet at all: TswapCli needs none, since the model uses `ScannedStyle` (MiMo r3 F9).
     - Every line containing `YamlDotNet`, except a whole-line comment (first non-space characters `//`, `/*` or
       `*`; MiMo r2 M9, GLM r2 M10), must match
       `^\s*using\s+(?:[A-Za-z_][A-Za-z0-9_]*\s*=\s*)?YamlDotNet\.Core(?:\.Events|\.Tokens)?\s*;\s*$`.
     - Nothing else may name it: no fully qualified name, no `global::`, no `global using`, no other namespace. The r1
       rule let `YamlDotNet.Core.ObjectPool` through (GLM r1 M1, MiMo r1 F14).
     - Types are reached through these usings, with an alias where both namespaces have the name (the `Scalar` names:
       `using YEvents = YamlDotNet.Core.Events;`).
     - The failure names the file and line.
   - `Scan_FindsEachForbiddenForm`, rows that must fail the line rule:
     - `using YamlDotNet.Serialization;`
     - `var d = new YamlDotNet.Serialization.DeserializerBuilder();`
     - `using Y = YamlDotNet;`
     - `global::YamlDotNet.RepresentationModel.YamlStream s;`
     - `using YamlDotNet.Core2;`
     - `using YamlDotNet.Core.ObjectPool;`
     - `var s = new YamlDotNet.Core.Scanner(r); // YamlDotNet scanner` (a trailing comment doesn't exempt code)
     - `using YamlDotNet.Core; // the parser` (fail-closed: a permitted using with a trailing comment is refused;
       MiMo r3 F9)
     - `using YamlDotNet.Core;` in a file under `TswapCli/`
     - `global using YamlDotNet.Core;`
     - `var p = new YamlDotNet.Core.Parser(r);`
   - `Scan_AllowsTheParserUsings`, rows that pass: `using YamlDotNet.Core;`, `using YamlDotNet.Core.Events;`,
     `using YamlDotNet.Core.Tokens;`, `using YEvents = YamlDotNet.Core.Events;`,
     `// YamlDotNet's bare Scanner runs only in ScanComments`, `/// <see> YamlDotNet docs`, ` * YamlDotNet`. (The
     `//` comment row's wording changed with amendment 1; see "Existing tests".)
   - `OnlyTswapCore_ReferencesYamlDotNet_AtTheExactVersion`: across tracked `.csproj`, `.props` and `.targets` files
     (GLM r2 M10), the `PackageReference`s and `PackageVersion`s
     whose name starts with `YamlDotNet` are exactly one: `YamlDotNet`, in `TswapCore/TswapCore.csproj`, with
     `Version="[18.1.1]"`.
4. **AOT proof:** Task 3's step 2 (it needs the readers, so it runs there).

Break-it-once:
- Add `_ = new YamlDotNet.Serialization.DeserializerBuilder();` to a TswapCore file: quote
  `ProductCode_NamesYamlDotNetOnlyInParserUsings`' failure, then revert. (The publish half of this check is in Task 3,
  where a reached call exists.)
- Change `[18.1.1]` to `[18.0.0]` in `TswapCore.csproj` (no restore needed for the test):
  `OnlyTswapCore_ReferencesYamlDotNet_AtTheExactVersion` fails; revert (GLM r3 M14).
- Remove the new `'YamlDotNet',` line from `renovate.json5`: the sanctioned test fails. Revert.

### Task 2: the shared YAML layer and the YAML reader

Shared types in `TswapCore/Yaml/`, namespace `TswapCore.Yaml`, internal (the interface T73 and B7 consume):
`SpanRecordingScanner.cs` holds `YamlTokenKind`, `YamlTokenSpan` and `SpanRecordingScanner`; `YamlSource.cs` holds
`YamlSource` and `YamlComment` (MiMo a1r3 M-8 nit, GLM a1r3 minor 6).

```csharp
internal enum YamlTokenKind { Scalar, Key, Value, BlockEntry, FlowEntry, Anchor, Tag, Alias, Other, Comment }

/// One scanner token: Start/End in UTF-16 code units of the text the Scanner read; Line/Column of Start, 1-based.
internal readonly record struct YamlTokenSpan(YamlTokenKind Kind, int Start, int End, int Line, int Column);

/// An IScanner decorator: delegates every member to inner; records each token once, the first time Current returns
/// it (reference identity), in scan order.
internal sealed class SpanRecordingScanner(IScanner inner) : IScanner
{
    public IReadOnlyList<YamlTokenSpan> Tokens { get; }
    /// The index in Tokens of the Scalar token whose End equals endIndex and whose Start is not before startIndex
    /// (a scalar event's End.Index and Start.Index); false when there is none (an empty scalar, D3). Looked up through
    /// a dictionary from End to the first Scalar token with that End, kept as tokens are recorded, so a file is read
    /// in linear time; if two Scalar tokens ever shared an End, the first is taken (GLM r2 M13, MiMo r2 M13).
    public bool TryFindScalar(long startIndex, long endIndex, out int tokenIndex);
}

internal static class YamlSource
{
    /// The deepest nesting of mappings and sequences read; the readers' and T73's depth checks use it.
    public const int MaxDepth = 64;
    /// Strips one leading U+FEFF; Offset (0 or 1) is added to every index reported against the original text.
    public static (string Text, int Offset) WithoutBom(string decoded);
    /// new Parser(scanner) over SpanRecordingScanner(new Scanner(new StringReader(text), skipComments: true)).
    /// Comments are never parsed: YamlDotNet 18.1.0's Parser fails on valid YAML with them, or drops one (D3).
    public static Parser Open(string textWithoutBom, out SpanRecordingScanner scanner);
    /// The comment pass (D3): call only after the first pass over the same text (Open's parse and the caller's walk)
    /// ended without a failure. Never throws. Null means the pass failed (an Error token, an exception, or the
    /// 8 × length + 64 move bound); the caller then fails the whole read.
    public static IReadOnlyList<YamlComment>? ScanComments(string textWithoutBom);

    /// Test seam (internal static, Debug and Release alike, like WalkFaultForTests): when set, ScanComments wraps the
    /// scanner it builds with this function, so a test can count moves or substitute a fake that throws, yields Error
    /// tokens or never ends. Tests that set it are in [Collection(StaticSeamCollection.Name)] and reset it in finally;
    /// TswapTests/xunit.runner.json already runs one collection at a time (parallelizeTestCollections false), so no
    /// other test's Read can see the fake (GLM a1r2 M-6).
    internal static Func<IScanner, IScanner>? CommentScannerForTests;
}

/// One comment token: Start/End in UTF-16 code units of the BOM-stripped text scanned; Line/Column 1-based; Text the
/// rest of the line after '#' and the spaces after it. ToString() prints positions only, never Text (MiMo a1 I1).
internal sealed record YamlComment(int Start, int End, int Line, int Column, string Text, bool IsInline);
```

Rules of the shared layer (controller ruling 2026-12-04):

- **A1, comments (corrected by amendment 1).** r6 said a comments-on parse gives the same scalars as a comments-off
  parse and could replace it. That is false where it matters: the comments-on Parser **fails** on valid YAML with a
  comment after one of three look-ahead sites (F1-F9 and the two rows named in D3), and can drop a comment without
  failing (`q: {x: &a v # c⏎}⏎`). What holds, and what the tests pin: wherever the comments-on parse succeeds, its
  scalars (value, style, tag, anchor, every span) equal the comments-off parse's, and its comments are a subset of
  `ScanComments`'s with equal spans, `Value` and `IsInline` (equal sets on every tested input but the silent-drop
  row; GLM a1r2 M-1) (probed by the implementer on 46 inputs; `a: b # c⏎# d⏎k: |⏎  x⏎` gives the scalars `[0,1)`,
  `[3,4)`, `[13,14)`, `[16,22)` both ways and the comments `[5,8)` inline, `[9,12)` not inline). The design no
  longer depends on it: scalars never come from a comments-on parse.
- **A2, comment tokens.** `YamlTokenKind.Comment` stays the last member but is **reserved and never produced**: `Open`
  parses with comments off, so its `Tokens` hold no comment, and no other code iterates a Scanner (amendment 1; MiMo a1
  minor 3, GLM a1 M-5). Comments come from `ScanComments` as `YamlComment`s.
  `TryFindScalar` looks at `Scalar` tokens only.
- **Offsets.** `YamlTokenSpan` and `YamlComment` indices are in the text given to `Open` and `ScanComments`, which has
  no BOM; a consumer adds `WithoutBom`'s `Offset` itself to index the original text (MiMo r2 §2, MiMo a1 minor 8). The
  YAML reader does so for `ScannedComment` too (row: U+FEFF + `pw: v  # note⏎`).
- **A3, depth.** `YamlSource.MaxDepth` (64) is the one depth limit.
- **A bare Scanner runs only in `ScanComments`, guarded** (replaces r6's "the scanner only ever runs under the Parser";
  amendment 1). `BareScanner_OnlyInYamlSource` (Task 2 tests) enforces it per file: no file but
  `TswapCore/Yaml/YamlSource.cs` may name `Scanner`. Within that file, keeping the bare loop inside `ScanComments`,
  and never iterating `SpanRecordingScanner` or an `IScanner` on its own anywhere, are kept by review, not by the
  guard (MiMo a1r3 M-4, GLM a1r3 minor 9). The old rule existed because a bare Scanner loops without end on malformed
  input; the guard keeps that safe: it runs only on text the Parser already accepted, stops at the first `Error` token,
  has the move bound, and catches everything. A bare loop `while (scanner.MoveNext()) {}` over `pin: x: y⏎` doesn't end:
  after `Scalar`, `Error`, `Scalar` it yields `Error` tokens without limit (probed: 100,000 moves, capped; GLM r3 M15
  expected it to end, which 18.1.0 doesn't do). Under the Parser that input is a `SemanticErrorException` at line 1,
  column 7 (probed, comments on and off).

The model goes in `TswapCore/Extract/ScannedModel.cs` (D2's types), and the reader in
`TswapCore/Extract/YamlScalarReader.cs` (`public static ReadResult Read(string decoded)`, implementing D3 and D5).

Tests in `TswapTests/Yaml/YamlSourceTests.cs`:

- `CommentsOnAndOff_GiveTheSameScalars` (redefined by amendment 1): for every input of the reader table below that
  parses with comments off, plus `a: b # c⏎# d⏎k: |⏎  x⏎`: **where a comments-on YamlDotNet Parser (built in the test
  only) also succeeds**, its `Scalar` events (value, style, tag, anchor, `Start`/`End`) equal `Open`'s, and its
  `Comment` events' spans, `Value` and `IsInline` equal `ScanComments`'s, except on the silent-drop row
  `q: {x: &a v # c⏎}⏎`, where the test asserts it has none and `ScanComments` has one (GLM a1r3 minor 8). Where it fails (F1-F9, the every-kind row and the
  comment-position rows noted as failing with comments on), the test asserts `Open`'s parse and `ScanComments` both succeed. The test counts both groups
  and requires each to be non-empty, so it too fails when YamlDotNet fixes #1171 (GLM a1r2 M-7): read its failure
  together with the tripwire's.
- `ParserWithComments_StillFails` (a tripwire; a theory over F1, `a: &x v # c⏎` and `q: {x: y # c⏎}⏎`, one per
  look-ahead site): a comments-on Parser still throws `SemanticErrorException`. Its failure message says: "YamlDotNet
  may have fixed YamlDotNet/YamlDotNet#1171: revisit the two-pass comment reading in YamlSource.ScanComments". When an
  upgrade fixes the bug this test fails, telling whoever upgrades to revisit the two passes.
- `ParserWithComments_StillDropsAComment` (a second tripwire, its own fact; MiMo a1r3 M-7, GLM a1r3 minor 8):
  `q: {x: &a v # c⏎}⏎` with comments on parses and gives no `Comment` event. Same failure message.
- `ScanComments_RecordsCommentTokens`: the rows F1-F9, the every-kind row and the comment-position rows below give
  exactly the listed comments (spans, line, column, `Text`, `IsInline`), compared field by field with
  `Assert.True(a == b, "<row>, <field>")`.
- `BareScanner_OnlyInYamlSource` (in `TswapTests/Build/YamlDotNetUsageTests.cs`; GLM a1 M-12, a1r2 I-1, MiMo a1r2
  M-3):
  - **Files:** every `.cs` file `MarkdownLinks.AllTracked` lists under `TswapCore/` and `TswapCli/`, the same list as
    `ProductCode_NamesYamlDotNetOnlyInParserUsings`, except `TswapCore/Yaml/YamlSource.cs`.
  - **Lines:** every line, except a whole-line comment (first non-space characters `//`, `/*` or `*`), the same
    exemption as its sibling.
  - **Rule:** a line fails when it holds the word `Scanner` on its own, matched by
    `(?<![A-Za-z0-9_])Scanner(?![A-Za-z0-9_])`. That catches `new Scanner(`, a qualified or aliased `new Y.Scanner(`,
    `global::YamlDotNet.Core.Scanner`, a declaration such as `Scanner s = new(r);` (target-typed creation needs the
    type named) and a cast; it doesn't match `IScanner`, `SpanRecordingScanner` or `FingerprintScanner`. Every **direct** way to make one names it (an alias would have to be declared on a line
    naming it, which this guard and its sibling refuse; reflection is out of scope). At 1d59eab no tracked product line
    matches (checked with `git grep -P`; MiMo a1r3 counted 0 hits in all 303 files at b18d5b3). It fails closed on a
    code line with a trailing comment, a string literal or a block-comment line that doesn't start with `*` holding the
    word (MiMo a1r3 M-5, M-6).
  - **Failure message:** `<file>:<line>: names YamlDotNet's Scanner outside TswapCore/Yaml/YamlSource.cs; a bare
    Scanner loops without end on malformed input, so only YamlSource.ScanComments may run one (D3).`
  - **Rows** (`BareScannerScan_FindsEachForm`, must fail): `var s = new Scanner(r, true);`, `var s = new Y.Scanner(r);`,
    `Scanner s = new(r);`, `IScanner s = new Scanner(r);`, `var s = (Scanner)x;`,
    `var s = new global::YamlDotNet.Core.Scanner(r);`, `using S = YamlDotNet.Core.Scanner;`,
    `var p = new Parser(r); // a bare Scanner here` (a trailing comment doesn't exempt code). (`BareScannerScan_AllowsTheRest`,
    must pass): `IScanner s = inner;`, `var w = new SpanRecordingScanner(inner);`, `FingerprintScanner f;`,
    `RecordDirectoryScanner d;`, `// a bare Scanner runs only in ScanComments`, ` * Scanner`.
  - **Break-it-once:** (g10) in Task 2's list.
- `CommentPass_NeverRunsOnAFailedParse`: through `YamlScalarReader.Read`, with `CommentScannerForTests` counting
  how often a comment scanner is built: `pw: "abc`, `pin: x: y⏎`, the 65 row (a walk failure) and `a:⏎⇥b: x⏎` give
  their `ReadFailure` and the count is zero.
- `ScanComments_StopsAtTheFirstErrorToken`: over `pin: x: y⏎` (called directly, as no reader would) it returns null
  after the first `Error` token, within a few moves (assert fewer than 20), never hangs.
- `ScanComments_StopsAtTheBound`: `CommentScannerForTests` returns a fake that yields `Comment` tokens far past the
  bound (it returns false from `MoveNext` only after `8 × length + 1,000` moves, so it can never hang a mutated run);
  `ScanComments` returns null after exactly `8 × length + 64` moves (MiMo a1r3 M-8, GLM a1r3 minor 7).
- `ScanComments_ReturnsNullWhenTheScannerThrows` (MiMo a1 I2, GLM a1 I-1): three cases, called directly: a fake whose
  `MoveNext` throws `InvalidOperationException("MARKER-SCAN")` on its third call, one whose `Current` throws it, and a
  `CommentScannerForTests` delegate that itself throws it when invoked (GLM a1r3 minor 10). `ScanComments` returns null
  and doesn't throw.
- `Read_FailsWholeWhenTheCommentPassFails`: on a valid input with a comment (`a: b # c⏎`), with
  `CommentScannerForTests` set to each of: the throwing `MoveNext` fake, the throwing `Current` fake, a fake that
  yields an `Error` token, and the endless fake. `Read` doesn't throw and gives `internal-error`, no line or column,
  both lists empty, and no string in the result holds `MARKER-SCAN`.
- `MaxDepth_Is64`.
- `PinXY_EndsUnderTheParser`: `pin: x: y⏎` through `Open` ends with a `SemanticErrorException` at
  line 1, column 7 within 1,000 `MoveNext` calls. The test stops at 1,000 and fails; it never hangs. Through
  `YamlScalarReader.Read`, the same input gives `parse-error`, line 1, column 7.

Tests in `TswapTests/Extract/YamlScalarReaderTests.cs`. Each row gives the scalars' `(line, column, key path, value,
position, style, isKey, empty, duplicate, pairName)` and the slice `decoded[Start..End]`:

| Input | Expected |
|---|---|
| `pw: s3cr3t-plain  # note⏎` | one value, slice `s3cr3t-plain`, `KeyLine`, line 1 column 5; one comment, `Text` `note`, span `[18,24)` |
| `pw: 'it''s s3cr3t'⏎` | slice `'it''s s3cr3t'`, value `it's s3cr3t`, `SingleQuoted`, `KeyLine` |
| `pw: "a\"b\\cé\n"⏎` | slice the whole quoted token, value `a"b\cé⏎`, `KeyLine` |
| `pw: "a⏎  b"⏎n: x⏎` / `pw: first⏎  second line⏎next: x⏎` | `KeyLine`, values `a b` / `first second line` |
| `? pw⏎: v⏎` | `v` `KeyLine`, key path `pw` |
| `- pw: v⏎` | `KeyLine`, key path `[0].pw` |
| `pw:⏎  v⏎` | `OwnLine` |
| `pw:⏎  - v⏎` | `SequenceEntry`, key path `pw[0]` |
| `pw: &a v⏎`, `pw: !!str 12345⏎`, `pw: !t v⏎`, `- &a !t >-⏎  w⏎` | `Properties`; the slice starts at the value, not the anchor or tag (`[9,15)` for `base: &x s3cr3t`) |
| `db: {user: u, pw: s3cr3t}⏎`, `keys: [a1, "b2"]⏎`, a flow mapping over three lines | `Flow` |
| `--- v⏎`, and a file that is only `v` | `DocumentRoot` |
| `key: \|-⏎  l1⏎⏎next: x⏎`, `key: >+2⏎    folded a⏎  b⏎⏎next: x⏎`, `k: \|2 # c⏎   x⏎n: y⏎` | `KeyLine`, `Literal`/`Folded`, `[5,14)`, `[5,27)`, `[3,15)` (trailing empty lines included) |
| `copy: *x⏎` (with `base: &x s` earlier) | no scalar for `copy` |
| `? [a, b]⏎: v⏎` | `a` and `b`: keys, empty `Path`, `Flow`; `v`: `Path` of one complex segment, `KeyLine` |
| `{a: &x v}⏎` · `--- &a v⏎` | `v` `Flow` · `v` `Properties` (precedence) |
| `? a⏎? b⏎: c⏎` | `a` (key), `""` (`Empty` value, `[4,4)`), `b` (key), `c` (value) |
| `key:⏎` · `- ⏎` · `key: &a⏎next: x⏎` | `Empty` values, style `Plain`, spans `[4,4)` · `[1,1)` · `[7,7)` (the last: anchor `a`, `Properties`; YamlDotNet reports `Plain` for all three, probed) |
| `pw: one⏎pw: two⏎` | two values, both `DuplicateKey` |
| `env:⏎  - name: DB_PASSWORD⏎    value: hunter2⏎  - value: x⏎    key: API_TOKEN⏎  - value: y⏎` | `hunter2` has `PairName` `DB_PASSWORD`; `x` has `PairName` `API_TOKEN`; `y` has none |
| `a: one⏎---⏎b: two⏎...⏎---⏎c: three⏎` | `c` in document 3, slice `three` at `[29,34)` |
| U+FEFF + `pw: v⏎` | key `pw` (no BOM in it), value at `[5,6)` of the original, column 5 |
| `pw: s3cr3t␍⏎lit: \|␍⏎  x␍⏎  y␍⏎end: z␍⏎` | `[4,10)`, `[17,30)`; `lit`'s value `x⏎y⏎` |
| `a: 1` + U+0085 + `b: 2⏎`, and the same with U+2028 and with U+2029 | two values; the line and column of `b`'s value as YamlDotNet reports them (pin them and quote them in the commit message) |
| 64 nested `[` closed by 64 `]` / 65 nested | read / `too-deep`, line 1, column 65 |
| `pw: "abc` · `a: b⏎ c: d: e` · `a: "\qX"` · `pw: "x\uD800"` | `parse-error` at line 1, column 5 · line 2, column 3 · line 1, column 4 · line 1, column 5 |
| `pw: "\uD800A"⏎` · `pw: "\uDC00"⏎` · `a: b` + NUL + `c⏎` | `parse-error` at line 1, column 5 · line 1, column 5 · line 1, column 6 (probed) |
| `a:⏎⇥b: x⏎` · `pw: "\uD800\u0041"⏎` · `pw: "\uDC00\uDC00"⏎` · `}⏎` | `parse-error`, no line or column (a positionless `YamlException` · `ArgumentOutOfRangeException` · the same · a `YamlException` whose `Start` and `End` are `(0,1,1)`, value-equal to `Mark.Empty`, so it is reported without a position; probed) |
| `"abc⏎` | `parse-error`, line 1, column 1 (`Start` is `Mark.Empty` but `End` isn't: a real position at offset 0; probed) |
| `pin: x: y⏎` | `parse-error`, line 1, column 7 |
| F1 `q: [x, y] # c7⏎` | read, 3 scalars; comment `[10,14)`, 1:11, `Text` `c7`, inline |
| F2 `q: [x]⏎# c⏎r: x⏎` | read, 4 scalars; comment `[7,10)`, 2:1, `c`, not inline |
| F3 `- [a, b] # c⏎` | read, 2 scalars; comment `[9,12)`, 1:10, `Text` `c`, inline |
| F4 `q: [x]  # c⏎r: y⏎` | read, 4 scalars; comment `[8,11)`, 1:9, `Text` `c`, inline |
| F5 `[a, b] # c⏎` | read, 2 scalars; comment `[7,10)`, 1:8, `Text` `c`, `IsInline` false as YamlDotNet reports it |
| F6 `q: [x, y]⏎  # c⏎` | read, 3 scalars; comment `[12,15)`, 2:3, `Text` `c`, not inline |
| F7 `q:⏎  - [x] # c⏎` | read, 2 scalars; comment `[11,14)`, 2:9, `Text` `c`, inline |
| F8 `q: [[x], y] # c⏎` | read, 3 scalars; comment `[12,15)`, 1:13, `Text` `c`, inline |
| F9 `args: ["--port", "80"]  # the port⏎image: x⏎` | read, 5 scalars; comment `[24,34)`, 1:25, `Text` `the port`, inline |
| every kind: `a: plain # c1⏎b: 'single' # c2⏎c: "double" # c3⏎d: \| # c4⏎  lit⏎e: > # c5⏎  fold⏎f: [x, y] # c6⏎g: {x: y} # c7⏎` | read, 16 scalars; comments `[9,13)` 1:10, `[26,30)` 2:13, `[43,47)` 3:13, `[53,57)` 4:6, `[69,73)` 6:6, `[91,95)` 8:11, `[106,110)` 9:11, all inline, `Text` `c1` … `c7` |
| `# c⏎a: b⏎` | read, 2 scalars; comment `[0,3)`, 1:1, `c`, not inline |
| `# only⏎` · `# c1⏎# c2⏎` | read, no scalar, no failure; comment `[0,6)` 1:1 `only` · `[0,4)` 1:1 `c1` and `[5,9)` 2:1 `c2`, not inline |
| `a: b⏎# between⏎c: d⏎` | 4 scalars; comment `[5,14)`, 2:1, `between`, not inline |
| `a:⏎  # nested⏎  b: c⏎` | 3 scalars; comment `[5,13)`, 2:3, `nested`, not inline |
| `a: \|⏎  x⏎# after block⏎b: c⏎` | 4 scalars; comment `[9,22)`, 3:1, `after block`, not inline |
| `- a # c1⏎- b⏎# c2⏎- c⏎` | 3 scalars; comments `[4,8)` 1:5 `c1` inline, `[13,17)` 3:1 `c2` not inline |
| `--- # c⏎a: b⏎` | 2 scalars; comment `[4,7)`, 1:5, inline |
| `a: b⏎... # end⏎--- # next⏎c: d⏎` | 4 scalars; comments `[9,14)` 2:5 `end` not inline, `[19,25)` 3:5 `next` inline |
| `%YAML 1.2 # c⏎---⏎a: b⏎` | 2 scalars; comment `[10,13)`, 1:11, not inline |
| `q: [x,⏎  # c⏎  y] # d⏎` | 3 scalars; comments `[9,12)` 2:3 not inline, `[18,21)` 3:6 inline (comments-on fails at 3:6) |
| `q: {x: y, # c⏎ z: w}⏎` | 5 scalars; comment `[10,13)`, 1:11, inline (comments-on succeeds) |
| `a: &x v # c⏎` · `q: {x: y # c⏎}⏎` | 2 · 3 scalars; comment `[8,11)` 1:9 · `[9,12)` 1:10, inline (comments-on fails at the comment) |
| `q: {x: &a v # c⏎}⏎` | 3 scalars; comment `[12,15)`, 1:13, `c`, inline (comments-on **succeeds** with no comment: the silent drop) |
| `a: b # c` (no final line break) · `a: b # c␍⏎d: e⏎` | comment `[5,8)`, 1:6, inline, in both (the CR ends it) |
| U+FEFF + `pw: v  # note⏎` | through `Read`: comment `[8,14)` of the original text, column 8 (`ScanComments` itself gives `[7,13)` on the stripped text) |
| `#⇥c⏎` | no scalar; comment `[0,3)`, `Text` `⇥c` (only spaces are stripped) |
| `pw: s3cr3t  # note⏎x: "abc` | `parse-error`, line 2, column 4; `Scalars` and `Comments` both empty, though a scalar and a comment were read first (probed; GLM r5 M5) |
| U+FEFF + `pin: x: y⏎` | `parse-error`, line 1, column 7 (the BOM is stripped before parsing, and columns don't count it; given to YamlDotNet unstripped it would be column 8, probed) |
| `` (empty) · `---⏎` · `? a⏎` | no scalar · one `Empty` `DocumentRoot` scalar, span clamped to `[4,4)`, line 2, column 2 · `a` key, its empty value `OwnLine` |
| a 1,025-character key + `: v⏎` | `parse-error`, line 1, column 1026 |
| `{[a]: v}⏎` | `a` key (complex flow key), `v` `Flow` |
| `env: [{name: DB_PASSWORD, value: x}]⏎` | `x` `Flow`, `PairName` `DB_PASSWORD` (GLM r3 M17) |
| `%YAML 1.2⏎---⏎a: b⏎` · `a: {}⏎b: []⏎` | `b` at line 3, column 4 · `a`, `b` keys, no value scalars (MiMo r3 §2) |

Rows F1-F9, the every-kind row and the comment-position rows: where noted, a comments-on YamlDotNet Parser
throws `SemanticErrorException` (F1-F9 at the comment's own line and column; the every-kind row at 8:11), while the
comments-off parse and `ScanComments` succeed. Values from the implementer's probe and the brief writer's, 2026-12-05
(they agree); the comment-position rows probed by the brief writer on SDK 11.0.100 and YamlDotNet 18.1.0 (GLM a1 I-2;
its `q: [x,⏎  # c⏎  y] # d⏎` second comment is at 3:6, not GLM's 3:5). `q: {x: y} # c` (a flow mapping) works
either way and is in the `CommentsOnAndOff` set.

`ReadFailure_HoldsNoInputText` (MiMo r2 I2, GLM r2 M14). Each row puts a value where the scanner fails, with an
admissible set and an exact expectation (probed with three corpus values, including ones holding `#` and `$`):

| Input | Values admitted | Expected |
|---|---|---|
| `pw: "` + value (unterminated) | every `EvilValues.Cases` value of 8 or more characters with no `"`, `\`, C0 or C1 control, LF, CR, U+0085, U+2028 or U+2029 (any of those would close the string or move the error) | `parse-error`, line 1, column 5 |
| `a: "\q` + value + `"` | every case of 8 or more characters (the error is at `\q`, before the value is scanned) | `parse-error`, line 1, column 4 |
| `a:⏎⇥b: ` + value | every case of 8 or more characters (the error is at the tab) | `parse-error`, no line or column |

- **Assertion:** each gives exactly the expected `ReadFailure` and empty lists. Each row asserts it admitted at least
  15 cases, so a filter can't empty it silently.
- **By reflection** (GLM r2 M12): none of `ReadResult`, `ReadFailure`, `ScannedScalar`, `ScannedComment`, `KeyPath`,
  `KeySegment` has a property or field of type `Exception`, `byte[]`, `Memory<byte>` or `ReadOnlyMemory<byte>`, and
  `ReadFailure`'s only `string` is `Reason`. No message can be carried later, and no byte buffer is kept.
- `TryFindScalar_IgnoresATokenThatStartsBeforeTheEvent` (GLM r2 M8: no YAML input was found where matching by `End`
  alone picks the wrong token; probed `key: &a⏎next`, `a: !t⏎b: c`, `- &a⏎- x`, `{a: &x }`, `[&a , b]`): a fake inner
  `IScanner` yields one `Tokens.Scalar` spanning `[2,6)`; `TryFindScalar(4, 6)` is false and `TryFindScalar(2, 6)` is
  true.
- `Model_ToString_PrintsNoValue` (GLM r5 M4, MiMo a1 I1): a `ScannedScalar`, `ScannedComment`, `KeySegment`, `KeyPath`
  and `YamlComment` built
  with the marker string `MARKER-VALUE` in every string member print text without the marker and with their
  positions (start, end, line, column) or kind. xunit 2.9.3 (`TswapTests.csproj:16`) prints a failing object through
  its `ToString()`, so this is what keeps values out of test output.
- `StyleMap_MapsEveryYamlDotNetStyleByName` (MiMo r5 F4, GLM r5 M1): each of the seven `ScalarStyle` values maps to
  the `ScannedStyle` of the same name, and `Any` and `ForcePlain` to `Plain`.
- `Read_MapsAWalkerFaultToInternalError` (MiMo r2 I3, GLM r2 I1): an internal static test seam,
  `YamlScalarReader.WalkFaultForTests` (and the same on `JsonScalarReader`), throws
  `InvalidOperationException("SECRET-IN-MESSAGE")` from inside the walk; the result is `internal-error` with no line or
  column, and no string in it holds the text. The test is in `[Collection(StaticSeamCollection.Name)]` and resets the
  seam in `finally`.

Break-it-once:
- (a) Match a token by `End` only: `TryFindScalar_IgnoresATokenThatStartsBeforeTheEvent` fails.
- (b) Use the event span instead of the token span: the `Properties` rows fail.
- (c) Skip the BOM strip: the BOM row fails.
- (d) Remove the depth check: the 65 row fails.
- (e) Let the `ArgumentOutOfRangeException` through: its row fails with an exception.
- (f) Parse with comments on in `Open`: rows F1-F9 fail with `parse-error`.
- (g) Skip the `Error`-token stop in `ScanComments`: `ScanComments_StopsAtTheFirstErrorToken` reaches the bound
  instead and fails its move count.
- (g2) Remove the move bound: `ScanComments_StopsAtTheBound` fails. Its fake itself returns false from `MoveNext`
  after `8 × length + 1,000` moves, so the mutated loop ends there and the test sees comments instead of null; nothing
  hangs (GLM a1r2 nit 1).
- (g3) Run `ScanComments` before checking the parse: `CommentPass_NeverRunsOnAFailedParse` fails.
- (g4) Return the comments collected so far instead of null on a stop: `ScanComments_StopsAtTheFirstErrorToken`
  and `ScanComments_StopsAtTheBound` fail (they assert null; MiMo a1 minor 2, GLM a1 M-2).
- (g5) Remove `ScanComments`'s whole-body catch: `ScanComments_ReturnsNullWhenTheScannerThrows` fails with the
  exception (all three cases).
- (g6) Remove that catch **and** move the `ScanComments` call out of `Read`'s outer catch:
  `Read_FailsWholeWhenTheCommentPassFails` fails with an exception escaping `Read`.
- (g6b) Remove that catch but keep the call inside `Read`'s outer catch: `Read_FailsWholeWhenTheCommentPassFails`
  still passes (`internal-error`), which shows the outer catch alone also holds; record it as the expected outcome.
- (g10) Add `var s = new Scanner(new StringReader(""), true);` inside a method body of another `.cs` file under
  `TswapCore/` (`SpanRecordingScanner.cs` will do; add `using YamlDotNet.Core;` if missing):
  `BareScanner_OnlyInYamlSource` fails, naming that file and line; revert (GLM a1r3 minor 6).
- (g7) Treat a null from `ScanComments` as "no comments" in `Read`: `Read_FailsWholeWhenTheCommentPassFails` fails.
- (g8) Drop comments that come before the first scalar token: the `# c⏎a: b⏎` and `# only⏎` rows fail (GLM a1 I-2).
- (g9) Skip the BOM offset for comments: the U+FEFF comment row fails.
- (q) Remove `YamlComment`'s `ToString()` override: `Model_ToString_PrintsNoValue` fails (MiMo a1 I1).
- (h) Set `MaxDepth` to 65: `MaxDepth_Is64` and the 65 row fail.
- (i) Return `parse-error` instead of `internal-error` from the walker's catch: `Read_MapsAWalkerFaultToInternalError`
  fails.
- (j) Add a `string Message` property to `ReadFailure`: the reflection check fails (MiMo r3 F13).
- (k) Filter the unterminated-quote row's values to 10 cases: its 15-case floor fails.
- (l) Make `PinXY_EndsUnderTheParser` loop over a bare unguarded `Scanner` instead of `Open`: it reaches its 1,000-move bound
  and fails, which proves the bound stops a non-ending loop (MiMo r3 F13).
- (m) Put `Properties` before `Flow` in the precedence: the `{a: &x v}` row fails (GLM r3 M14).
- (n) Give key scalars their own segment in `Path`: the `? [a, b]` and JSON property-name rows fail (GLM r3 M14).
- (o) Remove `ScannedScalar`'s `ToString()` override: `Model_ToString_PrintsNoValue` fails (GLM r5 M4).
- (p) Map styles by number (`(ScannedStyle)((int)style - 1)`): `StyleMap_MapsEveryYamlDotNetStyleByName` fails on
  `Any` and `ForcePlain`.

### Task 3: the JSON reader

`TswapCore/Extract/JsonScalarReader.cs`: `public static ReadResult Read(ReadOnlySpan<byte> bytes)`, implementing D4
and D5.

**Step 1, the tests**, in `TswapTests/Extract/JsonScalarReaderTests.cs` (step 2, the AOT proof, follows them):

| Input | Expected |
|---|---|
| `{"password": "s3cr3t", "n": 1}` | `password`'s value, bytes `[13,21)`, line 1 column 14 |
| `{"pw": "a\"b\\cé\n\/😀"}` | the whole quoted token, value `a"b\cé⏎/😀` |
| `{"pw": "é😀x"}` | `[7,16)`, column 8 |
| `{"db": {"auth": {"password": "P-1"}}, "keys": ["k0", {"token": "t1"}]}` | key paths `db.auth.password`, `keys[0]`, `keys[1].token` |
| `{"env": [{"name": "DB_PASSWORD", "value": "hunter2"}]}` | `hunter2` has `PairName` `DB_PASSWORD` |
| CRLF, pretty-printed, three members | each scalar's line and column |
| EF BB BF + `{"pw": "s3cr3t"}` | `[10,18)`, line 1 column 8 |
| `// c⏎{ /* x */ "pw": "s3cr3t", }` | read; two comments, `Text` ` c` and ` x `, spans `[0,4)` and `[7,14)` (probed) |
| `{"pw": "` + byte FF + `"}` | `Value` null (invalid UTF-8 in a string; the caller normally refuses such a file first) |
| `{"a": 1}` with the property name | the key scalar `a`: `IsKey`, `JsonType` `PropertyName`, empty `Path`, `Document` 1; it and the value `1` have `Style`, `Tag` and `Anchor` null (GLM r5 M3) |
| `{"\u0070w": 1, "a\/b": 2, "pw": 3}` | keys `pw`, `a/b`, `pw`; the two `pw` values are both `DuplicateKey` (names compared decoded; MiMo r5 F6) |
| `{"pin": 1234}` | a number, value `1234` |
| `{"pw": "x\uD800"}` | `Value` null |
| `{"\uDC00": "v"}` | key segment `Undecodable` |
| `{"pw": "one", "pw": "two"}` | both `DuplicateKey` |
| `"ghp_x"` alone | the root value, empty key path |
| 64 nested `[` / 65 | read / `too-deep`, line 1, column 65 |
| `{"password": s3cr3t}` | `parse-error`, line 1, column 14 |
| `{"a": 1} {"b": 2}` | `parse-error`, line 1, column 10 |
| `// c⏎{"a": 1} {"b": 2}` | `parse-error`, line 2, column 10; both lists empty, though a comment and scalars were read first (probed; GLM r5 M5) |
| EF BB BF + `{"a": 1} {"b": 2}` | `parse-error`, line 1, column 10 (the BOM is skipped and not counted; probed) |
| one line, built as: `{`, then for i = 0 … 99,999 joined by `, `: `"k<i>"` (with `é` appended to the key when i is a multiple of 1,000) + `: ` + `0` (the last member's value is `"é"` instead), then `}` | the last value's quote at **column 1,288,989** (UTF-16 index 1,288,988; byte offset 1,289,088, since the 100 keys holding `é` add one byte each); the test computes these from the input it built and asserts both (probed; MiMo r4 C) |
| the same, with the last value's `"é"` replaced by `tru#` | `parse-error` at **column 1,288,992**: .NET reports a mismatched literal at its first wrong byte, here the `#`, three past the literal's start (`Utf8JsonReader.cs:1185-1216`, as in the `{"pw": tru#` row's column 11 for a literal at column 8). The reader's byte position is 1,289,091 (probed; MiMo r5 F1, GLM r5 I1). The row pins correctness at scale and the UTF-16 count past a 16-bit column; it can't show linearity (no clock) |
| `{"a": true, "b": null, "c": -1.5e3}` | `true` `JsonType` True, `null` Null, `-1.5e3` Number with that raw text (MiMo r3 F6) |
| `{"a": 1}` + NUL · `{"a":` + U+0085 + ` 1}` | `parse-error`, line 1, column 9 · line 1, column 6 (probed) |
| `` (empty) · `  ⏎` · `// only⏎` | `parse-error`, line 1, column 1 · `parse-error`, line 2, column 1 · read, no scalar, one comment (probed) |
| `// a` + U+2028 + `b⏎1` · `/* a` + U+2028 + `b */ 1` | `parse-error`, line 1, column 1 · read, `1` and one comment (probed) |

`ReadFailure_HoldsNoInputText` (JSON; GLM r1 I7, MiMo r2 I2, GLM r2 I2). A `#` after each literal fixes the error
position whatever the value starts with (probed: without it, `f` + a value starting `a` moves the error, since `fa`
continues `false`); .NET still puts the rest of the input, the value included, in its message:

| Input | Values admitted | Expected |
|---|---|---|
| `{"pw": tru#` + value | every case of 8 or more characters | `parse-error`, line 1, column 11 |
| `{"pw": f#` + value | the same | `parse-error`, line 1, column 9 |
| `{"pw": nul#` + value | the same | `parse-error`, line 1, column 11 |
| `{"pw": #` + value | the same | `parse-error`, line 1, column 8 |
| `{"pw": "12` + value (unterminated) | cases of 8 or more characters with no `"`, `\` or C0 control (those end the string or fail earlier) | `parse-error`, line 1, column = the input's UTF-16 length + 1 (probed: the reader reports the end of the input) |
| `{"debug": tru, "password": "` + value + `"}` | the same filter as the row above | `parse-error`, line 1, column 14 |

- **Assertion:** each gives exactly the expected `ReadFailure` and empty lists; each row asserts at least 15 admitted
  cases.
- **The control:** for the last row with `EvilValues.OtherSecretValue`, `JsonException`'s own message **does** hold the
  value, which proves the test would catch a leak.

Break-it-once:
- (a) Let `GetString`'s exception through: the `\uD800` row fails.
- (b) Drop the BOM skip: the BOM row fails.
- (c) Keep `JsonException.Message` in `ReadFailure.Reason`: `ReadFailure_HoldsNoInputText` fails.
- (d) Reset the column counter only at the input's start, not at each line start: the CRLF row and the `  ⏎` row's
  failure column fail (the long row is one line, so this mutation can't fail it; MiMo r5 F3, GLM r5 I1).
- (e) Count bytes instead of UTF-16 code units: both long-line rows fail (GLM r5 I1).

**Step 2, the AOT proof** (GLM r3 I1, r4 I1, MiMo r4 A, B; GLM r4 M1, M2). Nothing a command reaches calls the new
code until T72b, so a plain publish trims YamlDotNet and the readers away (`TswapCli.csproj:12`: a full-trim NativeAOT
publish) and proves nothing. So, after this task's tests pass:
1. Before the temporary call is added (MiMo r5 F5): publish Release and Debug, and note the Release binary's size
   and the Debug publish's warning count (the baseline).
2. Add a temporary call at the start of `VersionCommand.Execute` (`TswapCli/Commands/VersionCommand.cs:67`; the
   registry holds the command, `CommandRegistry.cs:13-50`, so the method is rooted) that runs
   `YamlScalarReader.Read` and `JsonScalarReader.Read` over a fixed small input that parses and holds a comment (so
   `ScanComments` is reached too; GLM a1 M-6), and discards the results. Only the two
   public readers: `YamlSource` is internal, and TswapCore's internals are visible to TswapTests only
   (`TswapCore.csproj:18`); `YamlScalarReader.Read` reaches `YamlSource.Open`, `WithoutBom`, `SpanRecordingScanner`
   and `ScanComments` itself.
3. Publish Release and Debug. **Pass:** Release reports no IL2xxx/IL3xxx (each is an error there,
   `TswapCli.csproj:35-37`); Debug reports the same warnings as step 1's baseline (normally the one known IL2026 in
   Yubico; MiMo r1 F13); and the Release binary grew by at least 0.5 MB over step 1's size (the spike measured about
   0.9 MB; less means the call was trimmed away and the proof is void; GLM r5 M2). Anything else: stop and report.
4. Break-it-once, inside the temporary call: add `_ = new YamlDotNet.Serialization.DeserializerBuilder();`; the
   Release publish fails with IL3050 (18.1.0's `DeserializerBuilder` carries `[RequiresDynamicCode]`), and IL2026 if
   it appears too. Quote it, then remove that line.
5. Revert the temporary call. Then `git diff --exit-code -- TswapCli/Commands` passes, `git status --porcelain --
   TswapCli TswapCore` lists only files the File ownership table names, and a Release publish gives exactly the size
   noted in step 1. If it differs, quote both sizes and stop (MiMo r5 F5).
6. Task 3's commit message quotes: both warning counts, the size with the call (about +0.9 MB, #171 decision 7) and
   the size after the revert, the IL3050 line, and the clean `git diff --exit-code`.

The shipped binary is unchanged by T72; T72b's E2E test runs the readers in the AOT binary.

### Task 4: the readers' generated invariant test

`TswapTests/Extract/ReaderInvariantTests.cs` holds one deterministic generator (`new Random(171)`, no clock) over the
input shapes, written as a reusable test helper (`TswapTests/Extract/ReaderShapes.cs`) so T72b's command-level
invariant feeds the same files (GLM r2), with per-shape counters and floors (brief-writer rules: one invariant, one generated test). It calls the
readers directly; no command exists yet, and the command-level invariant is T72b's.

**YAML shapes:**
- style: plain, single, double, literal, folded;
- for blocks: chomping clip, `-` or `+`, and an indentation indicator of none or `2`;
- position: key line, explicit key, sequence entry, own line, flow on one line, flow over lines, document root;
- properties: none, anchor, tag, both, an anchored parent mapping aliased elsewhere;
- a trailing comment (for a block, a header comment);
- LF or CRLF, with or without a BOM;
- one or three documents;
- a duplicate key, a `name:`/`value:` pair, an empty value.

**JSON shapes:**
- object member, nested member, array element, root value;
- string or number;
- plain, `\uXXXX`-escaped and `\/` spellings;
- a comment before and after, a trailing comma;
- BOM, CRLF;
- a duplicate key, a lone surrogate escape, a `name`/`value` pair.

**No broken variants (round 5 simplification).** r3 and r4 each found the generated fault variants wrong in a new way
(placement, shapes a fault can't reach, faults that fail earlier than intended; MiMo r4 G, GLM r4 M3). Failures are
already pinned per reason and per format by the Task 2 and 3 tables and by `ReadFailure_HoldsNoInputText`, so the
generated test now covers only what it is for: spans and values over every shape. It plants no faults.

**Values:** every `EvilValues.Cases` value, in every style that can write it exactly, plus a 10-digit number, a
16-character letters-and-digits value, a value holding `/` (`abc/def/ghi-12345`, so the `\/` spelling is exercised;
GLM r3 M7) and an empty value. No corpus case holds a lone surrogate
(`EvilValues.cs:73-137`), so every case can be written double-quoted in YAML and escaped in JSON; the JSON
lone-surrogate shape is generated on its own, and YAML has no lone-surrogate shape, since its escape is a parse error
(MiMo r2 I4, GLM r2 M9). The generator follows one set of rules (MiMo r1 §6):
- plain only for `^[A-Za-z0-9][A-Za-z0-9_.-]*$`;
- single-quoted only without control characters and without any line break (LF, CR, U+0085, U+2028, U+2029, which
  are all line breaks to YamlDotNet, D3);
- double-quoted for every value, escaping `\`, `"`, every C0 and C1 control, U+0085 (`\N`), U+2028 (`\L`), U+2029
  (`\P`), U+FEFF and DEL;
- blocks only for values made of printable lines with no CR, U+0085, U+2028 or U+2029 inside (GLM r3 M8); folded
  only for a single-line value; clip and keep only for a value ending in one LF, strip only for a value ending in no
  line break;
- JSON: the plain spelling with `JsonEncodedText.Encode(value, JavaScriptEncoder.UnsafeRelaxedJsonEscaping)`, the
  `\uXXXX` spelling with the default encoder (which escapes every non-ASCII character), and the `\/` spelling by hand:
  the plain spelling with every `/` written as `\/`. No encoder writes `\/` (.NET's `DefaultJavaScriptEncoder.cs:29`:
  `/` needs no escape; MiMo r4 F), so the `\/` spelling is used only for values holding `/`.

**For every generated file and planted value:**

- **R1:** the result has no `Failure`, and exactly one scalar at the planted line and column, with the planted
  position, style, key path, document, `DuplicateKey` and `PairName`; a YAML scalar has `JsonType` null, a JSON
  scalar `Style`, `Tag` and `Anchor` null (GLM r5 M3).
- **R2:** its span slices exactly the token text the generator wrote. For a block, that runs through the line breaks
  and empty lines the generator wrote after its content (D3's token rule; the table is the oracle).
- **R3:** its `Value` equals the planted value (for a JSON lone surrogate, `null`).
- **R4:** `Comments` holds **exactly** the comments the generator planted (YAML: the trailing and header comments of
  the shapes; JSON: the comments before and after), no more, each with the span the generator wrote and its `Text`
  (GLM a1 I-2, a1r2 M-4; MiMo a1r2 M-5).

Assertions never print a value (MiMo r3 F12, as `EvilValuesTests.cs:13`, `:545` do): values and slices are compared
with `Assert.True(a == b, "<case>, <shape>, <field>")`, never with `Assert.Equal` or `Assert.StartsWith` on the
value, here and in the Task 2 and 3 tables.

**Floors.** A counter below its floor fails the test, naming the counter.
- `ReaderShapes` holds the explicit lists the floors count against, and the test creates every counter before the
  first file, so a branch that never fires leaves a counter at 0 (MiMo r3 F8):
  - YAML (style, position) pairs: plain, single and double with each of the seven positions; literal and folded with
    key line, explicit key, sequence entry, own line and document root (no block in a flow collection);
  - every other dimension's values as listed above, per format (JSON has no document or style dimension).
- Each pair: at least 3 times. Each value of every other dimension: at least 20 times.
- Each `EvilValues.Cases` case: at least once, over both formats together.
- No failure-reason floor: no generated file fails. `parse-error` and `too-deep` are covered per format by the
  tables, `internal-error` by `Read_MapsAWalkerFaultToInternalError`.

The test stays under 10 s on a developer machine; say in the commit message how many files and values you chose.

Break-it-once:
- (a) Classify anchored values as `KeyLine`: R1 fails with a count.
- (b) End a block's span at its last content line: R2 fails.
- (c) Make one generator branch never fire: its floor fails.
- (d) Drop every comment before the first scalar in `ScanComments`: R4 fails on shapes with a header comment before
  the first key.
- (e) Add a phantom comment to each result: R4 fails (exactness).

### Task 5: docs (last)

AGENTS.md: extend the `TswapCore/` paragraph (`:330`, under "Code Organisation (TswapCli)"; there is no TswapCore
heading; GLM r3 M3, MiMo r3 F3) with sentences naming `TswapCore/Yaml/` (the YAML layer over YamlDotNet's
low-level parser; the reflection serialiser is never used, `YamlDotNetUsageTests`) and the two readers in
`TswapCore/Extract/`, with the rule that no parser, reader or decoder message ever leaves them (D5). No user-facing
docs: nothing here is visible yet. British spelling; `SpellingTests` and the doc-link tests pass.

## Existing tests

Two changes to existing tests are sanctioned, and no others:

- **An assertion:** `ReleasePackagingTests.Renovate_SecurityCriticalRule_NamesItsPackages_AndNeverAutomerges`'s
  expected list gains `'YamlDotNet',` (owner brief decision 3, 2026-12-04).
- **A test-data row:** `YamlDotNetUsageTests.Scan_AllowsTheParserUsings` (added by Task 1, a879303) changes its sample
  line `// YamlDotNet's Scanner never runs without the Parser` to `// YamlDotNet's bare Scanner runs only in
  ScanComments`, in Task 2's commit. Amendment 1 changed the rule the row described. The brief-writer rules forbid
  changing an existing test's assertion unless the brief names it; this is a data row, named here, and the controller
  relayed the owner's rule that a test's input may change when the brief changed the rules (2026-12-05). The commit
  message says so (MiMo a1r2 I-1, GLM a1r2 M-2). The row
  stays an allowed whole-line comment either way; only its wording follows the rule.

If any other existing test fails, stop and report.

## File ownership

| File | Change |
|---|---|
| `TswapCore/TswapCore.csproj`, `TswapCore/packages.lock.json`, `TswapCli/packages.lock.json`, `TswapTests/packages.lock.json` | YamlDotNet (Task 1) |
| `renovate.json5`, `TswapTests/ReleasePackagingTests.cs` | Task 1 |
| `TswapTests/Build/YamlDotNetUsageTests.cs` | new (Task 1); the comment row and `BareScanner_OnlyInYamlSource` (Task 2) |
| `TswapCore/Yaml/*` | new (Task 2) |
| `TswapCore/Extract/ScannedModel.cs`, `YamlScalarReader.cs`, `JsonScalarReader.cs` | new (Tasks 2, 3) |
| `TswapTests/Yaml/*`, `TswapTests/Extract/YamlScalarReaderTests.cs`, `JsonScalarReaderTests.cs`, `ReaderInvariantTests.cs`, `ReaderShapes.cs` | new |
| `AGENTS.md` | Task 5 |

## Out of scope

Everything T72b does: reading files and folders, detection, rule files, names, the command and the report. The marker
grammar and the fill (T73). XML.

## Amendment history

- r0 (2026-12-04): first draft, one brief for all of B1.
- r1 (2026-12-04, controller ruling): T72 owns the shared YAML layer: A1 (`withComments`), A2
  (`YamlTokenKind.Comment`), A3 (`MaxDepth`), and the rule that the scanner runs only under the Parser.
- r2 (2026-12-04, owner decisions): the root-owned exclusions file, and `exclude_paths` skips counted as not read
  (both now in T72b).
- r3 (2026-12-04; GLM r1, MiMo r1, and design 7344d45 with rulings R1-R3).
  - **Split** along the seam both reviewers proposed. This brief is the parsing layer that T73 and T72b consume
    (Tasks 1-3 of r2, plus the readers' invariant test). Detection, rule files, names, the command and the report move
    to T72b, built after this merges, so its review reads real reader code.
  - **Folded in here:**
    - parse failures return a `ReadFailure` (design: not read, exit 2) instead of throwing;
    - every YamlDotNet and reader call is caught where it is made (design; GLM M3, with the probed
      `ArgumentOutOfRangeException`);
    - positionless YamlDotNet errors (GLM M2);
    - empty scalars, and `TryFindScalar`'s start bound (GLM I5, MiMo F16);
    - structure rather than `IsKey`, with the `? a⏎? b` row (MiMo M16, answered with the probe);
    - the token rule for block spans, with the table as oracle (MiMo F15);
    - a shared `KeyPath` (GLM M17);
    - comments collected for T72b's comment scan (GLM C2);
    - `PairName` (GLM C1, MiMo F5);
    - the JSON evil-value error rows, and the control proving the raw message leaks (GLM I7);
    - rows for a YAML lone surrogate, a wrong surrogate pair, NUL, NEL, LS and PS (MiMo F3, F4; GLM M3, M22);
    - the using-only guard (GLM M1, MiMo F14);
    - Renovate here (GLM I1, MiMo F1);
    - the Debug publish's warning count (MiMo F13).
  - The local AOT E2E run is T72b's (GLM M12).
- r4 (2026-12-04, GLM r2 + MiMo r2; both reviewers worked from the brief text alone, their sessions couldn't read the
  repository). Probed again on YamlDotNet 18.1.0 and .NET SDK 11.0.100, in a scratch project outside the repository,
  since deleted.
  - **MiMo I1:** the YAML surrogate rows corrected. r2's `\u0041` had been turned into `A` when the file was written, so
    the row said `"\uD800A"`, which is positioned (line 1, column 5); `"\uD800\u0041"` and `"\uDC00\uDC00"` are the
    bare `ArgumentOutOfRangeException`; NUL is line 1, column 6.
  - **MiMo I2, GLM I2:** `ReadFailure_HoldsNoInputText` now has an admissible set, an exact expectation and a floor of
    15 cases per row, for both formats; the JSON literals carry a `#` so the position doesn't depend on the value.
  - **MiMo I3, GLM I1:** `internal-error` left the generated floors; a test seam covers it.
  - **MiMo I4:** admissible values per format stated (no corpus case holds a lone surrogate).
  - **Minors folded:** the comment `Text` per format (MiMo M1); position precedence (MiMo M2, GLM M2); key scalars'
    path and position, and complex keys (MiMo M3, GLM M3); positionless only when `Start` and `End` are both
    `Mark.Empty`, with the `"abc` and `}` rows (MiMo M4, GLM M5); checked `int` bounds (MiMo M5); a non-throwing
    column count (MiMo M6); the decoder is the caller's (MiMo M7); JSON property names (MiMo M8, GLM M4); whole-line
    comments exempt from the guard, and `.props`/`.targets` scanned (MiMo M9, GLM M10); duplicate flags on values only
    (MiMo M10); the model is public because TswapCore's internals are visible to TswapTests only (MiMo M11); zeroing is
    T72b's (MiMo M12); `TryFindScalar` through a dictionary, first match (MiMo M13, GLM M13); invalid UTF-8 in a JSON
    string (MiMo M14); `Open` and the other calls listed, and `GetString` maps any exception to undecodable (GLM M6);
    `isFinalBlock` (GLM M7); the start bound tested through a fake scanner (GLM M8); the YAML lone-surrogate rule (GLM
    M9); broken variants per format (GLM M11); no byte buffers by reflection (GLM M12); `Tag` form, empty `PairName`,
    one kind per `KeySegment`, `GetComment` failures, a progress bound (GLM M14); a reusable generator (GLM); the
    `Offset` for `YamlTokenSpan` (MiMo §2); D2's "whole input" wording (MiMo nit).
  - **Rejected:** GLM M1 (marks off by one). YamlDotNet's `Mark.Line` and `Mark.Column` are already 1-based (probed:
    index 4 reports column 5), so the body is right and doesn't add one.
- r5 (2026-12-05, GLM r3 + MiMo r3, both with the code; MiMo ready). Probed again on YamlDotNet 18.1.0 and .NET SDK
  11.0.100 in scratch projects outside the repository, since deleted. Base moved to 62b4565; no cited file changed.
  - **GLM I1:** the AOT proof now uses a temporary reached call and reverts it; the break-it-once line goes there.
  - **GLM I2:** JSON line and column counting is incremental and linear.
  - **MiMo F5:** `CommentHandling = Allow` stated as a deviation from the design, with its reason; the controller
    aligns the design.
  - **MiMo F7, GLM M9:** broken variants are placed on a new line at column 0 after the document, paired only with
    shapes they break, with recorded expectations.
  - **Minors folded:** `renovate.json5:117` (GLM M1, MiMo F2); the `GetString` message sentence (GLM M2, MiMo F1); the
    AGENTS.md paragraph (GLM M3, MiMo F3); `ScannedStyle` instead of YamlDotNet's type (GLM M4); the JSON comment span
    (GLM M5); `//` comments with U+2028/U+2029 (GLM M6); a value with `/` (GLM M7); the block rules (GLM M8); the `? a`
    position (GLM M10); source order (GLM M11); empty and odd inputs (GLM M12); break-it-once for the version guard,
    precedence and key paths (GLM M14); the wording of `}`, the progress bound, the dropped cancellation sentence and
    the 35 warnings (GLM M15, MiMo F10); `EvilValues.cs:73-137` (GLM M16, MiMo F4); the flow `PairName` row (GLM M17);
    a scanner overflow is `parse-error` (GLM M18); JSON booleans, null, floats, NUL, NEL, empty inputs (MiMo F6); floor
    denominators (MiMo F8); the guard forbids YamlDotNet in TswapCli and refuses a trailing-comment using (MiMo F9);
    no value in assertion output (MiMo F12); break-it-once for the reflection check, the 15-case floors and the
    1,000-move bound (MiMo F13).
  - **Rejected with evidence:** GLM M12's `{[a]: v}` is a parse error (it parses in 18.1.0: `a` in a complex flow
    key, `v` its value); GLM M15's "a bare `Scanner` loop ends on `pin: x: y`" (it yields `Error` tokens without
    limit: 100,000 moves, capped).
  - **For the controller:** the design's depth rule counts `NestingIncrease` (with `DocumentStart`), while T72 and T73
    count open collections (GLM M13); T73 cites 00dc98a and should cite this commit (GLM r3 §6, MiMo F11); the design's
    brief table should show T73 consuming T72 (MiMo F11); the design's `Skip` (MiMo F5).
- r6 (2026-12-05, GLM r4 + MiMo r4; checked against design f10f612, which now matches: `Allow`, `MaxDepth` 128,
  depth as open collections, T73 consuming T72).
  - **Round-5 note.** Two areas kept producing Important findings: the AOT proof (r3 I1, r4 I1/A) and the generated
    fault variants (r3 F7/M9, r4 G/M3). The proof is fixed in place and moved to Task 3, where the readers exist; the
    fault variants are **dropped** from the generator, since the tables already pin every failure per format.
  - **GLM I1, MiMo A:** the temporary call names only the two public readers.
  - **MiMo F:** the `\/` spelling is written by hand; no encoder writes it.
  - **MiMo B, GLM M1, M2:** the proof's revert is checked (`git diff --exit-code`, file list, the size back to step 1's),
    its evidence goes in Task 3's commit, and the publishes have pass conditions (IL3050 is the certain error).
  - **MiMo C:** a 100,000-member one-line JSON row pins the counter.
  - **MiMo D, GLM M5:** `ScannedStyle` mapped by name, `Any` and `ForcePlain` to `Plain`. (r6 corrects this record:
    the `key: &a` row doesn't pin the `Any` arm, since 18.1.0 reports `Plain` there; a direct mapping test does.)
  - **MiMo G, GLM M3:** resolved by dropping the fault variants (above).
  - **MiMo H:** moot, the design is aligned (f10f612).
  - **GLM M4:** the counter restarts at each line start.
  - **GLM M6:** JSON order, `JsonType` null for YAML, `Style`/`Tag`/`Anchor` null for JSON.
  - **GLM M7:** `---⏎`'s line and column pinned, not clamped.
  - **GLM M8:** the model's records print no value from `ToString()`.
- r7 (2026-12-05, GLM r5 + MiMo r5). Probed on .NET SDK 11.0.100 and YamlDotNet 18.1.0 in a scratch project outside
  the repository, since deleted.
  - **MiMo F1, GLM I1:** the 100,000-member row now says how the input is built and gives exact columns: the last
    value at column 1,288,989, the `tru#` variant's error at column 1,288,992 (the `#`, three past the literal's start),
    with the arithmetic. Break-it-once (d) names only multi-line rows; (e) counts bytes and fails the long rows.
  - **MiMo F2:** rejected with evidence. MiMo r4's findings are A, B, C, D, F, G and H (`t72-brief-r4-mimo.md`, its
    findings table); there is no E, so nothing is unaccounted for.
  - **MiMo F3:** as (d) above.
  - **MiMo F4, GLM M1:** the claim that 18.1.0 builds `key: &a`'s empty scalar with `Any` was false (probed: `Plain`
    for `key: &a`, `key: !t` and `key: &a !t`). Corrected in the model comment, the row and the r6 record; a direct
    mapping test now pins the `Any` and `ForcePlain` arms.
  - **MiMo F5, GLM M2:** a baseline publish before the call; size growth of at least 0.5 MB and an unchanged Debug
    warning set are pass conditions; the post-revert size must match exactly, else stop.
  - **MiMo F6:** escaped property names (`\u0070w`, `a\/b`) with a decoded duplicate.
  - **GLM M3:** the nulls are in a row and in R1.
  - **GLM M4:** `Model_ToString_PrintsNoValue` named, with its file and a break-it-once.
  - **GLM M5, MiMo §2:** failure rows after a comment (YAML and JSON, both lists empty) and under a BOM (both formats).
- **Post-implementation amendment 1 (2026-12-05, YamlDotNet comments).** Task 2's implementation found that YamlDotNet
  18.1.0's Parser with comments on throws `SemanticErrorException` on valid YAML whenever a comment follows a flow
  sequence (`args: ["--port", "80"]  # the port`, `q: [x]⏎# c⏎r: x`). D3's single comments-on parse and A1's claim were
  false. Changed in place:
  - D3: scalars only from the comments-off Parser; comments from a guarded bare-Scanner pass (`ScanComments`) that runs
    only after that parse succeeded, stops at the first `Error` token, has an `8 × length + 64` move bound, catches each
    call, and fails the whole read (`internal-error`) on any stop.
  - The rule "the scanner only ever runs under the Parser" is replaced by that guarded rule.
  - A1 corrected; `Open` loses `withComments`; `ScanComments` and `YamlComment` added; T73 and B7 use the same API.
  - New rows F1-F9 and the every-kind row (the implementer's probe, confirmed by the brief writer's); tests
    `CommentsOnAndOff_GiveTheSameScalars` (redefined), `ParserWithComments_StillFails`, `ScanComments_RecordsCommentTokens`,
    `CommentPass_NeverRunsOnAFailedParse`, `ScanComments_StopsAtTheFirstErrorToken`, `ScanComments_StopsAtTheBound`,
    `Read_FailsWholeWhenTheCommentPassFails`, with break-it-once (f), (g), (g2)-(g4); `CommentTokens_AreRecordedAsComment`
    dropped (comments are no longer tokens of the parse).
  - No workarounds register exists in TokenSwap; a code comment at `ScanComments` and the tripwire test stand in.
- **Amendment 1, review round 1 (2026-12-05, GLM a1 + MiMo a1; both: no Critical, the two-pass design fail-closed).**
  Probed on SDK 11.0.100 and YamlDotNet 18.1.0 in a scratch project outside the repository, since deleted.
  - **MiMo I1, GLM M-3:** `YamlComment` prints no `Text` from `ToString()`, covered by `Model_ToString_PrintsNoValue`, (q).
  - **MiMo I2, GLM I-1:** the exception stop is pinned (`ScanComments_ReturnsNullWhenTheScannerThrows`, `Read` driven
    through `CommentScannerForTests` with throwing, `Error` and endless fakes); the call sits inside `Read`'s outer catch
    (D3, D5); (g5)-(g7).
  - **GLM I-2:** comment completeness: probed rows for a leading comment, comments alone, between keys, nested, after a
    block scalar, in sequences, after `---`, `...` and `%YAML`, inside flow collections over lines, after an anchored
    scalar and a flow-mapping value, no final break, CRLF, a BOM and a tab; Task 4's R4; (g8), (g9). One of GLM's
    derived values was off: `q: [x,⏎  # c⏎  y] # d⏎`'s second comment is at 3:6, not 3:5 (probed).
  - **Minors:** the bug's three look-ahead sites in "Why", the code comment and a tripwire theory (GLM M-1, MiMo 7);
    (g4) re-pointed (GLM M-2, MiMo 2); D5's row and call list, and "after the first pass" (GLM M-4, MiMo 1, 4);
    `YamlTokenKind.Comment` reserved and unused (GLM M-5, MiMo 3); the AOT input holds a comment (GLM M-6); the table no
    longer split, F rows complete (GLM M-7, MiMo 5); the seam named, `CommentScannerForTests` (GLM M-8, MiMo 10); the
    T73/B7 note on `Offset` and `IsInline` (GLM M-9); the guard's sample row (GLM M-10, MiMo 9); only spaces are
    stripped, the bound in `long` (GLM M-11, MiMo 6); `BareScanner_OnlyInYamlSource` (GLM M-12); `Offsets` covers
    `YamlComment` with a BOM row (MiMo 8).
  - **Upstream:** the bug is filed as YamlDotNet/YamlDotNet#1171, cited in the code comment and the tripwire message.
  - **For the controller (GLM a1 §1, outside the amendment):** a same-line flow collection is scanned in one batch
    before its first token is returned, so the walker's depth check can't bound the Scanner's own work on such a line;
    this predates the amendment, and the comment pass repeats that cost once.
- **Amendment 1, review round 2 (2026-12-05, GLM a1r2 + MiMo a1r2; no Critical; all round-1 Importants resolved).**
  - **MiMo I-1, GLM M-2:** "Existing tests" names both sanctioned changes, the Renovate assertion and the
    `Scan_AllowsTheParserUsings` data row, with the owner's rule; Task 1 points there.
  - **GLM I-1, MiMo M-3:** `BareScanner_OnlyInYamlSource` specified: files, comment exemption, a whole-word `Scanner`
    rule that catches aliased, qualified and target-typed creation, rows, message, break-it-once (g10).
  - **GLM M-1 (probed):** a comments-on parse can drop a comment silently (`q: {x: &a v # c⏎}⏎`); in "Why", A1, a row,
    the tripwire and `CommentsOnAndOff`. (Now in #1171's second follow-up comment; see round 3.)
  - **MiMo M-1 (partly rejected):** #1171's follow-up comment names all three look-ahead sites (read with `gh issue
    view`), so citing it for them is right; the text now says the report covers the flow-sequence case and the comment
    the rest.
  - **Minors:** D5's generic row scoped to the parse pass (MiMo M-2); `ScanComments` wraps its whole body, so "never
    throws" holds for T73 and B7 (MiMo M-4, GLM M-5; round 3 made that one catch the only catch and re-targeted (g5)
    and (g6)); R4 exact and covering JSON, with break-it-once (MiMo M-5, GLM
    M-4); the consumer list drops `YamlTokenKind.Comment` (GLM M-3); `xunit.runner.json` already serialises collections
    (GLM M-6, checked); the `CommentsOnAndOff` test also fails on an upstream fix (GLM M-7); (g2)'s fake caps itself;
    the Offset rule stated once; the D3 parenthetical reworded.
- **Amendment 1, review round 3 (2026-12-05, GLM a1r3 + MiMo a1r3; both round-2 Importants resolved).**
  - **The shared Important (MiMo I-1, GLM I-1):** (g5) and (g6) couldn't fail once `ScanComments` had a whole-body
    catch. Controller ruling: `ScanComments` has **one** catch around its whole body and returns null on any exception;
    the per-call catch requirement is gone from D3 and D5. (g5) removes that catch; (g6) removes it and moves the call
    out of `Read`'s outer catch; (g6b) records that with only the catch removed, `Read` still gives `internal-error`.
  - **Minors:** #1171 now carries the silent drop in its second follow-up comment (MiMo M-1, GLM 2); the comments-on
    Parser's comments are a subset (GLM 1); the code comment and `Open`'s doc name the silent drop (GLM 3); the intro
    names both sanctioned test changes (MiMo M-3, GLM 4); the Task 1 note names the `//` row (MiMo M-2, GLM 5); (g10)
    moved to Task 2's list with a named target file, and the Yaml file names fixed (GLM 6, MiMo M-8); the bound fake's
    self-cap in its own bullet (GLM 7, MiMo M-8); the silent drop is its own tripwire fact and `CommentsOnAndOff`
    asserts it (GLM 8, MiMo M-7); enforcement stated as per file (GLM 9, MiMo M-4); a third throwing case for the
    seam delegate (GLM 10); "every direct way", the fail-closed forms and more rows (MiMo M-5, M-6, GLM nit); the
    owner's rule cited as relayed by the controller (GLM nit); the file-ownership row (MiMo M-8).
