# Brief T73: Marker metadata: the fill writes plain and single-quoted values exactly (#171)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.4. Brief B2 of the #171 design: `docs/design/2026-12-171-bootstrap-design.md` on branch
`design/171-spike` at **7344d45** (revised after its review round 1, controller rulings R1-R3). The sections are "The
marker vocabulary", "`plain-type`", "Refusal table", "Briefs" and "Tests". Base `origin/main` at 1d59eab; branch
`brief/t73`. Every code citation is at 1d59eab.

**Built after T72 merges.** T73 consumes B1's YAML layer (`TswapCore/Yaml/`, brief T72 on `brief/t72` at 00dc98a,
Task 2: `SpanRecordingScanner`, `YamlTokenSpan`, `YamlTokenKind.Comment`, `YamlSource.WithoutBom`/`Open(…,
withComments)`/`MaxDepth`) and T72's YamlDotNet reference and guard (`YamlDotNetUsageTests`). The brief-writer rules
say a dependent brief is built after its dependency merges. If `main` doesn't have T72's layer when you start, stop
and report; the controller merges, you don't.

Read AGENTS.md and CLAUDE.md first, then:
- the design sections above, and T72's brief (D3, D5, Tasks 1 and 2);
- `TswapCore/Apply.cs`: the regexes `:10`, `:14`, `:16`, `:17`, `:20`, `:23`; `ApplySecrets` `:33-34`;
  `ApplySecretsReporting` `:45-168`, its #311 refusal `:69-77`, unknown-marker refusal `:79-82`, the "not found" text
  `:95`, the "already populated" warning `:159-162`; `EscapeForDoubleQuotes` `:216-233`; `IsControlCharacter`
  `:205-206`;
- `TswapCore/ISecretLookup.cs` (`:10-37`; the default method `HasDiscardedValue` `:36`), `TswapCore/Models.cs`
  (`SecretsDb` `:267`, `Secret.Fields` `:236`), `TswapCore/VaultView.cs` (`Fields` `:107`),
  `TswapCore/Totp/CommandValues.cs:17`;
- `TswapCore/Check.cs` (`:8`, `:15`, `:24-53`, `:144`, `:152-183`), `TswapCli/Commands/CheckCommand.cs:13-129`,
  `TswapCli/CliJson.cs` (`:19`, `:59`);
- `TswapCli/Commands/RunCommand.cs` (`:222`, `ReadSource` `:507-526`), `TswapCli/Commands/ApplyCommand.cs:32-38`;
- `TswapCli/Commands/CreateCommand.cs` (`:11`, `:83-106`, `:129-143`, `:153-165`), `RotateCommand.cs:18-78`,
  `IngestCommand.cs:12-70`, `AddCommand.cs:20-58`, `ImportCommand.cs:110-133`, `RestoreCommand.cs:25-50`;
  `TswapCli/SecretRotation.cs:59-66`; `TswapCli/ValueCommandFields.cs` (`:59-111`, `:125-164`);
- `TswapCore/VaultWriter.cs` (`ReadCurrentValue` `:70-83`, `Fields` `:143-148`, `Restore` `:173-200`);
  `TswapCore/RecordVaultStore.cs:180` (`ValueDecrypted`, the decryption seam);
- `TswapCore/Fields/FieldRules.cs` (`:24-25`, `:83-100`, `Escape` `:173`), `TswapCore/Fields/FieldSet.cs:64`;
- `TswapCore/Validation.cs` (`Printable` `:63`, `MaxGeneratedLength` `:125`, `ValidateLength` `:181-187`);
  `TswapCli/ValueWarnings.cs`;
- tests: `EvilValues.cs:73`, `CreateCommandEntropyTests.cs`, `ApplyTests.cs`, `RunFileTokenTests.cs` (`:704-726`,
  `:1083`), `Totp/RunTotpTests.cs:401`, `FieldTokenRefusalTests.cs:136-155`, `WriteCommandDecryptionTests.cs:40-52`,
  `ReleasePackagingTests.cs:1922-1940`, `Docs/CommandReferenceTests.cs:45-56`;
- `renovate.json5:108-124`; `docs/commands.md` (the generated block `:520-802`, fields `:246-253`);
  `docs/security-model.md:421-448`.

**Rules.** One commit per task, test first, and a break-it-once check per key test: name in the commit message which
line you changed and which test failed. Run `./runtests.sh --unit` after each task and the full `./runtests.sh` at the
end. No hardware suites, `ykman`, `sudo`, real YubiKeys or `~/.config/tswap`. Commits end with
`Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Commit with explicit paths; no push, merge or rebase. Stop
and report when the brief can't be built as written.

**No existing test's assertion changes except the one owner-sanctioned change in "Existing tests".** If any other
fails, stop and report. No message and no custom test failure text contains a secret value or anything derived from
one (its length, prefix, hash, characters or resolved type). Tests use `TestTime.Fixed` or a fake `TimeProvider`,
never the real clock, and no sleeps.

**Test first, every task:** write the task's tests, run them and quote the failures in your report, then write the
code. A test that pins behaviour that already holds passes as soon as it is written; its break-it-once mutation is then
the evidence.

## What is wrong (evidence)

1. **The fill writes every value quoted, so a non-string value comes back a string.**
   - `Apply.ApplySecretsReporting` (`Apply.cs:45-168`) is the one fill path, behind both `apply` (`ApplyCommand.cs:38`)
     and `run … {{@file}}` (`RunCommand.cs:222`).
   - A `""` placeholder or no placeholder is filled double-quoted (`:117-139`, `:144-156`).
   - A `''` placeholder is filled single-quoted, but silently switches to double quotes when the value holds a control
     character (`:130-131`).
   - So `pin: ""  # tswap: pin` with `1234` becomes `pin: "1234"` (spike, section 1, "Types change"). Extract (B3)
     can't convert a plain or single-quoted value exactly until the marker says how to write it (#171 decision 4).
2. **A space-separated word would not fail closed.** `AnyMarkerRegex` (`Apply.cs:14`) ends a marker at white space,
   so 0.3.3 fills `# tswap: pin plain` double-quoted. A colon-joined word (`pin:plain`) is refused by 0.3.3
   (`Apply.cs:79-82`, `ValidMarkerTail` `:17`). The design's table ("Colon-joined words") and approval 1 fix the colon
   form.
3. **Text identity isn't type identity.** A plain `0123` reads as octal 83 in YAML 1.1 and as 123 in 1.2; `yes` is a
   boolean in 1.1 and a string in 1.2; `~` is null in both. A fill that reproduces text only can still change what the
   reading program gets (GLM r1 C2, MiMo r1 C1). Ruling R3: a `plain` fill checks the value's type under both schemas
   against the record field `plain-type`.
4. **`check` doesn't read suffixes.** `Check.MarkerRegex` (`Check.cs:8`) matches `pin` inside `pin:bogus`, so `check`
   reports OK for a marker that `apply` refuses.
5. **`rotate` and `create` can't keep a value plain-safe.** Both draw from one 76-character set that includes `#`, `:`,
   `&`, `*`, `!`, `%` and `@` (`CreateCommand.cs:11`).

## Owner decisions and rulings this brief builds on (2026-12-04)

1. **#171 decision 4, approval 1:** marker words are colon-joined (`pin:plain`, `pin:previous:plain`). `plain` writes
   unquoted only when the text re-parses as exactly one plain scalar with the same text; otherwise it refuses.
2. **#171 decision 3, approval:** the YAML parser (YamlDotNet, +0.9 MB per binary) is accepted.
3. **Ruling R3 (design "`plain-type`"):** the field `plain-type` (`<YAML 1.2 type>/<YAML 1.1 type>`) replaces the draft's
   `charset`. A `plain` fill also resolves the value under both schemas and refuses unless the types equal the
   secret's `plain-type`. A secret without one is refused. The design table sets the rule for each write path.
4. **Brief decision (owner, YamlDotNet in Renovate):** YamlDotNet joins Renovate's security-critical, never-automerged
   rule (it parses the files tswap fills with secrets). The resulting change to the expected list in
   `ReleasePackagingTests.Renovate_SecurityCriticalRule_NamesItsPackages_AndNeverAutomerges` is **owner-sanctioned**
   ("Existing tests").
5. **Brief decision 4 (owner, generation ranges):** the owner first ruled on `charset`; that field is **superseded by
   R3**. The owner-accepted generation ranges carry over to `plain-type`:
   - `int/int` is 1-15 digits, never a leading zero, default 15;
   - `str/str` is a letter-led ASCII alphanumeric value of 8-4096 characters, default 32;
   - `rotate` without a length refuses when the current value's length is out of range, and never prints that length.
     The owner accepts what this refusal shows: that the length is below or above the range (GLM r1 M19).
6. **Controller ruling (2026-12-04), JSON:** `json` is a B2 word, required on every JSON marker. T73 adds it to the
   grammar, the engine choice and the old-version proof. **B4 builds the JSON fill.** Until then the new engine refuses
   a worded JSON file loudly (D3).

## Design decisions

**D1. The marker grammar (parser-first).**

How the marker text is found:
- `AnyMarkerRegex` (`#\s*tswap\s*:\s*([a-zA-Z0-9_-]+(?::[^\s#]*)*)`, `Apply.cs:14`, unchanged) finds it.
- Its group 1 is the **tail**. The tail ends at white space (.NET `\s`: space, tab, line breaks, U+00A0, U+0085,
  U+2028, U+2029 and the other `Z*` characters) or at `#`.
- Every marker scan is **per line**: the content is split on `\n` with any `\r` before it ignored, as
  `Apply.cs:58-64` and `Check.ScanFile` do. So a match can never span a line break (MiMo r1 I6, GLM r1 M7).
- The #311 dotted check (`DottedMarkerRegex`, `:16`) still runs first on each line and keeps its messages.

`MarkerSyntax.Parse` reads the tail:
- Split the tail on `:` (ordinal). Part 0 is the name, `[a-zA-Z0-9_-]+`; the regex already guarantees that.
- Part 1 is the suffix when it is `previous`, `totp` or `discarded` (ordinal, lower case).
- Every later part is a **word** from the closed allow-list `MarkerSyntax.Words`: `json`, `plain`, `single`, in that
  order (the design's table). Words may come in any order; `Format` writes them in allow-list order.
- Refusals are decided **left to right**, and the first failing part gives the reason:
  - an empty part;
  - a suffix after a word, or a second suffix;
  - a part that is neither a suffix nor a word;
  - a repeated word.
- Then, over the whole tail, the conflicts: `plain` with `single`, and `json` with `single`.
- The grammar leaves room for B5a and B5b: they add their words to `Words` and their conflicts to the table.
  **No other code path names a word.**

| Tail | Result |
|---|---|
| `pin`, `pin:previous`, `pin:totp`, `pin:discarded` | wordless (today's fill, unchanged) |
| `pin:plain`, `pin:single`, `pin:previous:plain`, `pin:totp:plain`, `pin:discarded:single`, `pin:json`, `pin:json:plain`, `pin:plain:json` | worded |
| `pin:`, `pin::plain`, `pin:plain:`, `pin:previous:` | refused, empty part |
| `pin:plain:previous`, `t:previous:totp`, `pin:totp:discarded`, `pin:plain:single:previous` (the suffix comes first, left to right) | refused, suffix out of place |
| `pin:Plain`, `pin:PLAIN`, `pin:JSON`, `pin:Previous`, `pin:literal`, `pin:node`, `pin:indent2`, `pin:bogus`, `pin:plain.x`, `pin:pIain`, `pin:plain,`, `pin:plain​`, `pin:1` | refused, unknown part |
| `pin:plain:plain` | refused, repeated word |
| `pin:plain:single`, `pin:single:plain`, `pin:json:single` | refused, conflicting words |
| `pin plain`, `pin :plain`, `pin : plain`, `pin：plain` | tail `pin`, wordless, plus the space-form warning (D2) |
| `pin:plain#note`, `pin:plain see docs` | worded; the rest of the line is a note and is ignored |

What else the marker text can hold:
- A second marker on a line is a second match and is judged on its own, as today. The new engine refuses it (D4.3).
- Text after the tail is a note and is ignored, except for the D2 warning.
- A line break can't occur inside a marker.
- The prefix keeps today's rules (`#\s*tswap\s*:\s*`, case-sensitive). `# TSWAP: x` and `# tswap: :plain` stay
  invisible to every engine, as today (out of scope).

**D2. Refusal and warning texts.** The refusal for a malformed tail keeps today's text as its first sentence and adds
one reason sentence. The tests that assert today's text use `Contains`, so they don't change: `RunTotpTests.cs:401`,
`RunFileTokenTests.cs:709` and `:1083`.

```
Unknown marker '# tswap: {Printable(tail)}' (line {N}): the suffixes are ':previous', ':totp' and ':discarded'. {reason}
```

| Reason | Text |
|---|---|
| empty part | `Every ':' must be followed by a suffix or a word.` |
| suffix out of place | `One suffix at most, right after the name.` |
| unknown part | `After the name and suffix come marker words, lower case and joined with ':': {Words joined as 'json', 'plain' and 'single'} (# tswap: NAME:plain, # tswap: NAME:previous:single).` |
| repeated word | `Each word may appear once.` |
| conflicting words | `'{a}' and '{b}' can't be combined.` (the first conflicting pair in table order) |

**The space-form warning** (my call). It is a warning, not a refusal, because free text after a marker is legal today
and a refusal would break files that work now. The warning fires in both engines when everything below holds:
- the tail is followed by white space (`\s`);
- then, optionally, a colon, `:` or `：` (U+FF1A), and optional white space;
- then a word equal, ignoring case, to one of `MarkerSyntax.Words`;
- and that word ends at white space, `#`, `:` or the end of the line.

The warning goes to `warnings`:

```
Warning: line {N}: '# tswap: {tail}' is followed by '{word as written, Printable}', which isn't read: marker words are joined to the marker with ':' (# tswap: {tail}:{word lower-cased}).
```

The fill goes on, and the word is not applied. Only allow-list words are named, so the suggestion is always a spelling
this version reads (GLM r1 M8; MiMo r1 I3 for `:word`).

**D3. Which engine fills a file.** `Apply.ApplySecrets` and `ApplySecretsReporting` gain a last optional parameter,
`string? fileName = null`:
- `apply` passes its path (`ApplyCommand.cs:38`) and `run` passes `source` (`RunCommand.cs:222`);
- null means YAML;
- tests and `CommandValues` callers that pass nothing keep compiling.

`MarkerSyntax.UsesWords(content)` is true when any line has an `AnyMarkerRegex` match whose tail `Parse` accepts with
at least one word. Then:

- **false:** today's line engine runs, unchanged except for three things:
  - `ValidMarkerTail.IsMatch` (`:80`) becomes "`MarkerSyntax.Parse` accepts it with no words", which is identical on
    every tail it accepted or refused before;
  - its refusal is D2's text;
  - it gives D2's warning.

  An accepted worded tail can't reach this engine once the dispatch exists. Between Tasks 2 and 4 it is refused with
  the reason `Marker words aren't filled by this engine.` (GLM r1 M9). CRLF is still turned into LF (`:58`).
- **true, and `fileName`'s extension is `.json` or `.jsonc` (ignoring case):** grammar and conflicts are checked first,
  for every marker line. Then the whole file is refused:
  `'{Printable(file name)}': this version of tswap doesn't fill JSON markers yet (marker words in a JSON file); nothing was filled.`
  B4 replaces this refusal with the JSON fill.
- **true, otherwise:** the YAML engine (D4) fills the whole file, wordless markers included. A `json` word in it is
  refused: `Line {N}: '# tswap: {tail}': ':json' marks a JSON file's marker; this file is read as YAML. Nothing was filled.`

So every file that fills today, and every file that fails today, is decided as before. No file holds a worded marker
yet, and Helm templates, JSON5, JSON and `.env` files without words keep working.

**D4. The YAML engine.** Input is the file's decoded text (`File.ReadAllText`, which drops a UTF-8 BOM; a BOM still in
the string is handled by `YamlSource.WithoutBom` and kept in the output).

"Byte for byte" below means the decoded text. `run` writes its copy as UTF-8 without a BOM, as today (GLM r1 M17).
Nothing is filled, warned or reported unless every step passes. A refusal is a `TswapException`, except today's "not
found" text, which keeps its type (`Apply.cs:95`; GLM r1 M10). Every `{tail}` and file name in a message goes through
`Validation.Printable` (GLM r1 M6).

0. **Size.** More than 4 MiB of text (4 × 1,048,576 characters):
   `The file is larger than 4 MiB, too large for marker words; nothing was filled.` This is T72's cap (GLM r1 M18).
1. **Read** with `MarkerYaml.Read` (D5).
   - Not valid YAML:
     `Line {L}, column {C}: the file isn't valid YAML, so its marker words can't be filled; nothing was filled.`
     L and C come from the `YamlException`'s `Start`. The parser's message is never shown, and the exception is never
     kept as `inner`.
   - Deeper than `YamlSource.MaxDepth`:
     `Line {L}, column {C}: the file nests deeper than 64 levels; nothing was filled.`
   - `key: ""# tswap: x:plain` (no space before `#`) is not valid YAML, so it is refused here, where today's engine
     inserts the space.
2. **Markers are comments.** A marker comment is a `Comment` event that meets all of these:
   - it is inline;
   - its source text (`text[Start..End)`) matches `^#\s*tswap\s*:\s*`;
   - its line's first `AnyMarkerRegex` match starts at the comment's start.

   For each marker comment, run the dotted check (`Apply.cs:69-77` text), then `MarkerSyntax.Parse` (D2's refusal).
3. **Safety net, shape-independent.**
   - Every `AnyMarkerRegex` and `DottedMarkerRegex` match, on every line, must start exactly at a marker comment's start.
   - Each marker comment must hold exactly one match.
   - Otherwise:
     `Line {N}: '# tswap:' text that isn't a marker comment after a value (inside a value, a second marker in one comment, or a comment on its own line); nothing was filled.`

   This covers marker-shaped text in quoted or block values, in comments after prose and on comment-only lines,
   whatever the layout.
4. **Target** (the design's default position: today's `EmptyValueRegex` form, `Apply.cs:20`).
   - The scalar event right before the marker comment event must be:
     - a mapping **value**, not a key;
     - style `DoubleQuoted` or `SingleQuoted`, value `""`, with no anchor and no tag;
     - inside a mapping whose `MappingStart` style is `Block`.
   - The text on its line before its token must end in `:` followed only by spaces or tabs. That covers `key: ""`,
     `- key: ""` and `? k⏎: ""` (GLM r1 I2: the design converts `? k⏎: v` in B3).
   - No line break may lie between the token's end and the comment's start (GLM r1 M5).
   - Otherwise:
     `Line {N}: '# tswap: {tail}' must follow an empty quoted value after 'key:' on its line (key: ""  # tswap: {tail}); nothing was filled.`
   - This refuses, by design:
     - an unquoted placeholder (`key:  # …`; probe: its empty scalar has no token);
     - a non-empty value (today: "already populated", skipped with a warning, `:159-162`; MiMo r1 M3);
     - a sequence entry, an anchor or tag, a value on its own line, a flow collection (B5b);
     - a `KEY=""` line. In YAML that is one plain scalar `KEY=""`, so `""` is no token, and `.env` files keep words out
       (GLM r1 I2).
5. **Values.** In file order, resolve each marker's secret exactly as today (`:84-103`: the "not found", unreadable and
   "no previous value" texts; `ResolveToken`). Then form its text:
   - **No word:** as today for that placeholder (design: wordless markers keep their quote character).
     - `""` gives `"` + `EscapeForDoubleQuotes(value)` + `"`.
     - `''` gives single quotes with `''` escaping, or double quotes when `HasControlCharacter(value)` (`:130-132`).
   - **`plain`:** in this order:
     1. the secret's `plain-type` field (`ISecretLookup.FieldValue(name, "plain-type")`, D9) must exist, or:
        `Line {N}: '# tswap: {tail}': '{name}' has no plain-type field, so its value can't be written unquoted; nothing was filled. Set it with 'tswap field set {name} plain-type=…' (docs/commands.md, "Marker words").`
     2. it must be a valid `plain-type` (D9), or the same text with "has a plain-type field tswap can't read";
     3. then `YamlTypes.FitsPlain(value, plainType)` (D6, D9) must hold;
     4. the written text is the value itself.
   - **`single`:** `MarkerFill.SingleSafe(value)` (D6) must hold. The text is `'` + `value.Replace("'", "''")` + `'`.
     Never double quotes.
   - **Every form refuses** a value with a lone surrogate or U+FEFF: the copy is written as UTF-8, which can't carry
     them exactly. This applies only in this engine.
   - The `plain` and `single` refusals use one text each, whatever the reason, so nothing about the value is said:
     - `Line {N}: '# tswap: {tail}': the value of '{token}' can't be written exactly as a plain YAML scalar of its plain-type ({plain-type}) in both YAML 1.2 and 1.1, so nothing was filled. Drop ':plain' to fill it quoted ('single' always reads as a string), or store a value of that type.`
     - `Line {N}: '# tswap: {tail}': the value of '{token}' can't be written exactly as a single-quoted YAML scalar (no line breaks, tabs or control characters), so nothing was filled. Drop ':single' to fill it double-quoted.`
6. **Write** each text over its placeholder's token span, last span first. Everything else is kept, line endings
   included: this engine does **not** turn CRLF into LF.
7. **Verify (D7).** On failure, the refusal names the first marker in file order whose fill alone fails:
   - the `plain` or `single` text above for a worded marker;
   - otherwise `Line {N}: filling '# tswap: {tail}' changed the file's structure; nothing was filled.`
8. **Only then**, in file order:
   - the space-form warnings;
   - the burned warnings, with today's text (`:133-134`);
   - the report rows for `run`'s redaction: `(token, value, written)`, as today's `Report` (`:50-57`). `written` is the
     text without its outer quotes: for `plain` the value, for `single` the `''`-escaped text, for double quotes the
     escaped text.

**D5. The YAML layer is T72's; T73 consumes it.** T73 defines nothing in `TswapCore/Yaml/`. It adds one internal helper,
`TswapCore/Markers/MarkerYaml.cs`:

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

T72's `CommentsOnAndOff_GiveTheSameScalars` proves that comments-on parsing keeps every scalar event and span, so this
engine doesn't parse twice. My round-1 runtime double read is dropped (GLM r1, over-specification).

My probe (YamlDotNet 18.1.0, 2026-12-04, Parser over a recording scanner with comments on):
- `pin: ""  # tswap: pin:plain` gives the scalar `[5,7)` DoubleQuoted, then an inline `Comment` event `[9,27)`.
- `pin: ""# tswap: pin:plain` is a parser error at 1:8.
- `pin:  # tswap: x` gives the comment **before** an empty plain scalar `[4,4)`.
- `- ""  # tswap: x` gives a scalar in a `SequenceStart`.
- `a: ""  # tswap: a:plain # tswap: b` is **one** comment.
- Written plain:
  - `a #b` re-parses as `a` plus a comment;
  - `x: y`, `- x`, `%x`, `@x` and `` `x `` are parse errors;
  - `x\u0085y` and `x y` are line breaks (a parse error at 2:1);
  - `?x`, `:x`, `-x`, `a,b[c]{d}` and `a\tb` re-parse as one plain scalar with the same text.

**D6. Plain-safe and single-safe** (parser-first). The rules come from YAML 1.2.2's `ns-plain-first`,
`ns-plain-safe(c)`, `nb-ns-plain-in-line` and `c-printable`, from YAML 1.1's line breaks, and from the design's
"`plain-type` (B2)" refusal row. Both are pre-filters: D7's re-parse decides. A value both pass can still be refused,
never the other way round.

`MarkerFill.PlainSafe(v)` covers block context only (B2 fills only block-mapping values):
- **P1** not empty;
- **P2** no character with `Apply.IsControlCharacter` (C0 including tab, CR and LF, DEL, C1 including U+0085, U+2028,
  U+2029, U+FFFE, U+FFFF), no U+FEFF, no lone surrogate (`UnicodeText.FindLoneSurrogate`);
- **P3** neither the first nor the last character is white space (`char.IsWhiteSpace`): YAML trims spaces, and a
  parser that counts U+00A0 as space would differ;
- **P4** the first character is none of the YAML 1.2 `c-indicator`s: `- ? : , [ ] { } # & * ! | > ' " % @` and
  backtick. The spec allows `-x`, `?x` and `:x` (the probe shows they re-parse), but the design's refusal row names a
  leading `-` and `?`, and refusing all three is the fail-closed choice. This replaces round 1's wrong parenthetical
  (MiMo r1 M1, M5; GLM r1 M2). A value like `-abc` is filled single-quoted instead.
- **P5** it contains neither `": "` nor `" #"`, and doesn't end with `:`.

Flow indicators inside a value (`a,b[c]`) are allowed: they are plain-safe in block context in YAML 1.1 and 1.2.

`MarkerFill.SingleSafe(v)` is P2 alone; an empty value is allowed (`''`). Tab is refused although YAML 1.2 allows it
inside quotes, as today's engine treats it (`:130-131`).

**D7. Verification (shape-independent).** Read the filled text with `MarkerYaml.Read`. It must parse. Then, against
the original's nodes (MiMo r1 I5, GLM r1 M16):

- **(a) Same events.** The same count and, pairwise, the same event type.
- **(b) Scalars:**
  - the same `IsKey`, anchor, tag and start line;
  - every scalar that wasn't a target has the same value and style;
  - each target has the stored value (ordinal) and the written style (`Plain`, `SingleQuoted` or `DoubleQuoted`);
  - for `plain`, the target's source text `filled[Start..End)` equals the value.
- **(c) Collections and aliases:** `MappingStart` and `SequenceStart` have the same style, anchor and tag;
  `AnchorAlias` has the same name.
- **(d) Comments:** the same text, `IsInline` and line.
- **(e) The untouched text.** Put the placeholder text back over each written span: the result equals the original
  (ordinal). This also catches a line-ending change inside an untouched multi-line scalar, which a value comparison
  can't see (YamlDotNet folds CRLF).

`MarkerFill.Verify(original, filled, targets)` is `internal` so tests can hand it a filled text the pre-filters would
never produce.

**D8. `check` learns the vocabulary.**
- `Check.ScanFile` reads each line's `DottedMarkerRegex` and `AnyMarkerRegex` matches. A dotted match replaces the
  any-match at the same index.
- `MarkerRef` becomes
  `MarkerRef(FilePath, LineNumber, SecretName, UnderSecretData = false, string Tail = "", IReadOnlyList<string>? Words = null, string? Problem = null)`.
  - For a dotted match, or a tail `Parse` refuses: `Problem` is D2's reason sentence (`Fields aren't substituted.` for a
    dotted one), `Tail` is the tail as written, and `SecretName` is the name part.
  - For an accepted tail: `SecretName` is the name plus suffix (as today), `Words` is set when there are any, and
    `Tail` is the tail.
- New status `SecretStatus.BadMarker`, decided before any vault lookup. It counts with the missing ones (exit 1).
- Text: every status line prints `Printable(Tail)` where it printed the name (all four lines, `CheckCommand.cs:66-78`).
  For every wordless marker the tail equals `SecretName`, so today's lines are unchanged. A bad marker prints
  `  ✗ {Printable(Tail)} (line {N}) — BAD MARKER: {Problem}`.
- JSON (MiMo r1 M2, GLM r1 M4): `CheckEntry` gains `string? Words = null` (the words joined with `:`) and
  `string? Problem = null`. The context omits nulls (`CliJson.cs:59`), so wordless JSON is byte-identical.
  - A bad marker is `Name` = `Printable(Tail)`, `Status` = `"bad-marker"`, with `Problem` set and `Words` omitted.
  - A worded marker is `Name` = name plus suffix, with `Words` set.
- `check` decrypts nothing and doesn't test `plain-type` (out of scope).

**D9. `plain-type` (ruling R3).** It is a well-known field, stored as fields are (visible metadata, #311). Its value is
`<YAML 1.2 type>/<YAML 1.1 type>`:
- the 1.2 type is one of `str`, `int`, `float`, `bool`, `null`;
- the 1.1 type is one of `str`, `int`, `float`, `bool`, `null`, `timestamp`.

- **Validation.** `FieldRules.Validate` refuses anything else:
  `Refused field 'plain-type': {shown} is not a plain-type (use <1.2 type>/<1.1 type>, such as int/int or str/str; types: str, int, float, bool, null, and timestamp in YAML 1.1 only).`
  The format is checked by parsing it (`YamlTypes.TryParsePlainType`).
- **Lookup.** `ISecretLookup` gains the default method `string? FieldValue(string name, string field) => null` (as
  `HasDiscardedValue`, `:36`). Three implementations override it:
  - `SecretsDb` from `Secret.Fields`;
  - `VaultView` from `Fields(name)?.Get(field)`, live entries only, metadata only;
  - `CommandValues`, by delegating to its inner lookup.

  Test fakes keep the default, so none of them changes (GLM r1 C1).
- **Resolvers** (`TswapCore/Markers/YamlTypes.cs`, public; copied from the spec texts, not from examples). Each
  pattern matches the whole value. A value that matches none is `str`.
  - **YAML 1.2.2, section 10.3.2 (core schema)**, in this order:
    - null: `null|Null|NULL|~` (and empty);
    - bool: `true|True|TRUE|false|False|FALSE`;
    - int: `[-+]?[0-9]+`, `0o[0-7]+`, `0x[0-9a-fA-F]+`;
    - float: `[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?`, `[-+]?(\.inf|\.Inf|\.INF)`, `\.nan|\.NaN|\.NAN`.
  - **YAML 1.1, yaml.org/type** (`null`, `bool`, `int`, `float`, `timestamp`, `merge`, `value` pages):
    - null: `~|null|Null|NULL` (and empty);
    - bool:
      `y|Y|yes|Yes|YES|n|N|no|No|NO|true|True|TRUE|false|False|FALSE|on|On|ON|off|Off|OFF`;
    - int:
      `[-+]?0b[0-1_]+`, `[-+]?0[0-7_]+`, `[-+]?(0|[1-9][0-9_]*)`, `[-+]?0x[0-9a-fA-F_]+`,
      `[-+]?[1-9][0-9_]*(:[0-5]?[0-9])+`;
    - float:
      `[-+]?([0-9][0-9_]*)?\.[0-9.]*([eE][-+][0-9]+)?`, `[-+]?[0-9][0-9_]*(:[0-5]?[0-9])+\.[0-9_]*`,
      `[-+]?\.(inf|Inf|INF)`, `\.(nan|NaN|NAN)`;
    - timestamp:
      `[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]` and
      `[0-9][0-9][0-9][0-9]-[0-9][0-9]?-[0-9][0-9]?([Tt]|[ \t]+)[0-9][0-9]?:[0-9][0-9]:[0-9][0-9](\.[0-9]*)?(([ \t]*)Z|[-+][0-9][0-9]?(:[0-9][0-9])?)?`;
    - `merge`: `<<`; `value`: `=`.

    `merge` and `value` aren't `plain-type` types, so such a value can never be written `plain`. This disagrees with
    MiMo r1's "`<<`, `=` fine": in the type repository they are implicit 1.1 tags.
  - **Check the patterns against the pages.** If a pattern above differs from the page, the page wins; say so in the
    report.
- **`YamlTypes.FitsPlain(value, plainType)`** is true when all of these hold:
  - `PlainSafe(value)`;
  - the 1.2 type and the 1.1 type of `value` equal the two halves of `plainType`;
  - **when both types are `int`, the two integer values are equal**, and when both are `float`, the two numbers are
    equal (my call, fail-closed, GLM r1 C2). Without this, `017` (`int/int`) would be 15 in 1.1 and 17 in 1.2.
    Integers are compared as `BigInteger`:
    - 1.2: decimal, `0o`, `0x`;
    - 1.1: `_` removed, then `0b`, leading-`0` octal, `0x`, base 60, decimal.

    Floats are compared as `double` after removing `_` (1.1) and resolving base 60, `.inf` and `.nan` (NaN equals NaN).
    A form that can't be evaluated (`1.2.3` is a 1.1 float) refuses.

  So `1234` fits `int/int`; `0123` and `017` fit nothing; `0o17` is `int/str`; `yes` is `str/bool`; `1e5` is
  `float/str`; `2001-12-14` is `str/timestamp`.
- **Write paths** (the design's table):

| Path | Rule |
|---|---|
| `rotate` | The `plain-type` is this call's edit when there is one (a value, or an unset, which means none), else the stored live field. `int/int`: digits, the first from `123456789` and the rest from `0123456789`, length 1-15. `str/str`: the first character from the 52 ASCII letters and the rest from the 62 letters and digits, length 8-4096 (`Validation.MaxGeneratedLength`, made `internal`; MiMo r1 M7). An explicit length outside the range: `Invalid length {n} for plain-type {pt}: such a value is {min} to {max} characters long.` Without a length, the current value's length, in Unicode scalars, counted from `ReadCurrentValue`'s bytes without making a string; those bytes are read **once**, for this and the TOTP check (`RefuseTotpSeed`, `:62-78`), then zeroed. Unreadable, or out of range: `Give a length: the current value of '{name}' can't set it for plain-type {pt} ({min} to {max} characters).` Any other valid type: `'{name}' is a {pt} value written unquoted; tswap can't generate one. Store a new value with 'tswap ingest --rotate {name}'.` A stored value that isn't a valid `plain-type`: `'{name}' has the field plain-type '{FieldRules.Escape(v)}', which tswap can't read; fix it with 'tswap field set {name} plain-type=…' or remove it with 'tswap field unset {name} plain-type'.` (GLM r1 I4.) The report never prints a length the current value set: the detail is `new random value of plain-type {pt}, as long as the old one`. With an explicit length it is `new {length}-char random value of plain-type {pt}`. Without `plain-type` the detail is today's `new {length}-char random value`. |
| `create … --field plain-type=…` (or `--fields`) | Generates as `rotate` does. With no length, 15 for `int/int` and 32 for `str/str`. An explicit length is checked as above. Other types: `'{name}': tswap can generate only plain-type int/int or str/str.` The output line stays `✓ Secret 'NAME' created ({length} chars)`: that is the length the user asked for or the default, not one taken from a value. |
| `ingest --rotate`, `add`, `import`, `restore` | Stored anyway. When the effective `plain-type` is set and valid and `!FitsPlain(value, pt)`, stderr gets, after the commit: `Warning: the value of '{name}' doesn't read as its plain-type ({pt}) in both YAML 1.2 and 1.1, so a ':plain' marker will refuse to fill it.` The effective type is: for `ingest --rotate` and `add`, the call's edit, else the stored field; for `import`, the imported record's fields; for `restore`, the stored field. `restore` checks the bytes `VaultWriter.Restore` already decrypts: `Restore(string name, Action<ReadOnlySpan<byte>>? inspect = null)` calls `inspect` before staging, and `RestoreCommand` passes it only when the secret has a valid `plain-type`. No second decryption. |
| `ingest` (new), `field set plain-type=…`, merges | Grammar only (validation); the fill does the rest. |

  - With no `plain-type`, `rotate` and `create` are unchanged. A `:plain` marker naming such a secret is refused by
    the fill (D4.5), loudly. That is how R3 answers MiMo r1 I4: rotation can no longer silently make a value the fill
    must refuse.
  - **Upgrade path** (GLM r1 I4, documented in Task 7):
    - a tswap older than T73 ignores `plain-type`, so its `rotate` generates from the 76-character set, and the next
      `:plain` fill refuses;
    - an older tswap refuses every worded marker (Task 2's proof).

**D10. Nothing about a value leaves the process.** Every message above names lines, markers, tokens, fields and
`plain-type` values only. The field's value is a visible field and is the design's second deliberate disclosure. A
value's own resolved type is never printed. Values are .NET strings in this engine, as in today's, and can't be zeroed.
Byte arrays tswap owns are zeroed.

## Task 1: Renovate, and `MarkerYaml` on T72's layer

Code:
- **Renovate (owner decision 4).** In the last `packageRules` entry of `renovate.json5` (the security-critical rule,
  `:108-124`):
  - append `'YamlDotNet',` after `'Otp.NET',` in `matchPackageNames` (`:111-118`);
  - add "YamlDotNet (parses the files tswap fills with secrets)" to its `description` (`:109`), before "Never
    automerged";
  - the rule stays last.

  Test first: change the expected list in
  `ReleasePackagingTests.Renovate_SecurityCriticalRule_NamesItsPackages_AndNeverAutomerges` (`:1936-1937`) to end
  `"'Otp.NET',", "'YamlDotNet',"`. Run it and quote the failure, then edit `renovate.json5`. Update the test's summary
  (`:1923-1924`) to name YamlDotNet. The commit message says this is the owner-sanctioned assertion change.
- `TswapCore/Markers/MarkerYaml.cs` (D5).

Tests (`TswapTests/Markers/MarkerYamlTests.cs`):

| Input | Expected |
|---|---|
| `pin: ""  # tswap: pin:plain\n` | nodes: key scalar `[0,3)`, value scalar `[5,7)` DoubleQuoted `""`, inline comment `[9,27)`, all line 1 |
| the same with `\r\n`, then `x: y\r\n` | the same first spans; `x` at `[29,30)`, line 2 (GLM r1 I3) |
| `base: &x s3cr3t\n` | the value node's span is `[9,15)` (the token, not `&x`) |
| `﻿pin: ""  # tswap: pin\n` | every span shifted by one |
| `pin: ""# tswap: x\n` | D4.1's not-valid text, line 1, column 8; `InnerException` is null |
| 64 nested `[` closed by 64 `]` / 65 nested | read / D4.1's depth text, line 1, column 65 (as T72's row) |
| an invalid document with an evil value at the error position (each `EvilValues.Cases` value of 8 or more characters) | the message holds none of `Redaction.Variants(value)` (GLM r1 I3) |

Break-it-once:
- use the event span instead of `TryFindScalar`: the `&x` row fails;
- drop the depth counter: the 65 row fails;
- keep the `YamlException` as `inner`: the null-inner assertion fails;
- forget the BOM offset: the BOM row fails;
- renovate: remove the new line again and the sanctioned test fails.

## Task 2: the marker grammar, its refusals, the warning, and 0.3.3's refusal of every word

Code:
- `TswapCore/Markers/MarkerSyntax.cs`, public:
  - `Words`, `Suffixes`;
  - `sealed record ParsedMarker(string Name, string? Suffix, IReadOnlyList<string> Words)`, whose `Token` is the name
    plus the suffix;
  - `Parse(string tail, out string? problem)`, `Refusal(string tail, int line, string problem)`;
  - `Format(string name, string? suffix, IEnumerable<string> words)`;
  - `UsesWords(string content)`, `SpaceFormWord(string restOfLine)`.
- In `Apply.cs`: `:79-82` goes through it, with D3's interim reason, and the line engine gives D2's warning.

Tests:
- **`MarkerSyntaxTests`:**
  - every row of D1's table maps to its result, and each refusal to D2's exact message (theory data, values written as
    `\uXXXX` escapes; GLM r1 I3);
  - `Format` round-trips through `Parse` for every suffix and every allowed word set.
- **Line-engine rows:**
  - `pin: ""  # tswap: pin:plain:plain` gives
    `Unknown marker '# tswap: pin:plain:plain' (line 1): the suffixes are ':previous', ':totp' and ':discarded'. Each word may appear once.`
  - `pin: ""  # tswap: pin plain` and `pin: ""  # tswap: pin :plain` are filled exactly as without the word, with D2's
    warning on the warnings writer;
  - `pin: ""  # tswap: pin  single sign-on` warns (`single` then a space);
  - `pin: ""  # tswap: pin  singles` and `pin: ""  # tswap: pin  keep` don't (`keep` isn't a word in this version);
  - `"x": "a"⏎# tswap:⏎` (marker text split over lines) is not a marker on any line, so the file is unchanged with no
    error.
- **`Legacy033MarkerTests`** (the old-version proof).
  - `TswapTests/Markers/Legacy033Markers.cs` holds a **frozen copy**, verbatim as at 1d59eab, of `Apply.cs:10`, `:14`,
    `:16`, `:17`, `:20`, `:23` and `Check.cs:8`, with a comment that they must never be updated.
  - It also holds `Decide(line)`, mirroring `Apply.cs:61-84` and `:113-162`:
    - `NoMarker` when `MarkerRegex` doesn't match;
    - `Refused` when there is a dotted match, or any `AnyMarkerRegex` tail fails `ValidMarkerTail`;
    - otherwise `Fills(name)` when `EmptyValueRegex` or `UnquotedRegex` match the text before the marker, else
      `SkipsPopulated`.
  - Every combination `MarkerSyntax.Format` can write from `Words` is generated from the allow-list, so B5's words join
    automatically: each allowed word set with every suffix. Put each in these lines, and `Decide` must give `Refused`
    for every one:
    - `k: ""  # tswap: {m}`, `k: ''  # tswap: {m}`, `k: ""  #tswap:{m}`, `k: ""  # tswap : {m}`;
    - the JSON forms `"k": "# tswap: {m}"` and `"k": "# tswap: {m}",`.
  - Anchors: `Decide` fills `db-pw` on `k: ""  # tswap: db-pw` and refuses `db-pw:bogus`.
  - Two facts record known gaps:
    - the frozen check regex reads `pin` from `# tswap: pin:plain` (an old `check` says OK, and fills nothing);
    - a wordless JSON marker `"k": "# tswap: db-pw"` is `SkipsPopulated`. That is why `json` is required.

Break-it-once:
- let `Parse` accept a repeated word: the `pin:plain:plain` row fails;
- drop the optional colon from `SpaceFormWord`: the `pin :plain` warning row fails;
- in the frozen copy, make `ValidMarkerTail` accept `(?::[a-z]+)*`: the legacy test fails (it can fail);
- scan the whole text in `UsesWords`: the split-marker row fails.

## Task 3: `YamlTypes` and the `plain-type` field rule

Code: `TswapCore/Markers/YamlTypes.cs` (D9: `Resolve12`, `Resolve11`, `PlainTypeOf`, `FitsPlain`, `TryParsePlainType`),
`FieldRules.Validate`'s `plain-type` case, `ISecretLookup.FieldValue` and its three overrides.

Tests:
- **`YamlTypesSpecTests`**, built from the specs' own examples. Copy each from the page into the test's data, with the
  page's URL and section in a comment. If an expectation below differs from the page, the page wins.
  - **1.2.2, example 10.9 (core tag resolution):**
    - `null`, the empty value: null;
    - `true`, `True`, `false`, `FALSE`: bool;
    - `0`, `0o7`, `0x3A`, `-19`: int;
    - `0.`, `-0.0`, `.5`, `+12e03`, `-2E+05`: float;
    - `.inf`, `-.Inf`, `+.INF`, `.NAN`: float.
  - **1.1, each type page's examples:**
    - int: `685230`, `+685_230`, `02472256`, `0x_0A_74_AE`, `0b1010_0111_0100_1010_1110`, `190:20:30`, each int
      **685230**;
    - float: `6.8523015e+5`, `685.230_15e+03`, `685_230.15`, `190:20:30.15`, `-.inf`, `.NaN`;
    - bool: `y`, `Yes`, `off` and their partners;
    - null: `~`, `null`;
    - timestamp: `2001-12-15T02:59:43.1Z`, `2001-12-14t21:59:43.10-05:00`, `2001-12-14 21:59:43.10 -5`,
      `2001-12-15 2:59:43.10`, `2002-12-14`;
    - `<<`: merge; `=`: value.
- **`FitsPlain` table:**

| Value | `plain-type` | Result |
|---|---|---|
| `1234` | `int/int` | fits |
| `1234` | `str/str` | no |
| `0123`, `017`, `-0123` | `int/int` | no (the values differ) |
| `0o17` | `int/str` | fits (one type each; no number comparison when the types differ) |
| `1_000` | `str/int` | fits |
| `1e5` | `float/str` | fits |
| `2001-12-14` | `str/timestamp` | fits |
| `yes` | `str/bool` | fits |
| `<<`, `=` | any | no |
| `aB3dE5gH` | `str/str` | fits |
| `-x`, `a #b` | `str/str` | no (P4, P5) |
| `1.2.3` | `str/float` | no (can't be evaluated) |

- **`FieldRules`:** `int/int`, `str/timestamp` and `null/null` accepted; `timestamp/str`, `Int/int`, `int`, `int/int/x`,
  `int/ int` and the empty value refused, each with the exact text.

Break-it-once:
- drop the base-60 alternative from 1.1 int: the `190:20:30` row fails;
- drop the int value comparison: the `017` row fails;
- resolve 1.1 `<<` as `str`: its row fails;
- accept `timestamp` as a 1.2 type: its field row fails.

## Task 4: the YAML fill engine, and the JSON-file refusal

Code:
- `TswapCore/Markers/MarkerFill.cs` (D4, D6, D7), and the dispatch and the `fileName` parameter in `Apply.cs` (D3);
- `ApplyCommand.cs:38` passes `filePath`, and `RunCommand.cs:222` passes `source`.

Tests (`MarkerFillTests`, through `Apply.ApplySecretsReporting`, with a `SecretsDb` built with `TestTime.Fixed` and
`plain-type` fields). Values are written as `\uXXXX` escapes; `⏎` is LF and `␍⏎` is CRLF:

| File | Value (plain-type) | Result |
|---|---|---|
| `pin: ""  # tswap: pin:plain⏎` | `1234` (`int/int`) | `pin: 1234  # tswap: pin:plain⏎` |
| `pin: ''  # tswap: pin:plain␍⏎x: y␍⏎` | `1234` (`int/int`) | `pin: 1234  # tswap: pin:plain␍⏎x: y␍⏎` (CRLF kept) |
| `a:⏎  b: ""  # tswap: pin:single⏎` | `it's #1: x` | `a:⏎  b: 'it''s #1: x'  # tswap: pin:single⏎` |
| `- k: ""  # tswap: pin:plain⏎` | `abcDEF9x` (`str/str`) | filled |
| `? pin⏎: ""  # tswap: pin:plain⏎` | `1234` (`int/int`) | filled (D4.4) |
| `"a#b": ""  # tswap: pin:plain⏎` | `x12345678` (`str/str`) | filled |
| `pin: ""  # tswap: pin:previous:plain⏎` | previous `4321` (`int/int`) | filled with `4321` |
| `pin: ""  # tswap: pin:plain⏎o: ''  # tswap: o⏎` | `1234`; o `a"b` | `o: 'a"b'` (a wordless marker keeps its quote character) |
| `pin: ""  # tswap: pin:plain⏎` | `1234`, no `plain-type` | the no-plain-type refusal |
| `pin: ""  # tswap: pin:plain⏎` | `0123` (`int/int`); `yes` (`str/str`); `~` (`str/str`) | the plain refusal |
| plain values `a #b`, `x: y`, `ends:`, ` lead`, `trail `, `-x`, `?x`, `:x`, `#x`, `&a`, `*a`, `!t`, `\|x`, `>x`, `'q`, `"q`, `%x`, `@x`, `` `x ``, `,x`, `[x`, `{x`, `a\tb`, `a\nb`, `a b`, `a\u0085b`, `﻿a`, a lone surrogate, the empty value | `str/str` | the plain refusal, exact text |
| plain values `a,b[c]{d}x`, `é\U0001F600abcdefg`, `x yabcdef` | `str/str` | filled, text identical |
| single values `a\nb`, `a\tb`, `a b`, `a\u0007b`, a lone surrogate | | the single refusal, exact text |
| `pin:  # tswap: pin:plain⏎`; `pin: "x"  # tswap: pin:plain⏎` | | the D4.4 refusal (unquoted placeholder; a non-empty value) |
| `- ""  # tswap: pin:plain⏎`, `pin: &a ""  # …⏎`, `pin: !!str ""  # …⏎`, `{pin: ""  # tswap: pin:plain⏎}⏎`, `pin:⏎  ""  # tswap: pin:plain⏎`, `KEY=""  # tswap: pin:plain⏎` | | the D4.4 refusal (MiMo r1 M7 for `KEY=`) |
| `pin: ""# tswap: pin:plain⏎` | | D4.1, line 1, column 8 |
| `pin: "# tswap: x"⏎k: ""  # tswap: pin:plain⏎`; `# tswap: pin:plain⏎` alone; `k: ""  # note # tswap: pin:plain⏎`; `k: ""  # tswap: pin:plain # tswap: o⏎`; `k: \|⏎  # tswap: o⏎j: ""  # tswap: pin:plain⏎` | | the D4.3 refusal |
| `k: ""  # tswap: pin:json⏎` (no file name) | | the `json`-in-YAML refusal |
| `{"k": "# tswap: pin:json:plain"}` as `v.json`; the same as `V.JSONC` | | the JSON-file refusal |
| `{"k": "# tswap: pin:json:single"}` as `v.json` | | the conflict refusal (grammar first) |
| `{"k": "# tswap: pin"}` as `v.json` | | today's engine: "already populated", file unchanged |
| a 4 MiB + 1 character worded file | | the size refusal |
| `k: ""  # tswap: missing:plain⏎` | | today's "not found" text |
| a burned secret, `:plain`; then the same file with a refused second marker | `1234` | filled with today's burned warning; **no** warning when refused |
| `﻿pin: ""  # tswap: pin:plain⏎` | `1234` | `﻿pin: 1234  # tswap: pin:plain⏎` |

For every refusal row:
- the message equals the expected text;
- the warnings writer is empty;
- nothing is returned.

`run` tests (in the style of `RunFileTokenTests`):
- a `:plain` file is filled into the copy with CRLF kept, and the child's output holding the value is redacted;
- a `:single` value holding `'`: the child's output holding its `''` form is redacted;
- a refused `:plain` file starts no child and creates no folder, as `RunFileToken_Refusals_WriteNothing` checks;
- a worded `.json` file is refused the same way (it proves `run` passes `source`).

`MarkerFillVerifyTests`: hand `Verify` an original and a hand-written filled text:
- `a #b` written plain: refused (value);
- `x: y`: refused (structure);
- the marker comment moved to another line: refused;
- an untouched scalar changed elsewhere: refused;
- an alias renamed `*a` to `*b`: refused;
- an anchor added to a mapping: refused;
- CRLF changed to LF inside an untouched double-quoted multi-line value: refused by (e);
- a correct fill: accepted.

**The invariant test (`MarkerFillInvariantTests`, one generated test).**

- **Generator.** Deterministic: a fixed-seed `Random`, no clock.
  - **Values:** every `EvilValues.Cases` value as ingest stores it; 40 `int/int` and 40 `str/str` values generated as
    `rotate` does; every row of the `FitsPlain` table; the plain-hostile values above.
  - **Words:** none, `plain`, `single`.
  - **For `plain`, the stored `plain-type`:** the value's own types when they are valid, plus one wrong type pair.
  - Every value × word × `plain-type` choice is a case.
  - **Each case's other dimensions** are drawn by the seeded `Random`:
    - suffix: none or `previous`;
    - placeholder: `""` or `''`;
    - layout: top-level key, nested key, key under `- `, quoted key `"a#b"`, `? k⏎:`, a trailing note
      `# tswap: x:plain  # note`;
    - line endings: LF or CRLF;
    - a BOM or none;
    - one document, or the marker in the second of three;
    - untouched siblings: an anchor and alias pair (`base: &a x`, `copy: *a`), a tag (`t: !!str 5`), a duplicate key,
      a single-quoted value with a comment, and a wordless marker.
- **For each case exactly one of these holds:**
  - **I1 filled.** Re-read by the test with `MarkerYaml.Read` (not through `Verify`):
    - the target has the stored value and the word's style;
    - for `plain`, `YamlTypes.Resolve12`/`Resolve11` of the target's text equal the stored `plain-type`;
    - every other scalar is as in the template;
    - restoring the placeholder gives the input exactly.
  - **I2 refused.** The message is exactly one of these texts for that marker: the plain refusal, the no-plain-type
    refusal, or the single refusal. Neither the message nor the warnings writer contains:
    - any of `Redaction.Variants(value)` (for values of 8 or more characters);
    - the value's single-quoted escaping;
    - `EscapeForDoubleQuotes(value)`;
    - its `JsonEncodedText` form.

    A shorter value is proven by the exact-text equality (MiMo r1, design I4).
- **Liveness:**
  - every generated `int/int` and `str/str` value fills under `plain` with its own type;
  - every value `SingleSafe` accepts fills under `single`;
  - every value without a control character, U+FEFF or lone surrogate fills with no word (GLM r1 I3).
- **Counters**, filled cases only, each with a floor:
  - each layout × word filled at least 20 times;
  - CRLF, BOM and three-document cases filled at least 50 times each;
  - the three reachable refusal texts each hit at least once.

  D4.1, D4.3 and D4.4 are covered by the table, not the generator (GLM r1 I3). A counter under its floor fails with
  the counter's name.
- **Failure text:** a failing case is reported by its index and shape names, never by its value (GLM r1 M15). Use
  `Assert.True(cond, $"case {i} ({shape})")`, not `Assert.Equal` on texts.
- **Budget:** under 10 s on the dev machine; report the time.

Break-it-once:
- drop P5's `" #"` check **and** D7(b)'s value comparison: the `a #b` rows and I1 fail;
- drop D7(d)'s line check: the moved-comment `Verify` row fails;
- drop D7(e): the CRLF-inside-a-value `Verify` row fails;
- turn CRLF into LF in this engine: the CRLF row fails;
- write single as double when `SingleSafe` fails: the single refusal rows fail;
- remove the safety net: the D4.3 rows fail;
- skip the `plain-type` lookup: the no-plain-type row fails;
- require the key on the placeholder's line: the `? pin⏎:` row fails;
- emit the burned warning before verifying: the "no warning when refused" row fails;
- route by a case-sensitive extension: the `V.JSONC` row fails;
- don't pass `source` in `run`: the worded `.json` run test fails.

## Task 5: `check` reports malformed markers

Code: D8 in `Check.cs`, `CheckCommand.cs` and `CliJson.cs:19`.

Tests (additions to `CheckTests`, with a test vault):

| File | Text line | JSON | Exit |
|---|---|---|---|
| `k: ""  # tswap: pin:plain` (pin exists) | `✓ pin:plain (line 1)` | `{"File":…,"Line":1,"Name":"pin","Status":"ok","Words":"plain"}` | 0 |
| `k: ""  # tswap: pin:previous:single` (it has a previous value) | `✓ pin:previous:single (line 1)` | `Name` `pin:previous`, `Words` `single` | 0 |
| `k: ""  # tswap: pin:bogus` | `✗ pin:bogus (line 1) — BAD MARKER: After the name …` | `Name` `pin:bogus`, `Status` `bad-marker`, `Problem` set, no `Words` | 1 |
| `k: ""  # tswap: db.username` | `✗ db.username (line 1) — BAD MARKER: Fields aren't substituted.` | `bad-marker`; no second entry for `db` | 1 |
| `k: ""  # tswap: pin` | today's line | JSON without `Words` or `Problem`, byte-identical to today's | 0 |
| `k: ""  # tswap: pin:x\u001b[2J` | the tail printed through `Printable` | | 1 |
| a burned secret with `:plain` | `⚠ pin:plain (line 1) — BURNED, needs rotation` | | 2 |

Break-it-once:
- map `BadMarker` to `ok` in `WriteJson`: the bad-marker JSON row fails;
- let the any-match through at a dotted index: the `db.username` single-entry assertion fails;
- print `SecretName` instead of the tail in the burned line: its row fails.

## Task 6: `plain-type` on every write path

Code: D9's write-path table.

Tests:
- **`create` (CSPRNG path, a test vault):**
  - `create pin 6 --field plain-type=int/int` stores a value that matches `^[1-9][0-9]{5}$` and
    `FitsPlain(…, "int/int")`. Read it back through the test vault and never print it.
  - `create k --field plain-type=str/str` stores 32 characters matching `^[A-Za-z][A-Za-z0-9]*$`.
  - `create pin --field plain-type=int/int` stores 15 digits.
  - `create pin 16 --field plain-type=int/int` and `create k 7 --field plain-type=str/str` give the length refusal.
  - `--field plain-type=str/bool` gives the other-type refusal.
  - With no field, today's 76-character set.
- **YubiKey path:**
  - `DeriveYubiKeyChars(FixedIkm, 300)` equals a vector recorded from 1d59eab before the change, so the default path
    is byte-identical;
  - for both types over 200 fixed IKMs: position 0 is always in the first set and the rest in the rest set;
  - over 10,000 fixed IKMs, position 0 hits every first-set character (a coverage check, not statistics).
- **`rotate` (a burned secret, no sudo needed):**
  - a stored `int/int` with current value `123456` gives a new 6-digit value not starting with `0`, and the detail
    `new random value of plain-type int/int, as long as the old one` (no number);
  - `rotate pin 4` gives `new 4-char random value of plain-type int/int`;
  - the call's `--field plain-type=str/str` wins over the stored field;
  - `--fields '{"plain-type": null}'` gives today's set and default 32;
  - a stored `plain-type` of `hex`, written through the test vault's record API as a merge would write it, gives the
    unreadable-type refusal, with both fixes named;
  - a stored `float/str` gives the other-type refusal;
  - a 16-digit current value with no length gives "Give a length" (no number);
  - a TOTP seed with `plain-type` still refuses as today.
  - **Decrypt once:** with `RecordVaultStore.ValueDecrypted` (`WriteCommandDecryptionTests.cs:40-52`), `rotate` of a
    `plain-type` secret decrypts exactly one value (MiMo r1 M6; GLM r1 found the seam).
- **Warnings:**
  - `ingest --rotate` with a stored `int/int` and the value `12a4` stores it, writes the warning exactly to stderr and
    exits 0;
  - `1234` gives no warning;
  - `add` with a call `--field plain-type=int/int` and a value `0123` warns;
  - `import` of a v3 file holding `int/int` and `yes` warns once for that name;
  - `restore` to a previous value that doesn't fit warns. `ValueDecrypted` counts exactly one decryption, the same as
    without `plain-type`.
- **No message in this task holds a value or a length the value set:** assert each refusal and warning against its
  exact text.

Break-it-once:
- start `int/int` from the rest set: the first-digit assertion fails;
- drop the stored-field lookup in `rotate`: the stored-type row fails;
- print the length in "as long as the old one": the exact-text row fails;
- decrypt again in `restore` instead of using `inspect`: the one-decryption assertion fails;
- skip the warning in `import`: its row fails.

## Task 7: docs (last)

**Not inside the generated block.** `docs/commands.md:520-802` is generated from each command's `HelpUsage` and
`Description` (`TswapTests/Docs/CommandReference.cs`), and `CommandReferenceTests.CommandReferenceIsCurrent`
(`:45-56`) compares it verbatim. No command's `HelpUsage` or `Description` changes in this brief, so the block stays
as it is (MiMo r1 I1).

- **`docs/commands.md`**, a new section "Marker words: `json`, `plain` and `single`", before "Fields", covering:
  - the grammar and D1's table in short;
  - what each word writes;
  - the YAML engine's rules: valid YAML, CRLF kept, a placeholder `""` or `''` after `key:` on its line, a non-empty
    value refused, `.env` lines without words;
  - the refusals, with no fallback to double quotes;
  - `plain-type`, the two schemas and examples (`1234` is `int/int`, `0123` fits nothing, `yes` is `str/bool`), and
    that `single` always reads as a string;
  - `check`'s `bad-marker`;
  - that JSON markers need `:json` and are filled from B4 on;
  - the upgrade path (D9);
  - that 0.3.x refuses worded markers, and an older `check` reads `pin:plain` as `pin`.
- **The well-known fields table (`:246-253`):** the `plain-type` row, with the `create`, `rotate`, `ingest --rotate`,
  `add`, `import` and `restore` behaviour and the ranges.
- **`docs/security-model.md`**, "Files with secrets" (`:421-448`): a paragraph on worded markers (the unquoted and
  single-quoted forms written and redacted, the verify-or-refuse rule) and on `plain-type` as a visible field that says
  a secret's scalar type (the design's second deliberate disclosure; GLM r1 I4).

Write in British English (the spelling guard runs in the unit suite).

## Existing tests

**One owner-sanctioned change (owner decision 4, #171, 2026-12-04):**
`ReleasePackagingTests.Renovate_SecurityCriticalRule_NamesItsPackages_AndNeverAutomerges` (`:1926-1940`). Its expected
`matchPackageNames` list (`:1936-1937`) gains `"'YamlDotNet',"` as its last entry (Task 1). Nothing else in that test
changes.

**No other assertion is expected to change.** I checked each of these, and they should pass unchanged:
- `RunTotpTests.cs:401` and `RunFileTokenTests.cs:709`, `:1083`: D2 keeps their text as the first sentence, and they
  use `Contains`.
- `FieldTokenRefusalTests.cs:136-155`: the dotted texts are unchanged.
- `ApplyTests`, `ApplyMultiLineTests`: wordless files take today's engine; the new `fileName` parameter is optional.
- `CreateCommandEntropyTests`: the default path is byte-identical.
- Every `check` test: wordless JSON and text lines are unchanged.
- The rotate report tests: without `plain-type`, today's detail.
- `CommandReferenceTests`: no `HelpUsage` or `Description` changes.
- No test or doc has a marker followed by a space or `:` and then `json`, `plain` or `single`. I searched
  `TswapTests`, `TswapCore`, `TswapCli`, `docs`, `evals`, `contrib` and `README.md`, so D2's warning fires nowhere
  today.
- No test sets a field named `plain-type`.

Any other existing assertion that fails is a stop: list it in the report for the owner. Don't change it.

## Out of scope

- the JSON fill and the JSON sentinel's writes (B4);
- block, chomping and indentation words (B5a); `node` words (B5b);
- extract itself (B1, B3);
- `check --plaintext` (B6);
- `tocomment` (it still writes wordless markers);
- `check` testing whether a `:plain` secret has `plain-type`;
- `# tswap: :plain` and `# TSWAP:`, which every engine ignores, as today;
- the prompt text (`tswap prompt`);
- moving the line engine onto the parser (#470, B7).

## Report

- the commit list;
- each task's quoted first failure;
- each break-it-once: the line changed and the test that failed;
- the invariant test's final counters and its run time;
- any spec pattern or example that differed from D9 or Task 3;
- the binary size before and after (`ls -l` of a local Release publish on Linux x64);
- `./runtests.sh`'s summary lines.

## Amendment history

- 2026-12-04, controller ruling: the YAML layer is B1's (T72, `TswapCore/Yaml/`). T73's own `YamlSpanReader`,
  `YamlScan` and `YamlReadException` are dropped. T73 consumes `SpanRecordingScanner`, `YamlTokenSpan` and
  `YamlSource`, asks T72 for A1 to A3 (comments, the comment token kind, one depth constant), and keeps its node list in
  the internal `MarkerYaml` (D5, Task 1). Line numbers now come from the token spans.
- 2026-12-04, owner decisions (#171): YamlDotNet joins Renovate's security-critical rule, with the sanctioned change to
  `Renovate_SecurityCriticalRule_NamesItsPackages_AndNeverAutomerges` (owner decision 4, Task 1, "Existing tests").
  `charset` was confirmed as drafted (digits default 15; rotate refuses an out-of-range current length without printing
  it).
- 2026-12-04, round 2 (GLM r1: 2 Critical, 4 Important, 21 Minor; MiMo r1: 1 Critical, 6 Important, 8 Minor), and
  design 7344d45 (rulings R1-R3):
  - **Design R3:** `charset` is replaced by `plain-type` with both resolvers and the write-path table (D9; owner
    decision 5 is now marked superseded, with its ranges carried over). The `plain` fill checks types (D4.5).
  - **Design:** `json` is a word, and JSON files are refused until B4 (D3; controller ruling, owner decision 6).
    Wordless markers keep their quote character. `? k⏎: v` is filled (D4.4). The legacy proof freezes `Apply.cs:20`
    and covers JSON markers.
  - **GLM r1 C1:** rebased on 7344d45; `ISecretLookup.FieldValue` and the `fileName` parameter added.
  - **GLM r1 C2, MiMo r1 C1** (type changes): solved by R3, plus my number-equality rule for `int/int` and
    `float/float` (`017`).
  - **GLM r1 I1:** T73 consumes only and is built after T72 merges.
  - **GLM r1 I2:** `? k`. The `=` lines are refused by D4.4 (the YAML parse makes `KEY=""` one scalar).
  - **GLM r1 I3:** the `[29,30)` span, the depth row's position, the reachable refusal set, liveness without lone
    surrogates, values of 8 characters or more, and escapes in the tables.
  - **GLM r1 I4:** security-model docs, the upgrade path, and the `field unset` hint.
  - **MiMo r1 I1:** docs kept out of the generated block.
  - **MiMo r1 I2:** JSON moved by the controller's ruling (B4 builds the fill).
  - **MiMo r1 I3, GLM r1 M8:** the warning takes an optional `:` or `：` and names allow-list words only.
  - **MiMo r1 I4:** answered by R3 (no `plain-type` means the fill refuses; see D9).
  - **MiMo r1 I5, GLM r1 M16:** D7 (c) and (e), and start lines.
  - **MiMo r1 I6, GLM r1 M7:** per-line scans.
  - **Minor findings, all applied:** MiMo M1/M5 and GLM M2 (P4 refuses `- ? :`, following the design's row), MiMo M2
    and GLM M4 (the bad-marker JSON shape), MiMo M3 (a non-empty placeholder is refused, stated), MiMo M4 and GLM M1
    (citations at 7344d45 and 00dc98a), MiMo M6 (the `ValueDecrypted` seam), MiMo M7 and GLM M13
    (`MaxGeneratedLength` internal; the `KEY=` row), MiMo M8 and GLM M11 (moot: T72 owns the guards), MiMo's other
    notes (generator shapes added; the warning's word list now allow-list only), GLM M3 (left to right), GLM M5 (same
    line defined), GLM M6 (`Printable` everywhere), GLM M9 (the interim reason), GLM M10 (the "not found" type kept),
    GLM M12 (the controller merges), GLM M14 (more break-it-once rows), GLM M15 (reporting by index, a budget, filled
    counts), GLM M17 (decoded text), GLM M18 (the 4 MiB cap), GLM M19 (recorded as accepted under owner decision 5),
    GLM M20 (positions; the double read is dropped), GLM M21 (`add` warns per R3).
  - **Rejected, with evidence:**
    - MiMo r1's table row "`<<`, `=` fine": both are implicit YAML 1.1 types (`merge`, `value`) in the type
      repository, so they are refused under `plain` (D9).
    - MiMo r1 M5's "the brief is right" on filling `?x`, `:x`, `-x`: the spec allows them, but the authoritative
      design's refusal row names them, so the fail-closed choice is to refuse.
