# Brief T77: `run` masks values in JSON- and YAML-escaped output (#528, #526)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.3.5 (a patch release on v0.3.4, before 0.4.0; owner decision 2026-12-08 on #528). Base
**`origin/release/0.3.5` at 47b6031 (= v0.3.4)**, not `main`; branch `brief/t77`; every citation is at 47b6031 unless it
says `origin/main`. The work merges forward into `main` afterwards ("Merging forward into main").

Read AGENTS.md and CLAUDE.md first, then:
- `TswapCli/Commands/RunCommand.cs`: the masking set-up `:183-208` (`Redact` `:193-200`), the file forms `:222-228`,
  `matcher` `:253`, the plaintext replacements `:331-339`, the matcher `:344-353`, the options `:356-363`, the
  dispose `:382`, `Label` `:548-552`;
- `TswapCli/FingerprintStreamMatcher.cs`, all of it (ctor `:56-74`, `For` `:83-94`, `FindMatches` `:99-126`,
  `PendingFrom` `:133-149`, `Dispose` `:152-158`);
- `TswapCore/Redaction.cs:23-56` (`Variants`); `TswapCore/Fingerprints/TokenBoundary.cs:46-75` (`IsDelimited`,
  `HoldOutsideWord`); `TswapCore/Fingerprints/LineEndingViews.cs:60`, `:106`, `:127` (the view builders' shape:
  text, view, `rawStart`, `rawEnd`) and `TswapCore/SecretMatcher.cs:92-113` (how a view hit maps back to a raw span);
  `TswapCore/Fingerprints/FingerprintScanner.cs:242` (`Scan` with a state) and `:407` (`PendingFrom`);
- RedactingPty 1.3.0 (`TswapCli/TswapCli.csproj:51`), its `IStreamMatcher` contract (the package's XML docs) and
  `RedactingPty/StreamRedactor.Matchers.cs` at tag `v1.3.0` of the RedactingPty repo: the hold is the minimum of the
  plaintext and every matcher's `PendingFrom` (`:87-95`), pulled back to the start of any occurrence straddling it and
  off a split surrogate pair (`:97-120`); a matcher's match longer than its `MaxMatchLength` throws (`:154-158`); the
  plaintext hold is the exact proper-prefix rule (`:171-189`); overlapping occurrences merge into one run with the
  longest one's label, then the leftmost (`:208-245`);
- `TswapTests/RunVaultRedactionTests.cs:18-48` (the command-test shape: `FleetMachine`, `RecordingPty`, `Run`),
  `TswapTests/RecordingPty.cs`, `TswapTests/FingerprintStreamMatcherTests.cs`,
  `TswapTests/RunRedactionThroughputTests.cs`;
- `docs/security-model.md:339-364` ("What `run` masks") and `:461-467` (`run` with `{{@file}}`);
- the specs: RFC 8259 section 7 (JSON strings) and YAML 1.2.2 section 5.7 (productions [41]-[62]) and section 7.3.1
  (production [112]).

**How to work.** One commit per task, test first: for each task write the test, run it and quote the failure, then
write the code. A test that pins behaviour that already holds passes as soon as it is written; its break-it-once
mutation is then the evidence. A break-it-once check per key test (name in the commit message which line you changed
and which test failed). `./runtests.sh --unit` after each task; the full `./runtests.sh` at the end. No hardware
suites, `ykman`, `sudo`, real YubiKeys or `~/.config/tswap`. Tests never use the real clock and never sleep.
Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`; explicit-path commits; no push, merge or
rebase. No message, test failure text or log line contains a secret value or a fixture value (name the row, the cut
and the value's fixture name). Stop and report when the brief can't be built as written. **No existing test's
assertion changes** (none is expected to: the run command still passes one matcher, two with the Windows title
matcher, so `RunVaultRedactionTests.cs:60` and `RunWindowsConsoleTests.cs:117,129` hold; if any assertion fails, stop
and list it).

**Escapes survive the file tool.** This brief's fixtures are backslash escapes. Write every source or test file that
holds one with a script that writes bytes (or `printf`), never with the editor tool, which has turned `\u00e9` into
the character before. Build non-ASCII fixture characters from code points in C# (`(char)0xE9`,
`char.ConvertFromUtf32(0x1F600)`), never as literal characters. Before each commit run
`git diff --cached -U0 | grep -nP '[^\x00-\x7F]'`; the expected result is no hit.

## What is wrong (evidence)

`run` masks a value only in the spellings it lists: the plaintext replacements are every `Redaction.Variants` of the
value and of each form `Apply` wrote (`RunCommand.cs:193-200`, `:331-339`; `Redaction.cs:23-56`: raw, NFC/NFD,
line-break forms, base64/base64url), and the fingerprint matcher finds other vault values verbatim,
whitespace-stripped, base64 and base64url (`FingerprintStreamMatcher.cs:99-126`). Nothing decodes escapes, so a child
that prints a value JSON- or YAML-escaped prints it in clear.

Reproduced at 47b6031 with a throwaway test (not committed): `FingerprintStreamMatcher.For` over three records plus
the `Redaction.Variants` replacements of two of them, through RedactingPty's `StreamRedactor` in one chunk. Values:
`tok` = `s3cr"et/va\lue` (14 characters, a literal `"` and `\`), `l2` = `caf` U+00E9 `-secret-` U+1F600, `other` =
`vault-only-` U+00E9 `-value` (fingerprints only). Output (a `\` below is a literal backslash the child prints):

| Child prints | Printed by `run` |
|---|---|
| the three values plainly | `[REDACTED: tok] \| [REDACTED: tok] \| [REDACTED: other]` |
| `s3cr\"et\/va\\lue` (PHP `json_encode`) | unchanged: **value shown** |
| `s3cr\u0022et/va\\lue` (.NET default encoder) | unchanged |
| `caf\u00e9-secret-\ud83d\ude00` (Python `ensure_ascii`) | unchanged |
| `caf\xE9-secret-\U0001F600` (YAML) | unchanged |
| `vault-only-\u00e9-value` (another vault value) | unchanged |
| `\u0073\u0033cr\"et/va\\lue` (escaped ASCII letters) | unchanged |

**Who shares the output matcher (v0.3.4).** `FingerprintStreamMatcher` and RedactingPty's plaintext replacements are
used only by `run` (`RunCommand.cs:353-372`; `git grep FingerprintStreamMatcher.For` has that one caller;
`TerminalTitleMatcher` drops title sequences only). The broker's redactor is a separate byte-level redactor with its
own form list (`TswapCore/Broker/BrokerRedactor.cs:116-223`; three JSON escapings `:203-212`), and `redact` and
`tocomment` use `SecretMatcher` over `FingerprintIndex` (`SecretMatcher.cs:30`). Neither consumes `run`'s matcher, so
this brief changes `run` only; both have the same class of gap (owner questions 1 and 2).

**T72b's percent decoding is not in v0.3.4.** It lives on `main` (`origin/main:TswapCore/Extract/ValueShapes.cs`,
`PercentDecodeOnce` and `DecodedCopy.Original`, with the PR #521 fix that a match ending inside a decoded run ends where
the run ends). This brief designs from the v0.3.4 view shape instead (`LineEndingViews`: a view plus `rawStart` and
`rawEnd` per view character), which gives each decoded character its whole escape as its raw span, so that fix's case
cannot arise.

## The escape grammar (parser-first)

One decoder covers both formats: every JSON escape is also a YAML double-quoted escape with the same meaning, so the
YAML 1.2.2 set is the union.

**JSON (RFC 8259 section 7).** `\"`, `\\`, `\/`, `\b` (U+0008), `\f` (U+000C), `\n` (U+000A), `\r` (U+000D), `\t`
(U+0009), and `\u` with exactly four hex digits, upper or lower case ("The hexadecimal letters A through F can be
uppercase or lowercase"), naming one UTF-16 code unit; a character outside the BMP is a pair of `\u` escapes, a high
then a low surrogate. The grammar also accepts a lone surrogate escape (the RFC says parsers' behaviour is
unpredictable there). Nothing else follows a backslash in JSON.

**YAML 1.2.2 double-quoted (section 5.7, [41]-[62]).** After `\` ([41] c-escape): `0` U+0000 [42], `a` U+0007 [43],
`b` U+0008 [44], `t` or a literal TAB U+0009 [45], `n` U+000A [46], `v` U+000B [47], `f` U+000C [48], `r` U+000D [49],
`e` U+001B [50], a space U+0020 [51], `"` [52], `/` [53], `\` [54], `N` U+0085 [55], `_` U+00A0 [56], `L` U+2028
[57], `P` U+2029 [58], `x` + 2 hex digits [59], `u` + 4 [60], `U` + 8 [61]. Hex digits are `0-9`, `A-F`, `a-f` ([36]
ns-hex-digit). `\xNN` is the **code point** U+00NN, not a byte. **Escaped line break** (section 7.3.1, [112]
s-double-escaped: `s-white* c-escape b-non-content l-empty(n,FLOW-IN)* s-flow-line-prefix(n)`): a `\` at the end of
a line is dropped with its line break; white space before the `\` is kept; each following empty line gives one line
feed; the leading white space of the continuation line is dropped. YAML emitters use it to wrap long double-quoted
scalars that have no space to fold at (PyYAML's default width is 80).

**What the decoder does with everything else** (outside both grammars, or not decodable):
- a `\` followed by any other character, or by `x`/`u`/`U` without enough hex digits, or `\U` above 10FFFF: the `\`
  stays as itself and decoding resumes at the next character (so `\u12\u00e9` gives `\u12` then U+00E9);
- decoding happens **once**: a decoded `\` never starts another escape (`\\u0041` gives `\u0041`, six characters);
- `\uXXXX` gives its code unit as it is, a surrogate included; adjacent high and low units therefore form a pair, and a
  lone one stays lone. `\UXXXXXXXX` at or above 10000 gives the pair; below, its one unit (D800-DFFF included);
- an escaped line break consumes at most 256 characters from its `\` (D5); white space or empty lines beyond that stay
  as they are;
- unescaped line folding inside double quotes (a raw line break read as a space, [113] s-flow-folded) is not decoded:
  it needs to know the text is inside a double-quoted scalar (Out of scope).

**What the input can hold beyond one escape.** The decoder reads arbitrary output, not a JSON or YAML document: any
number of escapes, adjacent or not, in any mix of the two formats and of hex cases, escapes outside any string, text
that only looks escaped (a Windows path: `C:\new` decodes `\n`). It never refuses: anything it doesn't decode stays as
it is, and the raw output is matched as today. Decoding text that was not meant as escapes can only add masking where
the decoded text holds a value (accepted: masking extra is fine, printing a value is not).

## Design decisions

**D1. A decoded view, matched by the same matchers, mapped back.** For each window that holds an escape,
`run` builds a view: the window with every escape decoded, and for each view character the raw span
`[rawStart, rawEnd)` it came from (a literal character: itself; a decoded one: its whole escape; both units of a `\U`
pair: the whole escape; an escaped line break's line feeds: the empty line's break). It then runs, over the view,
(a) `run`'s fingerprint matcher (every fingerprinted vault value, `:discarded` ones and the short forms included) and
(b) `run`'s long plaintext replacements, and reports each hit `[s, s + n)` of the view as the raw match
`[rawStart[s], rawEnd[s + n - 1])` with the hit's label. Those, with the raw matches of today, go to RedactingPty's
redactor, which merges overlapping occurrences into one run labelled by the longest (`StreamRedactor.Matchers.cs:208-245`).
A hit is never widened past the raw spans of its own first and last characters: the only extra masking is the rest of
an escape whose decoded character the hit starts or ends inside (a `\U` pair cut in half).

**D2. Eligibility is today's.** The same values and forms as today (`RunCommand.cs:193-208`, the file forms
`:222-228`, the fingerprint sets `:344-353`): long values anywhere, short values (`Validation.ShortValueLength`, under
8) only where delimited (`TokenBoundary.IsDelimited`), judged on the view's neighbours, the view's edges counting as
boundaries, as a raw window's do. So `"x\nabc"` masks a short `abc` (a line feed before it), and `"xab\/cd"` doesn't
mask a short `ab/cd` (glued to `x`). No new value, form or label.

**D3. Parity at the window's start.** Whether a window's first `\` is escaped depends on the character before the
window, which the matcher can't see (RedactingPty's hold can land anywhere, `:87-120`). When the window starts with
`\`, the matcher builds **two** views: A decodes from index 0; B takes `window[0]` as itself and decodes from index 1.
Hits of both are reported (deduplicated by start, length and label). One of them is the true decoding; the other can
only add masking.

**D4. Streaming: what `PendingFrom` holds.** For a window that holds no escape (D6's gate), the composite returns the
raw matcher's `PendingFrom` unchanged. Otherwise, for each view (A, and B when D3 applies):
1. `k` = the start of a **trailing incomplete escape**: a `\` (at even parity in that view) such that the characters
   after it to the window's end could still become an escape: nothing; `x`, `u` or `U` followed only by fewer hex
   digits than it needs; a complete `\u` escape of a **high** surrogate (D800-DBFF) ending exactly at the window's end
   (its low half may follow); or a line break followed only by line breaks, spaces and tabs, when that run (from the
   `\`) is at most 256 characters (a longer run is decoded as far as it goes; residual R3). Otherwise `k` = the
   window's length.
2. The view of `window[..k]`; `q` = the minimum of the decoded fingerprint matcher's and the plaintext forms matcher's
   `PendingFrom` over it; mapped to raw as `rawStart[q]`, or `k` when `q` is the view's length.
3. The view's result is `min(mapped q, k)`: a value whose last character is still being escaped is treated as not yet
   ended, so the text before it is held too.

The composite returns the minimum of the raw `PendingFrom` and each view's result, then **moves it back to the start
of any escape it falls strictly inside** (in view A's decoding, and in B's when D3 applies), so the next window never
starts inside an escape this matcher can see. Every step reads only the text and the inner matchers' holds; the
fingerprint holds stay text-and-quantised (`FingerprintScanner.cs:34-41`) and the plaintext hold is the exact
proper-prefix rule RedactingPty already applies to the same strings (`:171-189`), so no new timing channel.

**D5. `MaxMatchLength`.** One view character comes from at most 10 raw characters (`\UXXXXXXXX` for a BMP unit), and
between two view characters an escaped line break drops at most `BreakRunLimit` (256) raw characters (the decoder
consumes no more in one escaped break; the rest of a longer white-space run stays literal, R3). So a view hit of `n`
units spans at most `10n + 256(n - 1)` raw characters, under `266n`. The composite's `MaxMatchLength` is
`max(raw.MaxMatchLength, 266 * max(decoded.MaxMatchLength, forms.MaxMatchLength))`. RedactingPty reads it once and
uses it only to reject a longer match (`:154-158`, which throws: the run then fails closed). The hold comes from D4,
not from this number.

**D6. Gate and cost.** A window **holds an escape** when it has a `\` followed by a character from the grammar's start
set (`0 a b t TAB n v f r e SPACE " / \ N _ L P x u U CR LF`) or a `\` as its last character. Without one, the views
equal the window and add nothing, so `FindMatches` adds nothing and `PendingFrom` returns the raw result. With one,
each view costs one decode and one scan per inner matcher (twice with D3's B view). View buffers (`char[]`, two
`int[]`) are rented from `ArrayPool` and returned with `clearArray: true` (a view can hold a value in clear).
`RunRedactionThroughputTests` measures it (Task 3).

**D7. Malformed escapes fail closed.** A malformed or unknown escape stays literal in the view, so the view still holds
every character the raw output holds there and the raw matchers still see the raw text: no value that is visible
today stops being masked. A trailing incomplete escape is held (D4) until it completes or the stream ends; at
`Flush` or `Release` it is decoded literally (an incomplete escape names no character), as today's limit on
incomplete occurrences says.

**Residuals (documented, not fixed):**
- R1. Escapes applied twice (a JSON string inside a JSON string, kubectl's `last-applied-configuration`): decoded once,
  so `caf\\u00e9` is not U+00E9 (owner question 3).
- R2. A window that starts inside an escape (D4 keeps this matcher's own hold out of escapes, but RedactingPty's
  plaintext hold or its pull-back to an occurrence's start can land there when a stored long form or a raw occurrence
  begins with the rest of an escape, such as hex digits): that escape's tail is read literally, which can hide a
  short value's left boundary. It needs a stored form that begins with those characters.
- R3. An escaped line break followed by more than 256 line-break and white-space characters: the rest stays literal.
- R4. Everything listed under "Out of scope".

## Tasks

### Task 1: the escape view (`TswapCore/Fingerprints/EscapeView.cs`)

Test first: `TswapTests/EscapeViewTests.cs`; run it, quote the failure, then write the code.

```csharp
namespace TswapCore.Fingerprints;
/// Brief T77 (#528): JSON (RFC 8259) and YAML 1.2.2 double-quoted escapes, decoded once, with each view
/// character's raw span.
public static class EscapeView
{
    public const int MaxRawPerUnit = 10;   // \UXXXXXXXX for one BMP unit
    public const int BreakRunLimit = 256;  // the most one escaped line break consumes (D4 step 1, D5)
    public static bool HoldsEscape(ReadOnlySpan<char> text);                     // D6's gate
    /// text[..literalPrefix] copied as is, the rest decoded; returns the view's length (never more than text's).
    public static int Decode(ReadOnlySpan<char> text, int literalPrefix, Span<char> view, Span<int> rawStart, Span<int> rawEnd);
    /// D4 step 1: the start of a trailing incomplete escape (parity from literalPrefix), or text.Length.
    public static int IncompleteFrom(ReadOnlySpan<char> text, int literalPrefix);
    /// D4's last step: the start of the escape that index lies strictly inside, or index.
    public static int OutsideEscape(ReadOnlySpan<char> text, int literalPrefix, int index);
}
```

Tests (in the tables, `\` is a literal backslash, `LF` a line feed U+000A, `Uxxxx` a code unit):

| `Decode` input, `literalPrefix` 0 | View (units) | Raw spans |
|---|---|---|
| `a\"b` | `a " b` | `[0,1) [1,3) [3,4)` |
| each of `\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t` | its one unit | `[0,2)` |
| each YAML short escape `\0 \a \v \e \N \_ \L \P`, `\` + SPACE, `\` + TAB | U0000 U0007 U000B U001B U0085 U00A0 U2028 U2029 U0020 U0009 | `[0,2)` |
| `\u00e9` and `\u00E9` | U00E9 | `[0,6)` |
| `\ud83d\ude00`, `\uD83D\uDE00`, `\uD83d\uDe00` | UD83D UDE00 | `[0,6) [6,12)` |
| `\U0001F600`, `\U0001f600` | UD83D UDE00 | `[0,10) [0,10)` |
| `\U000000E9` | U00E9 | `[0,10)` |
| `\xe9`, `\xE9` | U00E9 | `[0,4)` |
| `\ud83d x` | UD83D U0020 x | lone high kept |
| `\ude00\ud83d` | UDE00 UD83D | lone units kept, reversed |
| `\uDC00` alone; `\U0000D800` | UDC00; UD800 | `[0,6)`; `[0,10)` |
| `ab\` LF `   cd` | `a b c d` | `[0,1) [1,2) [7,8) [8,9)` |
| `ab\` CR LF LF `  ` LF ` cd` | `a b LF LF c d` | the two LFs map to the empty lines' breaks `[5,6)` `[8,9)` |
| `x \` LF `y` | `x SPACE y` | white space before `\` kept |
| `\` LF, 300 spaces, `x` | 46 spaces, `x` | the escape consumes 256 characters (`\`, LF, 254 spaces); each of the 46 spaces and `x` maps to itself |
| `\\u0041` | `\ u 0 0 4 1` | `[0,2)` then one each: decoded once |
| `\u12\u00e9` | `\ u 1 2 U00E9` | malformed `\u12` literal |
| `\q`, `\x4G`, `\U00110000`, `\uZZZZ` | as written | each character itself |
| `\` alone (end of text) | `\` | literal |
| `\\u0041` with `literalPrefix` 1 | `\` A (U+0041) | `[0,1) [1,7)` |

(The last row: the first `\` is taken as itself, then `\u0041` decodes: D3's view B.)

| `IncompleteFrom` input | Result |
|---|---|
| `ab\` | 2 |
| `ab\u`, `ab\u0`, `ab\u00`, `ab\u00e` | 2 |
| `ab\u00e9` | 8 (complete) |
| `ab\uD83D` | 2 (high surrogate at the end) |
| `ab\uD83D\uDE00` | 14 |
| `ab\uDE00` | 8 (a low surrogate is complete) |
| `ab\x`, `ab\x4` / `ab\U`, `ab\U0001F60` | 2 |
| `ab\uZ`, `ab\xG` | text length (malformed, not pending) |
| `ab\` CR | 2; `ab\` LF + 3 spaces: 2; `ab\` LF + 300 spaces: text length |
| `ab\\` | 4; `ab\\\` | 4 |
| `\\u00` with `literalPrefix` 1 | 1 |

`OutsideEscape`: `ab\u00e9cd` at 3, 4, 7 gives 2; at 2 and 8 gives the index; `\\x` at 1 gives 0 (inside `\\`).
`HoldsEscape`: true for `x\n`, `\"`, `a\`; false for `abc`, `C:\q`, `a\zb`.

Break-it-once: make `\x` decode only two upper-case hex digits (lower case rejected); the `\xe9` row must fail. Make
`IncompleteFrom` ignore the high-surrogate rule; `ab\uD83D` must fail.

### Task 2: the composite matcher (`TswapCli/RunOutputMatcher.cs`, `TswapCli/PlaintextFormsMatcher.cs`)

Test first: `TswapTests/RunOutputMatcherTests.cs`; run it, quote the failure, then write the code.

```csharp
/// Brief T77: run's one matcher: today's FingerprintStreamMatcher on the raw window, plus D1's views.
internal sealed class RunOutputMatcher : IStreamMatcher, IDisposable
{
    public static RunOutputMatcher For(FingerprintStreamMatcher raw, IReadOnlyList<StreamReplacement> longForms);
    public int MaxMatchLength { get; }                                      // D5
    public void FindMatches(ReadOnlySpan<char> window, ICollection<StreamMatch> matches); // raw, then D1/D3
    public int PendingFrom(ReadOnlySpan<char> window);                      // D4
    public void Dispose();                                                  // disposes raw and the decoded copy
}
/// Every ordinal occurrence of each long form, anywhere; PendingFrom is the exact proper-prefix rule.
internal sealed class PlaintextFormsMatcher : IStreamMatcher { public PlaintextFormsMatcher(IReadOnlyList<StreamReplacement> forms); ... }
```
- `FingerprintStreamMatcher` gains `internal FingerprintStreamMatcher SharingScanners()`: a new instance over the same
  scanners, short forms and holds, with its own `ThreadLocal` scan states (the view's text differs from the raw
  window's, so sharing a state would only make every check miss), disposed separately. Its scanners are built once.
- `RunOutputMatcher` is thread-safe and stateless per call as `IStreamMatcher` requires: views are per call, the scan
  states per thread.

Tests (a test vault is not needed: build `FingerprintStreamMatcher.For` over synthetic `RecordMetadata` as
`RunRedactionThroughputTests.cs:107-114` does, with keys from `RandomNumberGenerator`):
- D3: value `w` = `u0041-secret-` U+00E9 (fingerprints only). `FindMatches("\u0041-secret-\u00e9")` (the window
  starts at the second `\` of a `\\`) reports a match starting at 1 and ending at the window's end, labelled
  `[REDACTED: w]`. Break-it-once: drop view B; this test must fail.
- D4: for `tok` = `s3cr"et/va\lue` as a long form, `PendingFrom("p=s3cr\"et\/va\\lu")` is at most 2 (the value may
  still complete), and so is `PendingFrom("p=s3cr\"et\/va\\lu\u006")` (the last escape, which would be `e`, is still
  incomplete). Break-it-once: compute step 2 over the whole window instead of `window[..k]` (the incomplete escape then
  reads literally and no suffix is a prefix of `tok`); the second row must fail.
- D4's last step, as a property: over 500 generated windows (`new Random(77)`: 200-600 characters of words, spaces and
  random escapes of every kind, one long fingerprint value of 20 characters so the scanner's quantised hold lands at
  arbitrary points), `PendingFrom(window)` is never strictly inside an escape of view A, nor of view B when the window
  starts with `\` (checked with `EscapeView.OutsideEscape`). Counter floor: at least 100 windows whose raw
  `FingerprintStreamMatcher.PendingFrom` did land inside an escape. Break-it-once: drop the move-back; the property
  must fail.
- D5: `MaxMatchLength` is at least `266 * 14` for `tok` and a 14-unit match spelt entirely in `\U000000NN` escapes is
  reported without RedactingPty throwing.
- D6: `FindMatches` on `abc def` adds exactly the raw matcher's matches; `PendingFrom` on a window without an escape
  equals the raw matcher's.
- `PlaintextFormsMatcher.PendingFrom` equals RedactingPty's plaintext hold on a small table (`abcd` against `abcdefgh`:
  window length minus 4; `xyz`: the window's length).

### Task 3: `run` uses it, end to end

Test first: `TswapTests/RunEscapedOutputTests.cs` (the `RunVaultRedactionTests` shape: `FleetMachine`,
`InitRecordVault`, `ingest`, `RecordingPty`); run it, quote the failures, then change `RunCommand.cs`:
- `:253` the variable becomes `RunOutputMatcher? matcher`; `:353` becomes
  `matcher = RunOutputMatcher.For(FingerprintStreamMatcher.For(metadata, fingerprintKeys, shortForms, computed), replacements);`
  `:358` and `:382` are unchanged. The `replacements` list is the one passed to the runner (after the short-to-long
  relabel `:331-335`), so the view matches exactly the long forms the raw stream does.
- `RecordingPty` gains `public IReadOnlyList<StreamReplacement>? Replacements { get; private set; }` (set in `Run`), so
  the split tests drive a fresh `StreamRedactor(replacements, options.Matchers)` themselves. No assertion changes.

Fixtures (ingested; `{{tok}}` etc. substituted where the row says "token", otherwise the value is in the vault only and
found by its fingerprints; each row runs both ways, every fixture the row names substituted in the token way):
`tok` = `s3cr"et/va\lue`; `l2` = `caf` U+00E9 `-secret-` U+1F600; `ml` = `line-one` LF `line-two`; `sv` = `ab/cd`
(short); `w` = `u0041-secret-` U+00E9; `ov1` = `abcdefgh-1`, `ov2` = `fgh-1-ijklmn`.

| # | Child prints | `run` prints |
|---|---|---|
| R1 | `p="s3cr\"et\/va\\lue"` | `p="[REDACTED: tok]"` |
| R2 | `p="s3cr\u0022et/va\\lue"` | same |
| R3 | `p="s3cr\u0022et\u002Fva\u005Clue"` | same |
| R4 | `p="\u0073\u0033\u0063\u0072\"et/va\\lue"` | same |
| R5 | `p="\U00000073\U00000033\U00000063\U00000072\U00000022\U00000065\U00000074\U0000002F\U00000076\U00000061\U0000005C\U0000006C\U00000075\U00000065"` | same |
| R6 | `j="caf\u00e9-secret-\ud83d\ude00"` | `j="[REDACTED: l2]"` |
| R7 | `j="caf\u00E9-secret-\uD83D\uDE00"` | same |
| R8 | `j="caf\u00e9-secret-\uD83d\uDe00"` | same |
| R9 | `y: "caf\xe9-secret-\U0001f600"` | `y: "[REDACTED: l2]"` |
| R10 | `y: "caf\xE9-secret-\U0001F600"` | same |
| R11 | `y: "caf\u00e9-secret-\U0001F600"` | same |
| R12 | `y: "caf\xe9-sec\` LF `    ret-\U0001F600"` | `y: "[REDACTED: l2]"` |
| R13 | `m="line-one\nline-two"`, `m="line-one\r\nline-two"`, `m="line-one\u000Aline-two"` | `m="[REDACTED: ml]"` |
| R14 | `a=s3cr"et/va\lue b="s3cr\"et\/va\\lue"` | `a=[REDACTED: tok] b="[REDACTED: tok]"` |
| R15 | `s: "ab\/cd"` | `s: "[REDACTED: sv]"` |
| R16 | `s="\nab\/cd"` | `s="\n[REDACTED: sv]"` |
| R17 | `o="abcde\u0066gh-1-ijklmn"` (both values overlap in the view) | `o="[REDACTED: ov2]"` |
| R18 | `q="\\u0041-secret-\u00e9"` | `q="\\[REDACTED: w]"` |
| N1 | `x="xab\/cd"` (short value glued to `x`) | unchanged |
| N2 | `caf\\u00e9-secret-\\ud83d\\ude00` (escaped twice, R1) | unchanged |
| N3 | `caf\u00g9-secret-`, `\U00110000`, `\x`, `C:\Users\q` | unchanged |
| N4 | `\ud83d x \ude00 \ude00\ud83d` | unchanged, exit 0 |
| N5 | `\u0041\u0042` (no value `AB`) | unchanged |
| N6 | `caf\u00e9-secret-\ud83d\ude0` at the very end (incomplete) | unchanged (today's limit on incomplete occurrences) |

For every row, every fixture value's fixture name is used in the failure text, never the value. Every R row also
asserts that the test's own **reference decoder** (written in the test from this brief's grammar, not calling
`EscapeView`) applied to `run`'s output holds no fixture value.

**Split across reads.** For every row and both ways: drive `StreamRedactor(pty.Replacements, pty.Options.Matchers)`
(a) with the whole output in one chunk; (b) cut once at every index 1..n-1 (so at every boundary inside every escape:
the escapes are ASCII, so every byte boundary of an escape is a character boundary); (c) in chunks of one character;
`Flush` at the end. Each result equals the row's expected output. Failure text: row, way, cut index.

**One generated invariant.** `Run_EscapedSpellings_NeverShowAValue`: a deterministic generator (`new Random(528)`,
no clock) over the values `tok`, `l2`, `ml`, `sv`, `w`, each spelt between `k: "` and `"` by choosing per character
one of: raw (when the character is printable and not `"` or `\`), its short escape (when it has one), `\u` lower hex,
`\u` upper hex, `\x` (code point under 0100), `\U` lower or upper, and, for long values, one escaped line break
(`\` LF and 0-4 spaces) inserted between two code points at a random position. Each case runs in one chunk, at 3 random cuts, and (every 10th
case) in one-character chunks. Assert the output is `k: "[REDACTED: <name>]"`. Per-shape counters (each choice, the
line break, each value, each chunking) with a floor of 50 uses each; 2,000 cases. Break-it-once: make `Decode` leave
`\U` undecoded; the invariant must fail with a count of `\U` cases.

**Throughput.** In `RunRedactionThroughputTests`, add after the existing cases (so their random numbers are unchanged):
a matcher of case A's shape (200 x 16-64, 10 multi-line, drawn after the existing cases) wrapped in
`RunOutputMatcher.For(matcher, plaintext)` on the log and base64 texts, and on a new
`JsonText(rng)`: about 4 MB of JSON lines, each a log record whose message holds `\"`, `\n`, `\/` and a `\u00XX`
escape. Run `TSWAP_PERF=1 dotnet test TswapTests -c Release --filter Category=Perf --logger
"console;verbosity=detailed"` on this commit and the commit before Task 1, and put every throughput line in the report
(measured, not asserted). D3's targets (owner amendment 2026-11-07, `docs/superpowers/specs/2026-11-01-import-story-design.md:309-311`)
apply to the wrapped cases on log and base64 text; a miss is reported, never tuned away. The JSON case has no target yet
(owner question 4).

Key break-it-once checks for this task: revert `:353` to the plain `FingerprintStreamMatcher`; R1, R6, R9 and the
invariant must fail. Make `PendingFrom` ignore `IncompleteFrom` (`k` = window length); the split test must fail on R6
at a cut inside `\ude00`.

### Task 4: docs

- `docs/security-model.md`, "What `run` masks" (`:339-364`): a new row after the base64url row: "... JSON- or
  YAML-escaped (any mix of JSON's and YAML double-quoted escapes, either hex case, surrogate pairs, YAML's escaped line
  breaks), for `run`'s own values and every fingerprinted value | yes" with the footnote; the "no" row `:353` loses
  "JSON" (it keeps URL and hex encodings) and gains "escapes applied twice (a JSON string inside a JSON string)". Add to
  "Limits": decoding is once only; a malformed escape is left as it is; an escape cut off at the end of the output or
  at a prompt release shows as printed, like any incomplete occurrence.
- `docs/security-model.md:465`: "redacts every form it wrote" gains "and, since 0.3.5, any of them JSON- or YAML-
  escaped as a program re-serialising the file prints it".
- `docs/broker-threat-model.md:27`: "(this is also what `tswap run`'s output redaction covers)" becomes "(`tswap run`
  also masks it raw and JSON- or YAML-escaped)".
- No release notes here (the controller's version PR writes `docs/release-notes/v0.3.5.md`).
- New text passes `TswapTests/Docs/SpellingTests.cs`.

## Merging forward into main

`main` (25792a4 when this was written) has B4a, which reports eleven JSON spellings per filled value
(`origin/main:TswapCore/Markers/JsonMarkerFill.cs:392-412`, `Spellings`) through the same `Redact` call
(`origin/main:TswapCli/Commands/RunCommand.cs:222-228`), and a docs paragraph saying decoding is "a separate, later
change" (`origin/main:docs/security-model.md:347-357`).

- **Code: no textual conflict expected.** `main` changed `RunCommand.cs` only at `:222` (`Apply.ApplySecretsReporting`
  gained `source`); T77 changes `:253` and `:353`. `FingerprintStreamMatcher.cs`, `Redaction.cs`,
  `TswapCore/Fingerprints/`, `RecordingPty.cs` and `RunRedactionThroughputTests.cs` are unchanged on `main`. T77's new
  tests go through the `run` command seam and never call `Apply` directly, so `main`'s new parameter doesn't touch them.
- **B4a's spelling list: keep it (recommended).** It stays correct (each spelling is still a form `run` masks); it is a
  fast path matched in the raw stream by RedactingPty's plaintext matcher, which also covers R2's window that starts
  inside an escape; removing it would change B4a's pinned assertions (`JsonMarkerFillTests.Rows_AreTheSpellings`,
  `Spellings_Table`, `JsonMarkerCommandTests.Run_Json_MasksEachListedSpelling`). The merge adds one sentence to
  `Spellings`' doc comment: "Since T77, run also matches every escaped spelling through the decoded view; this list is
  a fast path." Removing it later is its own change.
- **#526's YAML lists: none.** T77 closes #526: the decoded view covers `\xNN`, `\uNNNN`, `\UNNNNNNNN` and the rest of
  YAML's escapes, so nothing is added to `main`'s YAML fill (`origin/main:TswapCore/Markers/MarkerFill.cs`).
- **Docs: one conflict, resolved by hand.** In `docs/security-model.md`, keep B4a's first sentences (the list of
  re-serialisers, as what the fill reports), replace from "Any other escaping is not masked" to "still not masked in
  those encodings." with: "Since 0.3.5 `run` also decodes JSON and YAML escapes in the output before matching, for its
  own values and every fingerprinted value, so another library's or option's escaping is masked too, except escapes
  applied twice.", and take T77's table rows.
- After the merge: the full `./runtests.sh`, with `JsonMarkerCommandTests`, `JsonMarkerFillTests` and T77's tests named
  in the merge report.

## Out of scope

- The broker's redactor (`BrokerRedactor`), `redact` and `tocomment`: separate matchers (owner questions 1 and 2).
- Escapes applied twice (R1), YAML's unescaped line folding inside double quotes, `\'` and other escapes outside the
  two grammars (JavaScript, Python and shell string literals), Python's `bytes` repr (`\xc3\xa9` as UTF-8 bytes), URL,
  hex, HTML entity and other encodings.
- Any change to RedactingPty (the fix is a tswap matcher on the 1.3.0 contract).
- Changing which values are short, which forms are listed, or any label.

## Owner questions

1. The broker's redactor has the same gap (it lists three JSON escapings, `BrokerRedactor.cs:203-212`). File it as a
   follow-up issue for 0.4.x (the byte-level redactor needs its own view), or fold it into 0.3.5?
2. `redact` (files and stdin) has the same gap. A follow-up issue reusing `EscapeView`, or leave `redact` as it is?
3. Escapes applied twice (R1, e.g. kubectl's `last-applied-configuration` annotation): a second decoded view would
   cover it at about one more scan per window with nested escapes. Follow-up issue, or accept as documented?
4. A throughput target for JSON-heavy output (Task 3's JSON case), or keep it measured only? Suggested: at least half
   of D3's log-text target (10 Mchars/s), reported, not asserted.

## Amendment history

- Round 0 (2026-12-08): first draft.
