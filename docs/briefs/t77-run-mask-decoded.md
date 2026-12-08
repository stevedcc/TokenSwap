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
- `TswapCore/Redaction.cs:23-56` (`Variants`); `TswapCore/Fingerprints/TokenBoundary.cs:46-76` (`IsDelimited`,
  `HoldOutsideWord`); `TswapCore/Fingerprints/LineEndingViews.cs:60`, `:106`, `:127` (the view builders' shape:
  text, view, `rawStart`, `rawEnd`) and `TswapCore/SecretMatcher.cs:92-113` (how a view hit maps back to a raw span);
  `TswapCore/Fingerprints/FingerprintScanner.cs`: `ScanState` `:199-226` (how a stream state carries the last window and
  checks the next one on its text), `Scan` with a state `:242-260`, `PendingFrom` `:407-447` (the per-class holds);
- RedactingPty 1.3.0 (`TswapCli/TswapCli.csproj:51`), its `IStreamMatcher` contract (the package's XML docs) and
  `RedactingPty/StreamRedactor.Matchers.cs` at tag `v1.3.0` of the RedactingPty repo: the hold is the minimum of the
  plaintext and every matcher's `PendingFrom` (`:87-95`), pulled back to the start of any occurrence straddling it and
  off a split surrogate pair (`:97-120`); a matcher's match longer than its `MaxMatchLength` throws (`:154-158`); the
  plaintext hold is the exact proper-prefix rule (`:171-189`); overlapping occurrences merge into one run with the
  longest one's raw span, then the leftmost (`:208-241`); and `RedactingPty/RedactionRelay.cs:5-50`: a redactor or
  matcher that throws makes the runner write `[output truncated: redaction failed]` once, write nothing more, and
  rethrow after the child exits (the fail-closed path this brief uses for over-long escaped line breaks, D8);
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
rebase. No message, test failure text or log line contains a secret value or a fixture value: tests over output that
could hold a value assert with `Assert.True(condition, message)`, the message naming the row, the way, the cut and the
fixture name, never `Assert.Equal` over output text (its failure message prints the actual text). Stop and report when the brief can't be built as written. **No existing test's
assertion changes** (none is expected to: the run command still passes one matcher, two with the Windows title
matcher, so `RunVaultRedactionTests.cs:60` and `RunWindowsConsoleTests.cs:117,129` hold; if any assertion fails, stop
and list it).

**Platforms.** The new code and tests are text only and platform-neutral; they run in the unit suite on every CI
platform. On Windows `run` still passes two matchers (this one and `TerminalTitleMatcher`), as
`RunWindowsConsoleTests.cs:117` pins.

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
this brief changes `run` only; both have the same class of gap, filed as #537 (broker) and #538 (`redact`).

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
ns-hex-digit). `\xNN` is the **code point** U+00NN, not a byte. A line break is CR LF, CR or LF ([24]-[28]).

**Escaped line breaks** (section 7.3.1, [112] s-double-escaped:
`s-white* c-escape b-non-content l-empty(n,FLOW-IN)* s-flow-line-prefix(n)`, inside [113] s-double-break): a `\` at the
end of a line is dropped with its line break; white space before the `\` is kept; each following empty line gives one
line feed; the leading white space of the continuation line ([69] s-flow-line-prefix: all of it, any length) is
dropped. Read strictly, [115] wants a non-space character after each break, but the real parsers also join **stacked**
escaped breaks. PyYAML 6 on this machine (2026-12-08): `"a\` LF ` \` LF ` b"` gives `ab`; `"a\` LF + 300 spaces +
`b"` gives `ab`; `"ab\` LF LF `  cd"` gives `ab` LF `cd`; `"ab\` CR LF `cd"` and `"ab\` CR `cd"` give `abcd`;
`"a\` LF `  \` LF LF `  b"` gives `a` LF `b`. The decoder follows the parsers.

**The decoder** (`EscapeView`, Task 1) reads arbitrary output, not a document: any number of escapes, adjacent or not,
in any mix of the two formats and of hex cases, escapes outside any string, text that only looks escaped (`C:\new`
decodes `\n`). It never refuses. Its rules, applied left to right from a known start state (D3):
- **Escapes.** Each escape above gives its unit(s); `\uXXXX` gives its code unit as it is (a surrogate included, so
  adjacent high and low units form a pair and a lone one stays lone); `\UXXXXXXXX` at or above 10000 gives the pair,
  below it one unit (D800-DFFF included); both units of a pair map to the whole escape.
- **Escaped-break runs.** A `\` followed by a line break starts a **run**. The run then takes, repeatedly: spaces and
  tabs (dropped); a line break (an empty line: one LF unit, mapped to that break); or a `\` followed by a line break
  (another escaped break: dropped). It ends before the first character that is none of these. The whole run, however
  long and however many breaks it stacks, is one run; the only units it gives are the LFs of its empty lines.
  **Also an escaped break: `\` followed by NEL (U+0085), LS (U+2028) or PS (U+2029)**, at the start of a run or
  stacked inside one. YAML 1.2.2 does not count them as line breaks, but PyYAML (`yaml/scanner.py`, which tests
  `'\r\n\x85\u2028\u2029'` for a break) and libyaml (`yaml_private.h`, `IS_BREAK`) do: PyYAML 6 here reads
  `"ab\` LS `cd"` and `"ab\` NEL `  cd"` as `abcd`. Inside a run they also end an empty line, as those parsers'
  `scan_line_break` does: NEL gives an LF unit, LS and PS give themselves (PyYAML 6 here: `"a\` LF NEL `b"` is `a` LF
  `b`, `"a\` LF LS `b"` is `a` LS `b`). Following the parsers can only add masking.
- **Everything else** stays as it is: a `\` followed by any other character, by `x`/`u`/`U` without enough hex digits,
  or `\U` above 10FFFF keeps the `\` as itself and decoding resumes at the next character (`\u12\u00e9` gives `\u12`
  then U+00E9).
- **Once.** A decoded `\` never starts another escape (`\\u0041` gives `\u0041`, six characters). Escapes applied
  twice are #539.
- Unescaped line folding inside double quotes (a raw line break read as a space, [74] s-flow-folded) is not decoded:
  it needs to know the text is inside a double-quoted scalar (Out of scope).

Decoding text that was not meant as escapes can only add masking where the decoded text holds a value (masking extra is
accepted; printing a value is not).

## Design decisions

**D1. A decoded view, matched by the same matchers, mapped back.** For each window, `run` builds a view: the window
decoded from its start state (D3), and for each view unit the raw span `[rawStart, rawEnd)` it came from (a literal
character: itself; a decoded unit: its whole escape; an empty line's LF: its break). It runs, over the view,
(a) a copy of `run`'s fingerprint matcher (every fingerprinted vault value, `:discarded` ones and the short forms
included) and (b) `run`'s long plaintext replacements, and reports each hit `[s, s + n)` as the raw match
`[rawStart[s], rawEnd[s + n - 1])` with the hit's label. **Order:** the raw matcher's matches first, then the views'
(in start-state order); RedactingPty merges overlapping occurrences into one run labelled by the **longest raw span**,
then the leftmost, then the earlier report (`:208-241`), so on equal spans (a value `a\nb` printed raw whose decoded
view is another value `a` LF `b`) the raw match's label wins, and an escaped value can label a run over a shorter
plain one. A hit is never widened past the raw spans of its own first and last units: the only extra masking is the
rest of an escape whose unit the hit starts or ends inside (a `\U` pair cut in half). A hit whose first unit began
before the window (in the carried state, D3) is handled by how the window was reached:
- **In a continuing stream** (the state came from a candidate after a `PendingFrom`), it is not reported: such an
  occurrence started before RedactingPty's hold, so the previous window masked it or holds it.
- **After a `Release` or `Flush`** (the state came from `h = len(P)`), it is reported **clamped to raw 0**:
  `[0, rawEnd[s + n - 1])`. The part printed before the release stays printed (today's input-wait limit on incomplete
  occurrences), and the rest of the value is masked. The clamped span covers only units of the hit itself, so it masks
  only text the view reads as part of a value; on a wrong state (a new stream on a reused thread) it can only add
  masking.

**D2. Eligibility is today's.** The same values and forms as today (`RunCommand.cs:193-208`, the file forms
`:222-228`, the fingerprint sets `:344-353`): long values anywhere, short values (`Validation.ShortValueLength`, under
8) only where delimited (`TokenBoundary.IsDelimited`), judged on the view's neighbours, the view's start counting as a
boundary as a raw window's does. So `"x\nabc"` masks a short `abc` (a line feed before it), and `"xab\/cd"` doesn't
mask a short `ab/cd` (glued to `x`). No new value, form or label.

**D3. The start state comes from the previous window (left context).** RedactingPty's next window is the previous
window from its hold `h` on, plus the new chunk (`:82-120`); `h` can land anywhere, inside an escape or a run, or after
the first `\` of a `\\`. So the composite keeps, per thread (one stream per thread in every 1.3.0 runner, as
`FingerprintStreamMatcher`'s scan states assume), an **escape state**: the previous window's text `P`; for each start
state `P` was decoded from, its **state codes** (one int per raw index of `P` and one for its end, recorded by
`EscapeView.Decode` in the same pass that builds the view, D6's gate aside); whether every code is `Text`
(`AllText`); and the result of the last `PendingFrom` on `P` (`-1` when none). For a new window `W`:
1. **Candidates for `h`.** After a `PendingFrom` on `P` returned `p`: every `h` in `[0, p]` with `P[h..]` a prefix of
   `W` (RedactingPty's hold is never after `p`), found in one pass with the prefix function of `W` over `P`. After a
   `FindMatches` with no `PendingFrom` (`Release` or `Flush` resolved `P`, which RedactingPty then empties, `:63-80`,
   `:124-132`): `h = len(P)`. No state, or no candidate: none.
2. **Start states.** For each candidate and each of `P`'s start states, the state at `h` is looked up from the recorded
   code (`EscapeView.StateFromCode`): `Text`, `InEscape` with the escape's characters before `h` (at most 9, a lone
   `\` included: the window starts after the first `\` of a `\\`), or `InRun` (with whether its last character was a
   CR, so an LF that completes a CR LF split across the two windows is not read as an empty line). **`Text` is always
   added** (a fresh start: a new stream on a reused thread, or a candidate set that missed the true `h`). Deduplicated.
   Normally one state.
3. **Cap.** More than `MaxStartStates` = 16 distinct states (defence in depth: states differ by their carried string;
   the carries consistent with one `W` are `\`; `\x`, `\u`, `\U`; then the hex-prefixed ones of lengths 3 to 9, and an
   `InRun` state can't coexist with a hex prefix, so at most 16 states arise, GLM r3's count, and the cap is unreachable;
   only row S1's seam exercises it) throws `InvalidOperationException("Too many escape decoding states in one window of output; redaction stopped.")`
   (no output text), the fail-closed path of D8.
4. **Views.** One view of `W` per distinct start state. `InEscape` decodes the carried characters followed by `W` (the
   completed unit maps to `[0, end)` in `W` and is marked as begun before the window, D1); `InRun` continues the run.
   Hits of all views are reported, deduplicated by start, length and label. A state that is not the true one can only
   add masking.

**Cost:** the prefix function is O(len(P) + len(W)); each candidate's lookup is O(1); `W`'s views and their codes cost
O(S len(W)) for its `S` start states; `P`'s codes were recorded when `P` was decoded (O(S_P len(P)), paid once). So a
window costs **O((1 + S) len(W) + S_P len(P))** plus one scan of each view per inner matcher, with `S`, `S_P` at most 16.
`FindMatches(W)` computes the start states, decodes `W` per state and records `W`, its codes and `AllText` as the new
`P`; `PendingFrom(W)` reuses them when its window equals that `P` (checked on the text, as `ScanState` does) and
records its result. The state holds output text and codes (as `ScanState` does) until `Dispose` clears it.

**D4. Streaming: what `PendingFrom` holds.** Per start state of `W`:
1. `k` = the start of a **trailing incomplete escape**: a `\` (in that state's decoding) followed to the window's end
   by nothing; by `x`, `u` or `U` and fewer hex digits than it needs; or by a complete `\u` or `\U` escape of a **high**
   surrogate (D800-DBFF) ending exactly at the window's end (its low half may follow). Otherwise `k` = `len(W)`. A
   trailing run is **not** incomplete: a run gives no unit except its empty lines' LFs, which the view already holds,
   and the next window continues it from the carried `InRun` state (D3).
2. The view of `W[..k]`; `q` = the minimum of the decoded fingerprint copy's and the plaintext forms matcher's
   `PendingFrom` over it, mapped to raw as `rawStart[q]` (`0` for a unit begun before the window), or `k` when `q` is
   the view's length. Since `rawStart[q] <= k`, the result is never after the incomplete escape: a value whose next
   unit is still being written is held from its first unit.

The composite's result `p` is the minimum of the raw `FingerprintStreamMatcher.PendingFrom(W)` and each start state's
result; then D8's T2 is checked. Every step reads only the text and the inner matchers' holds; the fingerprint holds
stay text-and-quantised (`FingerprintScanner.cs:34-41`) and the plaintext hold is the exact proper-prefix rule
RedactingPty already applies to the same strings (`:171-189`), so no new timing channel.

**D5. `MaxMatchLength`, a real bound.** Let `R` = `EscapeView.BreakRunLimit` = 65,536 and `m` = `max(copy.MaxMatchLength,
forms.MaxMatchLength)` (view units). A view unit comes from at most 10 raw characters (`\UXXXXXXXX` for a BMP unit).
Between two consecutive units of a view there is at most one run's dropped characters (two runs with no unit between
them are one run, by the decoder's rule). So a hit of `n <= m` units that spans **no run longer than `R` raw
characters** covers at most `10n + R(n - 1)` raw characters. The composite's `MaxMatchLength` is
`max(raw.MaxMatchLength, 10m + R(m - 1))`, computed in `long` and clamped to `int.MaxValue`. Only a hit that spans a
run longer than `R` can exceed it, and then D8's T1 throws before RedactingPty sees the hit.

**D6. Gate and cost.** View work is skipped, and the composite returns exactly the raw matcher's matches and hold, only
when **every candidate start state is `Text`** (D3 step 2, before `Text` is added) and `W` **holds no escape** (no `\`
followed by a character from the start set `0 a b t TAB n v f r e SPACE " / \ N _ L P x u U CR LF NEL LS PS`, and no
`\` as its last character). The states are known before the decision: when `P`'s codes are `AllText` (always so for a
`P` that held no `\` and started from `Text`) every candidate is `Text` without the prefix-function pass; otherwise
step 1 runs first. A `P` with no `\` can still end inside an escape or a run carried from the window before it, so the
gate never looks at `P`'s text alone. A gated `W` (no escape, every state `Text`) records `AllText` without decoding.
Otherwise each start state costs one decode and one scan per inner matcher. View and code buffers are rented from
`ArrayPool` and returned in a `finally` with `clearArray: true` (a view can hold a value in clear).
`RunRedactionThroughputTests` measures it (Task 3).

**D7. Malformed escapes fail closed.** A malformed or unknown escape stays literal in the view, so the view still holds
every character the raw output holds there, and the raw matchers still see the raw text: no value masked today stops
being masked. A trailing incomplete escape is held (D4) until it completes or the stream ends; at `Flush` or `Release`
it is decoded literally (it names no character), as today's limit on incomplete occurrences says (N6). A carried
`InEscape` state that `W` does not complete as an escape gives its carried characters as literal units with `rawStart`
-1 and `rawEnd` 0 (D1 never reports a hit starting on them); carried characters that `W` leaves still incomplete at its
end are literal units too.

**D8. Long escaped-break runs and the held tail: fail-closed truncation (rulings 1 and 3 of rounds 1 and 2).** A run may
be any length (the parsers accept it, so a value split by it must never print), and the decoder decodes it whole.
`R` = 65,536 (64 KiB) keeps ordinary output, including whitespace runs far longer than any emitter writes, flowing;
the held tail stays bounded. Let `H` = `R + 10 * (m + 512)` (`m` as in D5; 512 = the scanner's 256-quantised cap slack
plus `TokenBoundary.WordHoldLimit`, 256): the most this matcher ever holds. The composite **throws**
`InvalidOperationException($"Escaped line break longer than {EscapeView.BreakRunLimit} characters inside or after a possible secret value; redaction stopped.")`
(no output text) in exactly these cases:
- **T1.** `FindMatches` finds a view hit whose raw span is longer than the composite's `MaxMatchLength` (possible only
  when it spans a run longer than `R`).
- **T2.** In `PendingFrom`, after `p` is computed: for **any** start state's view, the raw characters of escaped-break
  runs (in that view's own decoding) inside `W[p..]` number more than `R`; or `len(W) - p > H`.
**The bound.** Without runs, the inner matchers hold at most `m + 512` view units (the quantised caps and the word hold),
each from at most 10 raw characters; T2 allows at most `R` raw characters of runs on top. So this matcher's own hold
never passes `H`. RedactingPty may pull its hold back to the start of a complete occurrence straddling it (`:97-120`);
such an occurrence spans at most `10m + R` raw characters (T2 counted its runs while it formed), so a stream's held
tail stays under `2H` and its window under `2H` plus one chunk. The `len(W) - p > H` clause of T2 is a net that the run
count already implies; it is pinned only through `HeldTailLimit` (row T4), no row reaches it. Transient work buffers
(views and state codes, up to 16 per window) scale with the window: with a large value fully escaped and many states,
crafted output can take hundreds of MB for one window, bounded and freed after it. On a T1 or T2 throw,
RedactingPty's relay writes `[output truncated: redaction failed]`, writes nothing more, and rethrows after the child
exits (`RedactionRelay.cs:5-50`); `run` prints the error after the child's warnings, as for any redaction failure
(`RunVaultRedactionTests.Run_MatcherFailure_WarningsAfterTheChildStillPrinted`).

**What this means for output (stated honestly):**
- A run of up to 64 KiB, stacked or not, never stops the output: a value split by it is masked, and output without a
  value near it prints unchanged (rows X1, X2, R20).
- A value split by a run longer than 64 KiB **across reads** (a window ends inside the run while a possible value
  prefix is held) stops the output (row X3): the parsers would read the value, and holding more is what the bound
  forbids. Delivered whole in one window it is masked (row T1b) unless the hit passes `MaxMatchLength` (T1).
- **The one remaining false truncation:** a `\`, a line break and then more than 64 KiB of white space with no value
  near it, arriving across reads, **stops the output when the vault holds a fingerprinted value with white space in it** (a passphrase, a PEM
  key: the scanner's free class then holds the last `cap - 1` characters of the view, 255 for the fixtures,
  `FingerprintScanner.cs:425-440`, which
  the scanner can't tell from a value prefix without breaking its quantised, text-only hold). Without such a value it
  prints unchanged (rows X4, X4b). No emitter writes such a run; it is documented as a Limit.

**Residuals (documented, not fixed):** escapes applied twice (#539); YAML's unescaped line folding inside double quotes
(plain or double-quoted) and YAML single-quote doubling, which the controller's follow-up issue to #526 covers;
everything under "Out of scope".

## Tasks

Notation in every table below: the output is the characters the child prints, so `\n`, `\u00e9` or `\"` are a
backslash followed by letters, digits or a quote; `LF` is a real line feed U+000A, `CR` a real carriage return U+000D,
`SP` a space, `Uxxxx` one UTF-16 code unit. Write the fixtures as the "Escapes survive the file tool" paragraph says.

### Task 1: the escape view (`TswapCore/Fingerprints/EscapeView.cs`)

Test first: `TswapTests/EscapeViewTests.cs`; run it, quote the failure, then write the code.

```csharp
namespace TswapCore.Fingerprints;
public enum EscapeStateKind { Text, InEscape, InRun }
/// The decoder's state between two characters: Carried is the escape's characters so far (InEscape, at most 9);
/// AfterCr is whether an InRun's last character was a CR.
public readonly record struct EscapeState(EscapeStateKind Kind, string Carried, bool AfterCr)
{
    public static readonly EscapeState Start = new(EscapeStateKind.Text, "", false);
}
/// Brief T77 (#528): JSON (RFC 8259) and YAML 1.2.2 double-quoted escapes and escaped-break runs, decoded once, with
/// each view unit's raw span.
public static class EscapeView
{
    public const int MaxRawPerUnit = 10;     // \UXXXXXXXX for one BMP unit
    public const int BreakRunLimit = 65_536; // D5, D8
    public static bool HoldsEscape(ReadOnlySpan<char> text);                                   // D6's gate
    /// Decodes text from start; returns the view's length (at most start.Carried.Length + text.Length). A unit begun
    /// in start.Carried has rawStart -1 and rawEnd its end in text (rawEnd 0 for a carried character left literal, D7).
    /// stateCodes (length text.Length + 1) gets the decoder's state before each raw index and at the end, encoded as
    /// 0 Text, 1 InRun, 2 InRun with AfterCr, 3 + e InEscape whose escape began at raw index e of text, -1 InEscape
    /// continuing start.Carried. Returns allText: whether every code is 0.
    public static int Decode(ReadOnlySpan<char> text, EscapeState start, Span<char> view, Span<int> rawStart, Span<int> rawEnd,
        Span<int> stateCodes, out bool allText);
    /// The state a code stands for at index (O(1) apart from building Carried, at most 9 characters).
    public static EscapeState StateFromCode(ReadOnlySpan<char> text, EscapeState start, int index, int code); // D3 step 2
    /// Convenience for tests: Decode, then StateFromCode at index (O(len(text))).
    public static EscapeState StateAt(ReadOnlySpan<char> text, EscapeState start, int index);
    public static int IncompleteFrom(ReadOnlySpan<char> text, EscapeState start);            // D4 step 1
    /// The raw [start, end) of every escaped-break run in text (a run continued from start begins at 0).
    public static void Runs(ReadOnlySpan<char> text, EscapeState start, List<(int Start, int End)> runs); // D8
}
```

| `Decode` input (from `Start` unless named) | View (units) | Raw spans |
|---|---|---|
| `a\"b` | `a " b` | `[0,1) [1,3) [3,4)` |
| each of `\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t` | its one unit | `[0,2)` |
| each of `\0 \a \v \e \N \_ \L \P`, `\` SP, `\` TAB | U0000 U0007 U000B U001B U0085 U00A0 U2028 U2029 U0020 U0009 | `[0,2)` |
| `\u00e9` and `\u00E9` | U00E9 | `[0,6)` |
| `\ud83d\ude00`, `\uD83D\uDE00`, `\uD83d\uDe00` | UD83D UDE00 | `[0,6) [6,12)` |
| `\U0001F600`, `\U0001f600` | UD83D UDE00 | `[0,10) [0,10)` |
| `\U000000E9` | U00E9 | `[0,10)` |
| `\xe9`, `\xE9` | U00E9 | `[0,4)` |
| `\ud83d` SP `x` | UD83D SP x | lone high kept |
| `\ude00\ud83d` | UDE00 UD83D | lone units kept, reversed |
| `\uDC00`; `\U0000D800` | UDC00; UD800 | `[0,6)`; `[0,10)` |
| `ab\` LF SP SP SP `cd` | `a b c d` | `c` `[7,8)`, `d` `[8,9)` |
| `ab\` LF, 300 SP, `cd` | `a b c d` | `c` `[304,305)`: a run of any length is decoded |
| `a\` LF, 10 SP, `\` LF, 10 SP, `b` (stacked) | `a b` | `b` `[25,26)` |
| `a\` LF SP SP `\` LF LF SP SP `b` | `a LF b` | the LF `[7,8)` (the empty line's break) |
| `ab\` CR LF LF SP SP LF SP `cd` | `a b LF LF c d` | the LFs `[5,6)` and `[8,9)` |
| `ab\` CR `cd`; `ab\` CR LF `cd` | `a b c d` | a lone CR is a line break |
| `x` SP `\` LF `y` | `x SP y` | white space before `\` kept |
| `\\u0041` | `\ u 0 0 4 1` | `[0,2)` then one each: decoded once |
| `\u12\u00e9` | `\ u 1 2 U00E9` | malformed `\u12` literal |
| `\q`, `\x4G`, `\U00110000`, `\uZZZZ` | as written | each character itself |
| `\` alone | `\` | literal |
| `0020ab` from `InEscape("\u")` | U0020 `a b` | U0020 `rawStart` -1, `rawEnd` 4; `a` `[4,5)` |
| `\u0041` from `InEscape("\")` | `\ u 0 0 4 1` | `\` `rawStart` -1, `rawEnd` 1: the window started inside `\\` |
| SP SP `\` LF SP `b` from `InRun` | `b` | `[5,6)` |
| LF `b` from `InRun` with `AfterCr` | `b` | the LF completes the CR LF |
| LF `b` from `InRun` without `AfterCr` | LF `b` | an empty line |
| `ab\` NEL `cd`; `ab\` LS `cd`; `ab\` PS SP SP `cd` | `a b c d` | NEL, LS, PS after a `\` are escaped breaks |
| `a\` LF NEL `b`; `a\` LF NEL SP SP `b` | `a` LF `b` | an empty line ending in NEL gives an LF unit, mapped to the NEL |
| `a\` LF LS `b` | `a` LS `b` | an empty line ending in LS gives LS |
| `41` from `InEscape("\u00")` | U0041 | `rawStart` -1, `rawEnd` 2 |
| `zz` from `InEscape("\u00")` | `\ u 0 0 z z` | carried literal units `rawStart` -1, `rawEnd` 0 (D7); `z` `[0,1)` `[1,2)` |
| `0` from `InEscape("\u0")` | `\ u 0 0` | still incomplete at the end: all literal, the carried three `rawStart` -1 |

| `stateCodes` input | Codes (one per raw index, then the end) |
|---|---|
| `x\u0020ab` from `Start` | `0 0 4 4 4 4 4 0 0 0` (the escape began at raw index 1: code 3 + 1) |
| `a\` CR `b` from `Start` | `0 0 4 2 0` (inside the escape after `\`, then `InRun` with `AfterCr`) |
| `\u0` from `InEscape("\")` | `-1 0 0 0` (the carried escape `\\` completes at index 1) |

`allText` is true for `abc` from `Start` and false for each row above.

| `StateAt(text, Start, index)` | State |
|---|---|
| `x\u0020ab`, 1 / 2 / 4 / 7 | `Text` / `InEscape("\")` / `InEscape("\u0")` / `Text` |
| `a\\b`, 2 / 3 | `InEscape("\")` / `Text` |
| `a\` LF SP SP `b`, 3 / 4 / 5 | `InRun` / `InRun` / `InRun` |
| `a\` CR, 3 | `InRun` with `AfterCr` |

| `IncompleteFrom(text, Start)` | Result |
|---|---|
| `ab\`; `ab\u`, `ab\u0`, `ab\u00`, `ab\u00e` | 2 |
| `ab\u00e9`; `ab\uD83D\uDE00`; `ab\uDE00` | text length |
| `ab\uD83D`; `ab\U0000D83D` | 2 (a high surrogate at the end) |
| `ab\x`, `ab\x4`, `ab\U`, `ab\U0001F60` | 2 |
| `ab\uZ`, `ab\xG` | text length (malformed) |
| `ab\` CR; `ab\` LF SP SP SP | text length (a run is never incomplete, D4) |
| `ab\\`; `ab\\\` | 4; 4 |
| `0` from `InEscape("\u0")` | 0 |

`Runs`: `a\` LF + 5000 SP + `b` gives one run `[1,5003)`; the stacked row above gives one run `[1,25)`; `a\` LF SP `b\`
LF SP `c` gives two. `HoldsEscape`: true for `x\n`, `\"`, `a\`, `\` LF, `\` NEL; false for `abc`, `C:\q`, `a\zb`.

Break-it-once: make `\x` take upper-case hex only (the `\xe9` row must fail); drop the high-surrogate rule (both
`ab\uD83D` rows must fail); end a run at a second `\` (the stacked row must fail); ignore `AfterCr` (the CR LF split
row must fail); drop NEL, LS and PS as escaped breaks (the NEL row must fail); record code 0 inside escapes (the
`x\u0020ab` codes row must fail).

### Task 2: the composite matcher (`TswapCli/RunOutputMatcher.cs`, `TswapCli/PlaintextFormsMatcher.cs`)

Test first: `TswapTests/RunOutputMatcherTests.cs`; run it, quote the failures, then write the code.

```csharp
/// Brief T77: run's one matcher: today's FingerprintStreamMatcher on the raw window, plus D1's views.
internal sealed class RunOutputMatcher : IStreamMatcher, IDisposable
{
    public static RunOutputMatcher For(FingerprintStreamMatcher raw, IReadOnlyList<StreamReplacement> longForms);
    internal static RunOutputMatcher For(FingerprintStreamMatcher raw, IReadOnlyList<StreamReplacement> longForms,
        int maxStartStates);                                                              // test seam for D3's cap (16)
    public int MaxMatchLength { get; }                                                    // D5
    internal int HeldTailLimit { get; }                                                   // D8's H
    public void FindMatches(ReadOnlySpan<char> window, ICollection<StreamMatch> matches); // raw, then D1/D3; D8 T1
    public int PendingFrom(ReadOnlySpan<char> window);                                    // D4; D8 T2
    public void Dispose();                    // disposes raw and the decoded copy, clears every thread's escape state
}
/// Every ordinal occurrence of each long form, anywhere; PendingFrom is the exact proper-prefix rule.
internal sealed class PlaintextFormsMatcher : IStreamMatcher { public PlaintextFormsMatcher(IReadOnlyList<StreamReplacement> forms); ... }
```
- `FingerprintStreamMatcher` gains `internal FingerprintStreamMatcher SharingScanners()`: a new instance over the same
  scanners, short forms and holds, with its own `ThreadLocal` scan states (the view's text differs from the raw
  window's), disposed separately. The scanners are built once. Several views of one window share the copy's
  per-thread scan state; that state is checked on the text (`FingerprintScanner.cs:242-260`), so sharing costs time,
  never correctness.
- The escape state (D3) is a `ThreadLocal` with `trackAllValues: true`, like the scan states; `Dispose` clears them.

Tests build `FingerprintStreamMatcher.For` over synthetic `RecordMetadata` as `RunRedactionThroughputTests.cs:107-114`
does, keys from `RandomNumberGenerator`. **Rows marked "empty index" use `FingerprintStreamMatcher.For(new
VaultMetadata([], 0, 0, []), keys, shortForms)`**: no fingerprinted value, so the scanner holds nothing and only the
forms' exact-prefix hold and D4 decide (with any fingerprinted single-line value, the scanner's own hold of the
trailing run, `FingerprintScanner.cs:420-425`, covers these cases and the rows would prove nothing). `F` is 300
characters of filler that starts with `# ` (no form, base64 form or short form of any fixture begins with `#`, so the
first characters are never held for a fixture reason), then lower-case words from a fixed list and spaces, no `\`, no
fixture value. `l3` = `caf` U+00E9 `-sec` LF `ret-x`; `v` = LF `hello world` (a value that starts with a line break and
holds a space, MiMo r2's worked leak).

| # | Set-up (empty index unless named) | Call | Outcome |
|---|---|---|---|
| P1 | form `tok` | `PendingFrom(F + "p=s3cr\"et\/va\\lu\u006")` | at most `len(F) + 2` |
| P2 | form `l2` | `PendingFrom(F + "p=caf\u00e9-secret-\ud83d")` | at most `len(F) + 2` |
| P3 | form `l3` | `PendingFrom(F + "y: \"caf\xe9-sec\` LF LF`)` | at most `len(F) + 4` |
| P4 | form `tok` | `PendingFrom(F + "q=x y")` | `len(W)` (nothing pending) |
| C1 | short form `ab` | `FindMatches(P)`, `PendingFrom(P)` = `p`, with `P` = `F + "x \u0020ab "` + `F`; then `W` = `P[h..] + "z"`, `h` = the index of the first `0` of `\u0020` (it is below `p`) | `FindMatches(W)` reports `[4, 6)` labelled `ab` |
| C2 | form `w` | as C1 with `P` = `F + "q=\"\\u0041-secret-\u00e9\""` + `F`, `h` = the index after the first `\` of `\\` | a match starting at 1 and ending after `\u00e9`, labelled `w`; none starting at 0 |
| C3 | short form `ab` | `FindMatches(P)` only (a `Release`), `P` = `F + "x\u00"`; then `W` = `"20ab z"` | `FindMatches(W)` reports `[2, 4)` labelled `ab` |
| C4 | short form `ab` | `FindMatches(P)`, `PendingFrom(P)` with C1's `P`, then a `W` that continues no candidate (`"ab z"`, a new stream) | `[0, 2)` reported: a fresh start |
| C5 | short form `ab` | three windows, each `FindMatches` only (two `Release`s): `F + "q\u00"`, then `"2"`, then `"eab z"` (the second window holds no `\` but ends inside the escape `\u002e`, a non-word `.`) | the third `FindMatches` reports `[1, 3)` labelled `ab` |
| C6 | form `v` | `F + "k: \` LF LF + 8,000 SP + `hello world\""` through `new StreamRedactor(forms, [composite])` in 4096-character chunks | output equals the input with `[REDACTED: v]` from the empty line's LF to the `d` |
| C7 | form `Abcdefgh` | as C1 with `P` = `F + "x \u0041bcdefgh "` + `F`, `h` = the index of the first `4` of `\u0041` | `FindMatches(W)` reports nothing: the hit begins in the carried escape (D1) |
| C8 | form `Abcdefgh` | `FindMatches(P)` only (a `Release`), `P` = `F + "x \u00"`; then `W` = `"41bcdefgh z"` | `FindMatches(W)` reports `[0, 9)` labelled `Abcdefgh` (clamped, D1) |
| S1 | short form `ab`, `maxStartStates: 1` | C3's calls (its `W` has two states: `InEscape` and the added `Text`) | `InvalidOperationException` with D3's exact cap message |
| M1 | form `tok` | `FindMatches` on `tok` spelt as 14 `\U000000NN` escapes | one match, 140 long; `MaxMatchLength` is at least `10*14 + 65536*13` |
| M2 | form `abcdefgh` | `abcd`, then nine stacked breaks each `\` LF + 253 SP, then `efgh`, through `StreamRedactor` in one chunk | masked, no exception (the run is 2295 long) |
| M3 | a form of 8,000,000 characters | `RunOutputMatcher.For` | `MaxMatchLength == int.MaxValue`, no exception |
| T1 | form `abcdefgh` | `abcd\` LF + 460,000 SP + `efgh` through `StreamRedactor` in one chunk (over `MaxMatchLength`, 458,832) | `InvalidOperationException` with D8's exact message (built from `BreakRunLimit`) |
| T1b | form `abcdefgh` | `abcd\` LF + 70,000 SP + `efgh` in one chunk | masked, no exception |
| T2 | form `abcdefgh` | `PendingFrom(F + "x=abcd\` LF + 70,000 SP)` (hold before the run) | D8's exception |
| T2b | form `v` | `PendingFrom(F + "k: \` LF LF + 70,000 SP)` (the hold lands on the empty line's LF, inside the run) | D8's exception |
| T3 | form `abcdefgh` | `PendingFrom(F + "x=q \` LF + 70,000 SP)`; `FindMatches` on `x \` LF + 70,000 SP + `y` | no exception (nothing held; no hit spans the run) |
| T4 | form `abcdefgh` | `HeldTailLimit` | `65536 + 10 * (8 + 512)` |
| G1 | `tok` fingerprinted, form `tok` | `FindMatches` and `PendingFrom` on `F + "abc def"` | exactly the raw `FingerprintStreamMatcher`'s matches and hold |
| G2 | form `abcdefgh` | `PlaintextFormsMatcher.PendingFrom` on `F + "abcd"` / `F + "xyz"` | `len(W) - 4` / `len(W)` |

Break-it-once (each must fail): compute D4 step 2 over all of `W` instead of `W[..k]` (P1); decode runs as literal text
(P3); always start from `EscapeState.Start` (C1, C2, C3); treat "no `PendingFrom` since the last `FindMatches`" as no
candidate (C3); gate on `P`'s text instead of the candidate states (C5, C6); report hits that begin in the carried
escape (C7); drop the clamp after a `Release` (C8); remove the state cap (S1); compute `MaxMatchLength` with `R(m - 1)` left out (M2 then throws); remove the
T1 check (T1 then throws RedactingPty's message, not D8's); remove the T2 check (T2, T2b); count runs only when `p`
lies before the run's start, round 1's rule (T2b).

**The split matrix at matcher level (empty index).** For rows R1-R12d of Task 3 (they name `tok` or `l2`; R12d fed as `\` CR LF): the
row's output between `F` and `F`, the value's `Redaction.Variants` as forms (both the `StreamRedactor`'s replacements
and `RunOutputMatcher.For`'s long forms, as `run` passes them), through `new StreamRedactor(forms, [composite])`:
(a) in one chunk; (b) cut once at every index inside the row's output and at 5 indices in each `F`; (c) in chunks of
one character; `Flush` at the end. For each run: `Assert.True` that the concatenated pieces equal the row's expected
output between the two `F`s; that the text emitted before the row's first character (every earlier piece plus the
receiving piece's prefix, concatenated) is not empty, skipped for N rows (text before the value was emitted, so the
hold was exercised); that the label appears in the pieces before the `Flush` piece (the value was emitted before the end). The
message names the row, the way (a/b/c) and the cut. Break-it-once: drop the `k` of D4 (step 1 returns `len(W)`); R6 must
fail at a cut inside `\u00e9`.

### Task 3: `run` uses it, end to end

Test first: `TswapTests/RunEscapedOutputTests.cs` (the `RunVaultRedactionTests` shape: `FleetMachine`,
`InitRecordVault`, `ingest`, `RecordingPty`); run it, quote the failures, then change `RunCommand.cs`:
- `:253` the variable becomes `RunOutputMatcher? matcher`; `:353` becomes
  `matcher = RunOutputMatcher.For(FingerprintStreamMatcher.For(metadata, fingerprintKeys, shortForms, computed), replacements);`
  `:358` and `:382` are unchanged. The `replacements` list is the one passed to the runner (after the short-to-long
  relabel `:331-335`), so the view matches exactly the long forms the raw stream does.
- `RecordingPty` gains `public IReadOnlyList<StreamReplacement>? Replacements { get; private set; }` (set in `Run`), so
  the split tests drive a fresh `StreamRedactor(pty.Replacements, pty.Options.Matchers)` themselves. No assertion
  changes.

Fixtures (ingested). Each row runs two ways: **token** (every fixture the row names substituted as `{{name}}`, masked
through the plaintext forms and the fingerprints) and **vault** (none substituted, masked by fingerprints only).
`tok` = `s3cr"et/va\lue`; `l2` = `caf` U+00E9 `-secret-` U+1F600; `ml` = `line-one` LF `line-two`; `sv` = `ab/cd`
(short); `w` = `u0041-secret-` U+00E9; `ov1` = `abcdefgh-1`, `ov2` = `fgh-1-ijklmn`; `v` = LF `hello world` (`ingest`
keeps a leading line break: `Validation.ReadBoundedStdin` trims only the end, `Validation.cs:213`); `nb` = `pass`
U+00A0 `word-99`. `ml` and `v` hold white space, so the vault always has free-class fingerprint entries (D8).

| # | Child prints | `run` prints |
|---|---|---|
| R1 | `p="s3cr\"et\/va\\lue"` | `p="[REDACTED: tok]"` |
| R2 | `p="s3cr\u0022et/va\\lue"` | same |
| R3 | `p="s3cr\u0022et\u002Fva\u005Clue"` | same |
| R4 | `p="\u0073\u0033\u0063\u0072\"et/va\\lue"` | same |
| R5 | `p="` + `tok` as 14 `\U000000NN` escapes + `"` | same |
| R6 | `j="caf\u00e9-secret-\ud83d\ude00"` | `j="[REDACTED: l2]"` |
| R7 | `j="caf\u00E9-secret-\uD83D\uDE00"` | same |
| R8 | `j="caf\u00e9-secret-\uD83d\uDe00"` | same |
| R9 | `y: "caf\xe9-secret-\U0001f600"` | `y: "[REDACTED: l2]"` |
| R10 | `y: "caf\xE9-secret-\U0001F600"` | same |
| R11 | `y: "caf\u00e9-secret-\U0001F600"` | same |
| R12 | `y: "caf\xe9-sec\` LF SP SP SP SP `ret-\U0001F600"` | `y: "[REDACTED: l2]"` |
| R12b | as R12 with 300 SP after the LF | same |
| R12c | as R12 with the break stacked: `\` LF SP SP `\` LF SP SP | same |
| R12d | R12 through `RecordingPty.Onlcr = true` (the PTY prints `\` CR LF) | same |
| R13 | `m="line-one\nline-two"`; `m="line-one\r\nline-two"`; `m="line-one\u000Aline-two"`; `m="line-one\` LF LF `line-two"` | `m="[REDACTED: ml]"` |
| R14 | `a=s3cr"et/va\lue b="s3cr\"et\/va\\lue"` | `a=[REDACTED: tok] b="[REDACTED: tok]"` |
| R15 | `s: "ab\/cd"` | `s: "[REDACTED: sv]"` |
| R16 | `s="\nab\/cd"` | `s="\n[REDACTED: sv]"` |
| R17 | `o="abcde\u0066gh-1-ijklmn"` (both overlap in the view) | `o="[REDACTED: ov2]"`: the longest raw span (`ov2` 17, `ov1` 15) |
| R17b | `o="\U00000061\U00000062\U00000063\U00000064\U00000065fgh-1-ijklmn"` | `o="[REDACTED: ov1]"`: `ov1`'s raw span (55) is longer than `ov2`'s (12), though `ov2` has more units |
| R18 | `q="\\u0041-secret-\u00e9"` | `q="\\[REDACTED: w]"` |
| R19 | `k: "pass\_word-99"` (YAML's `\_`, U+00A0) | `k: "[REDACTED: nb]"` |
| R20 | `k: \` LF LF + 8,000 SP + `hello world"` (MiMo r2's worked leak: the run's empty line is `v`'s first unit) | `k: \` LF `[REDACTED: v]"` |
| N1 | `x="xab\/cd"` (short value glued to `x`) | unchanged |
| N2 | `caf\\u00e9-secret-\\ud83d\\ude00` (escaped twice, #539) | unchanged |
| N3 | `caf\u00g9-secret-`, `\U00110000`, `\x`, `C:\Users\q` | unchanged |
| N4 | `\ud83d x \ude00 \ude00\ud83d` | unchanged, exit 0 |
| N5 | `\u0041\u0042` (no value `AB`) | unchanged |
| N6 | `caf\u00e9-secret-\ud83d\ude0` at the very end (incomplete) | unchanged (today's limit on incomplete occurrences) |
| X1 | `y: "caf\xe9-sec\` LF + 10,000 SP + `ret-\U0001F600"` (a run under 64 KiB, across `RecordingPty`'s 4096-character chunks) | `y: "[REDACTED: l2]"` |
| X2 | `x \` LF + 10,000 SP + `y` (no value near; the class's fixtures, `ml` and `v` included) | unchanged, exit 0 (the run is held, at most 10,000 characters, never over `R`) |
| X3 | `y: "caf\xe9-sec\` LF + 70,000 SP + `ret-\U0001F600"` (a value split by a run over 64 KiB) | exit not 0, `run`'s error is D8's message; `RecordingPty`'s output is a prefix of `y: "`; no fixture value in any output |
| X4 | `x \` LF + 70,000 SP + `y` (no value near; the class's fixtures) | exit not 0, D8's message: **the one false truncation** (D8), because `ml` and `v` are fingerprinted with white space |
| X4b | X4's output, in a vault holding only `tok` (no value with white space) | unchanged, exit 0 |

Every R row also checks, with `Assert.True`, that the test's own **reference decoder** (written in the test from this
brief's grammar, not calling `EscapeView`) applied to `run`'s output holds no fixture value. X3 and X4 run with `RecordingPty`,
which calls `StreamRedactor` directly, so the exception surfaces from the runner as `run`'s error; the check is that no
value is printed and the error is D8's. `RecordingPty` drives `StreamRedactor` directly, without RedactingPty's relay,
so X3 and X4 see the exception, not the `[output truncated: redaction failed]` marker the real runners write
(`RedactionRelay.cs:5-50`). Every "no fixture value" and reference-decoder check is `Assert.True` with a message naming
the row and way (`Assert.DoesNotContain` prints the text on failure).

**The split matrix end to end.** For every R and N row and X1, X2, both ways, and R20 a second time through
`RecordingPty.Onlcr = true` (expected `k: \` CR LF `[REDACTED: v]"`: the empty line's CR LF then splits at some cut; for R12b, R20 and X1, X2 the cuts are every
index outside the space run and 20 evenly spaced indices inside it; X3, X4 and X4b are not in the matrix): wrap the row's output as `F` + output + `F`, run it
once through `run` (to get `pty.Replacements` and `pty.Options.Matchers`), then drive a fresh
`StreamRedactor(pty.Replacements, pty.Options.Matchers)` (a) in one chunk, (b) cut at every index inside the row's
output, at 5 indices of the leading `F` from 260 on (below that the free-class hold keeps all of it, so nothing is
emitted yet) and at 5 in the trailing `F`, (c) in one-character chunks, `Flush` at the end, with Task 2's three `Assert.True` checks
and message (for N rows the label check is skipped). (Here the fingerprinted values make the scanner hold the trailing run, so this matrix pins the
end-to-end outcome; Task 2's empty-index matrix pins `k`.)

**One generated invariant.** `Run_EscapedSpellings_NeverShowAValue`: call `run` once with every fixture substituted,
then, per case, drive a fresh `StreamRedactor(pty.Replacements, pty.Options.Matchers)`. A deterministic generator
(`new Random(528)`, no clock) over the values `tok`, `l2`, `ml`, `sv`, `w`, each spelt between `F + "k: \""` and
`"\"" + F` by choosing per character one of: raw (when printable and not `"` or `\`), its short escape (when it has
one), `\u` lower hex, `\u` upper hex (a code point above FFFF as its surrogate pair, two `\u` escapes in the chosen case),
`\x` (code point under 0100), `\U` lower or upper; and, for long values, one
escaped-break run (1 to 3 stacked `\` LF, each followed by 0 to 300 spaces, no empty line) between two code points.
Each case runs in one chunk, at 3 random cuts, and (every 10th case) in one-character chunks. `Assert.True` that the
output is `F + "k: \"[REDACTED: <name>]\"" + F`, the message naming the case number, its shapes and the chunking.
Per-shape counters (each choice, the run, each value, each chunking) with a floor of 50 uses each; 2,000 cases.
Break-it-once: make `Decode` leave `\U` undecoded; the invariant must fail, its message naming a `\U` case.

**Throughput.** In `RunRedactionThroughputTests`, after the existing cases (so their random numbers are unchanged): a
matcher of case A's shape (200 x 16-64, 10 multi-line, drawn after the existing cases) wrapped in
`RunOutputMatcher.For(matcher, plaintext)`, on the log and base64 texts and on a new `JsonText(rng)`: about 4 MB of JSON
lines, each a log record whose message holds `\"`, `\n`, `\/` and a `\u00XX` escape; and a new `PeriodicEscapes`: about
4 MB of `\u0041` repeated, a line break every 200 escapes (every window starts inside an escape and has many
candidates for `h`, D3's worst natural case). Run
`TSWAP_PERF=1 dotnet test TswapTests -c Release --filter Category=Perf --logger "console;verbosity=detailed"` on this
commit and on the commit before Task 1, and put every throughput line in the report (measured, not asserted). D3's
targets (owner amendment 2026-11-07, `docs/superpowers/specs/2026-11-01-import-story-design.md:309-311`) apply to the
wrapped cases on log and base64 text; a miss is reported, never tuned away. Those two texts hold no `\`, so the
wrapped cases take D6's gate and measure today's path plus the gate; only `JsonText` and `PeriodicEscapes` exercise the
views, D3's candidates and the state codes, and they are reported only (no target).

Break-it-once (each must fail): revert `:353` to the plain `FingerprintStreamMatcher` (R1, R6, R9 and the invariant);
decode runs as literal text (R12, R12b, R12c, X1); gate on `P`'s text instead of the candidate states (R20).

### Task 4: docs

- `docs/security-model.md`, "What `run` masks" (`:339-364`): a new row after the base64url row: "... JSON- or
  YAML-escaped (any mix of JSON's and YAML's double-quoted escapes, either hex case, surrogate pairs, YAML's escaped
  line breaks), for `run`'s own values and every fingerprinted value | yes" with the footnote; the "no" row `:353`
  loses "JSON" (it keeps URL and hex encodings) and gains "escapes applied twice (a JSON string inside a JSON string,
  #539)". Add to "Limits" (`:360`): decoding is once only; a malformed escape is left as it is; an escape cut off at the
  end of the output shows as printed, like any incomplete occurrence; at a prompt release, the part of a value printed
  before it stays printed (the rest is masked); YAML's unescaped line folding and single-quote doubling are not decoded;
  output with escapes crafted to need more than 16 decoding states in one window stops (no emitter writes it); a value
  split, across reads, by an escaped line break whose run of white space and breaks is longer than 64 KiB stops the output (`[output truncated: redaction failed]`, then an error) rather than
  risk printing it, and so does such a run with no value near it, across reads, when the vault holds a value with white space in it
  (a passphrase, a PEM key: the one case where ordinary-looking output is cut off; no YAML or JSON emitter writes such a
  run); when a masked span covers two overlapping values, its label is the one whose printed spelling is longer.
- `docs/security-model.md:465`: "redacts every form it wrote" gains "and, since 0.3.5, any of them JSON- or
  YAML-escaped as a program re-serialising the file prints it".
- `docs/broker-threat-model.md:27`: "(this is also what `tswap run`'s output redaction covers)" becomes "(`tswap run`
  also masks it raw and JSON- or YAML-escaped)".
- No release notes here (the controller's version PR writes `docs/release-notes/v0.3.5.md`).
- New text passes `TswapTests/Docs/SpellingTests.cs`.

## Merging forward into main

`main` (25792a4 when this was written) has B4a, which reports eleven JSON spellings per filled value
(`origin/main:TswapCore/Markers/JsonMarkerFill.cs` at 25792a4 `:383-411`, `Spellings` with its doc comment; at main's
HEAD 07b3d73 B4b's `FillInserted` moved it to `:398-426`, the merger finds it by name) through the same `Redact` call
(`origin/main:TswapCli/Commands/RunCommand.cs:222-228`), and a docs paragraph saying decoding is "a separate, later
change" (`origin/main:docs/security-model.md:348-358`).

- **Code: no textual conflict expected.** `main` changed `RunCommand.cs` only at `:222` (`Apply.ApplySecretsReporting`
  gained `source`); T77 changes `:253` and `:353`. `FingerprintStreamMatcher.cs`, `Redaction.cs`,
  `TswapCore/Fingerprints/`, `RecordingPty.cs` and `RunRedactionThroughputTests.cs` are unchanged on `main`. T77's new
  tests go through the `run` command seam and never call `Apply` directly, so `main`'s new parameter doesn't touch them.
- **B4a's spelling list: keep it (recommended).** It stays correct (each spelling is still a form `run` masks); it is a
  fast path matched in the raw stream by RedactingPty's plaintext matcher; removing it would change B4a's pinned
  assertions (`TswapTests/Markers/JsonMarkerFillTests.Rows_AreTheSpellings`, `Spellings_Table`,
  `TswapTests/Markers/JsonMarkerCommandTests.Run_Json_MasksEachListedSpelling`). The merge adds one sentence to
  `Spellings`' doc comment: "Since T77, run also matches every escaped spelling through the decoded view; this list is
  a fast path." Removing it later is its own change.
- **#526's YAML lists: none.** T77 fixes #526's escape cases: the decoded view covers `\xNN`, `\uNNNN`, `\UNNNNNNNN` and the rest of
  YAML's escapes, so nothing is added to `main`'s YAML fill (`origin/main:TswapCore/Markers/MarkerFill.cs`). YAML's
  unescaped line folding (plain and double-quoted) and single-quote doubling stay documented limits, covered by the
  follow-up issue the controller files; #526 is not closed outright by T77.
- **Docs: one hand-resolved conflict.** In `docs/security-model.md`, keep B4a's first sentences (the list of
  re-serialisers, as what the fill reports), replace from "Any other escaping is not masked" to "still not masked in
  those encodings." with: "Since 0.3.5 `run` also decodes JSON and YAML escapes in the output before matching, for its
  own values and every fingerprinted value, so another library's or option's escaping is masked too, except escapes
  applied twice (#539).", and take T77's table rows, keeping `main`'s first-row parenthetical "and, for a JSON file's
  value, the re-serialiser spellings listed above". `docs/broker-threat-model.md` is identical on `main` and the base, so
T77's edit to `:27` merges without a conflict.
- After the merge: the full `./runtests.sh`, with `JsonMarkerCommandTests`, `JsonMarkerFillTests` and T77's tests named
  in the merge report.

## Out of scope

- The broker's redactor (#537), `redact` and `tocomment` (#538), escapes applied twice (#539).
- YAML's unescaped line folding inside double quotes, `\'` and other escapes outside the two grammars (JavaScript,
  Python and shell string literals), Python's `bytes` repr (`\xc3\xa9` as UTF-8 bytes), URL, hex, HTML entity and
  other encodings.
- Any change to RedactingPty (the fix is a tswap matcher on the 1.3.0 contract).
- Changing which values are short, which forms are listed, or any label.

## Owner questions

None open. Round 1's four were ruled by the controller: the broker, `redact` and double escaping are follow-ups (#537,
#538, #539); throughput is reported, not asserted.

## Amendment history

- Round 0 (2026-12-08): first draft.
- Round 1 (2026-12-08), GLM r1 (2 Critical, 1 Important, 10 Minor) and MiMo r1 (3 Critical, 2 Important, 7 Minor), with
  the controller's rulings. Every finding was checked against the code and PyYAML 6 first.
  - GLM C1 / MiMo C-2 (R3, a long escaped-break run printed the value): ruling 1, fixed. The decoder now decodes a run
    of any length (stacked breaks and empty lines included, as PyYAML does: checked). Where a run passes 4096 characters
    `run` fails closed (D8: T1 when a hit would pass `MaxMatchLength`, T2 when a held value prefix precedes a pending
    run over 4096). Chosen over
    masking the neighbourhood, which can't know how much of a value lies on each side without holding it. Rows R12b,
    R12c, X1, X2, T1-T3.
  - GLM C2 / MiMo C-1 (stacked breaks broke D5): ruling 2, fixed. A run is the whole dropped stretch between two units;
    D5 is restated as a bound for hits spanning no run over 4096, with T1 for the rest; the bound is clamped (GLM M4).
    GLM's stacked row is in Task 1; M2 is the no-throw row.
  - MiMo C-3 (R2, a window starting inside an escape): ruling 3, fixed with MiMo's approach. The escape state carries
    the previous window and decodes the next one from the decoder's state at RedactingPty's hold (D3). This retires
    round 0's view B (parity) and D4's move-back, and with them GLM M2 (iterating the move-back) and GLM M5 (the
    move-back property test), which no longer apply. R2's text is gone (GLM M6): the case is fixed, not a residual.
  - GLM I1 / MiMo I-1 / I-2 (vacuous split tests and break-it-once checks): ruling 4. Task 2's D4 rows use an empty
    fingerprint index; GLM's two empty-index rows are P2 and P3; the split matrices wrap each row in 300 characters of
    filler and assert on the first piece and on the pieces before `Flush`; the end-to-end `k` claim is dropped (`k` is
    pinned at matcher level); every break-it-once names a row that fails under it. D4's trailing-run rule changed: a
    run is never "incomplete" (it gives no unit the view lacks), so P3's hold comes from the view.
  - GLM M9 / MiMo M-1 (failure text): ruling 5; `Assert.True` with row, way, cut and fixture name, stated once under
    "How to work" and in each test description.
  - Minors accepted: GLM M1 (notation paragraph before the tables), M3 (`\U0000D83D` row; a lone CR is a line break,
    rows), M4 (clamp, row M3), M6 (Limits now list unescaped folding and the over-long run), M7 (R12d through Onlcr),
    M8 (label by the longest raw span: D1, R17b, Limits), M10 (main's docs `:348-358`; [113] is s-double-break,
    s-flow-folded is [74]; `:208-241`); MiMo M-2 (Platforms paragraph), M-3 (R13's `\` LF LF spelling), M-4 (as GLM
    M3), M-5 (D4's `min(..., k)` dropped: `rawStart[q] <= k` already), M-6 (`finally` around the pooled buffers), M-7
    (R17b), the `HoldOutsideWord` citation (`:46-76`), the merge section's first-row parenthetical and
    `broker-threat-model.md:27`, and the note that several views share the copy's text-checked scan state.
  - Rejected: none.
- Round 2 (2026-12-08), MiMo r2 (2 Critical, 2 Important, 3 Minor) and GLM r2 (2 Important, 12 Minor), with the
  controller's rulings 1-5. Each finding was checked against the code first; PyYAML 6 was run for NEL, LS and PS.
  - MiMo F2 / GLM I1 (T2 could not tell X1 from X2; benign output truncated): ruling 1. Confirmed:
    `FingerprintScanner.cs:425-440` holds from `max(0, n - 255)` of a short view whenever a free-class value exists.
    `BreakRunLimit` is 65,536; X1 is now a masking row; X2 passes with the class's fixtures (`ml`, `v`); X3 (a value
    split by a run over 64 KiB) stops the output; X4 (no value near, over 64 KiB, free-class values in the vault) also
    stops it: stated in D8 and in the docs Limit as the one remaining false truncation, with X4b (no free-class value)
    unchanged. D8's message is built from `BreakRunLimit` (GLM M7).
  - MiMo F1 (the gate closed while a carried `InRun` or `InEscape` state was live: a leak): ruling 2. D6 now gates only
    when every candidate start state is `Text`; rows R20 (MiMo's worked leak, end to end), C6 (the same at matcher
    level) and C5 (the `InEscape` variant: a window with no `\` that ends inside `\u002e`).
  - MiMo F3 (memory claim false when the hold lands inside the run): ruling 3. T2 now counts, per view in its own
    decoding (GLM M3), the run characters inside `W[p..]`, and also caps `len(W) - p` at `H` = `R + 10(m + 512)`; D8
    states the bound and why it holds. Row T2b (hold on the empty line's LF inside a run) pins the case.
  - MiMo F4 / GLM I2 (cost of `StateAt` per candidate; no state cap): ruling 4, GLM's design. `Decode` records a state
    code per raw index in the pass that builds the view; candidates are looked up in O(1); the bound
    O((1 + S) len(W) + S_P len(P)) is stated in D3; a cap of 16 distinct states throws a fixed message (row S1); a
    `PeriodicEscapes` throughput case exercises the view path, measured only.
  - Minors accepted: GLM M1 (D1's wording after a `Release`), M2 (`Text` always added), M3 (with F3), M4 (D6's wording),
    M5 (carried literal units: `rawStart` -1, `rawEnd` 0; still-incomplete carries literal; Task 1 rows), M6 (`F` starts
    with `# `; the "first piece" check became "pieces before the row's first character are not empty"), M7 (message),
    M8 (`\` + NEL, LS or PS is an escaped break; rows), M9 (report order raw first, D1), M10 (main's `Spellings` moved;
    citations for both commits), M11 (row R19, `\_`), M12 (which perf cases take the gate); MiMo M1
    (`JsonMarkerFill.cs` `:383-411` at 25792a4, `ScanState` `:199-226`), M2 (row C7 for D1's not-reported rule), M3
    (the generator spells a non-BMP code point in `\u` as its surrogate pair).
  - Rejected: none.
- Round 3 (2026-12-08), GLM r3 (no Critical, 1 Important, 12 Minor) and MiMo r3 (no Critical, 1 Important, 3 Minor),
  with the controller's rulings. Each finding was checked against the brief and the code; PyYAML 6 was run for NEL and
  LS after an escaped break.
  - Important (both): the split matrices' hold check used piece selection and failed in way (a), in trailing-`F` cuts
    and, end to end, in leading-`F` cuts below 256. Ruled: MiMo's positional wording ("the text emitted before the
    row's first character, every earlier piece plus the receiving piece's prefix, is not empty", skipped for N rows)
    in both matrices, and GLM's placement: the end-to-end leading-`F` cuts are at 260 or later.
  - GLM M9 (after a `Release`, a hit beginning on a carried unit let the rest of the value print): adopted, since it
    stays simple: such a hit is reported clamped to raw 0, only for states reached through `h = len(P)`; in a
    continuing stream it is still not reported (C7). It masks only the hit's own units, so it can only add masking.
    Row C8; break-it-once "drop the clamp".
  - GLM M10: #526 is no longer closed outright; the controller's follow-up issue covers unescaped folding and
    single-quote doubling (D8 residuals, merge section, Limits).
  - Minors accepted: GLM M1 (stale X1 sentence now names X3 and X4), M2 (C4 uses C1's `P`), M3 (the cap's rationale:
    at most 16 states by construction, so the cap is unreachable and only S1 exercises it), M4 (NEL, LS and PS end an
    empty line inside a run, as PyYAML does; rows), M5 (T2's `H` clause stated as a net pinned only through T4), M6
    (R20 again through `Onlcr` in the end-to-end matrix), M7 ("across reads" in D8 and the Limit), M8 (the Limit names
    the state cap), M11 (one docs conflict, not two), M12 (transient worst-case memory in D8); MiMo M2 (held tail under
    `2H`, window under `2H` plus one chunk, RedactingPty's pull-back counted), M3 (as GLM M7), M4 (the free-class hold
    is `cap - 1`, 255 for the fixtures; the release case is folded into the Limit).
  - Rejected: none.
  - Frozen after this entry: anything further goes to code review.
