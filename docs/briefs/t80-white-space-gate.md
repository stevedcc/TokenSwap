# Brief T80 (#686): values with white space cost next to nothing until one is printed

Detail: full

Read AGENTS.md and CLAUDE.md first, then brief T79 (`docs/briefs/t79-scanner-speed.md`), whose rules 1 to 5 and 8 hold here too. Base
`origin/develop`; branch `brief/t80`. One commit per item, TDD, break-it-once as stated, British spelling. No push to GitHub, no
PR. Your two-model final review is run by the orchestrator, not by you.

## Why

One stored value of several lines makes `tswap run` two to four times slower for all output. Measured after T79 on one core of
an i3-1215U (all of `run`'s matching, million characters per second):

| Stored values | Log, CR LF | Log, no line breaks | JSON |
|---|---|---|---|
| 200 on one line | 67.1 | 67.6 | 8.4 |
| 200, and 1 of several lines | 18.4 | 30.6 | 4.2 |
| 200, and 10 of several lines | 16.1 | 27.8 | 3.9 |
| 200, and 40 of several lines | 11.2 | 22.1 | 3.1 |

Indented output is worse: `BlockView` reads it once per indentation in it. A reviewer measured (Debug) 2 times slower at depth 3, 4 to 5
times at 8, and about 75 times at 64 to 128.

All that work looks for values with white space in them, and nearly all output holds none.

## The idea, and why it is exact

A *free* entry (the plain entry of a value with white space) has its `WhitespaceStripped` partner stored beside it: the same text
without CR, LF, space and tab. Every way of reading line breaks (`ScanFree`, `ScanView` 1 to 5, `FoldView` without quote pairing,
`BlockView`) adds, drops or changes only those four characters. (Escapes and quote pairing change others; they stay outside.) So:

> If any of these readings of a text holds a free entry's value, the text without CR, LF, space and tab holds that entry's
> stripped partner.

So: keep the window without those four characters (the *stripped window*), look in it for the stripped partners' (length, rolling hash) only,
and build the readings only where one occurs. What the readings then do, and so every hit, stays as it is. A match of the gate is a hint: it is
never a hit, never logged, and needs no HMAC. 
**What timing tells (accepted).** A window with a gate match takes longer. A child that already knows a value's text without its white space can print it with other white space, time that, and so learn that
the stored value has white space, which masking alone doesn't say. The stripped text itself it can confirm today, since it is a stored form and is masked. Say this in one or two sentences among the limits in `docs/security-model.md`.

**A mistake here leaks a secret.** Same hits first, speed second.

## Rules

1. T79's rules 1 (same results), 2 (nothing derived from the key is kept in the scanner or in a static), 3 (`PendingFrom` reads the text and per-class
   aggregates only: **the gate is never consulted there**), 4, 5 and 8.
2. **Files you may change:** `TswapCore/Fingerprints/FingerprintScanner.cs`, `TswapCli/FingerprintStreamMatcher.cs`, `TswapCli/RunOutputMatcher.cs`,
   `TswapCore/Fingerprints/BlockView.cs` (items 4 and 5 only), `TswapCli/PlaintextFormsMatcher.cs` (item 3 only), the T79 test files except
   `ReferenceFingerprintScanner.cs`, new files under `TswapTests/`, and
   `docs/security-model.md` (the two sentences this brief asks for). If you need a change elsewhere, stop and report it.
3. No existing test is changed, weakened or removed.
4. The gate is off when it can't be exact (below). When in doubt, the present path.

## Revision after item 2 (2026-12-30): the gate only in front of the folded and block readings

**What was measured.** In the scanner the gate costs more than it saves: with 200 values and 10 of several lines 0.87 times gate-off for a log with CR LF, 0.44 without line
breaks (`8b906d82`). `ScanFree` tries only the starts whose window holds exactly the entry's count of white space; the gate has no such count and tries every start for every length.
The readings that cost most are elsewhere: `RunOutputMatcher` reads indented output again for every fold and every indentation (10 values, a YAML text 3 deep: 3.9 M characters per second; 32 deep: 1.2).
One gate search there stands in for all of them.

**Order now: item 4, item 5, item 1R, item 3R.** Items 4 and 5 are as written below. Items 1 and 3 are replaced by 1R and 3R; what they say of exactness, of the state's buffers and of the tests still holds where it isn't changed here.

### Item 1R: the gate answers one question, on demand

- **`Scan` is as on `develop` again**: `ScanFree` and the views run ungated. Remove the regions, `GatedReadings`, their carrying of matches and `ReadingsRan`. `Scan`'s time on every row of `ScannerThroughputTests` is within 3 per cent of `develop`'s, and a scanner whose gate was never asked allocates no stripped buffers.
- **New: `MayHoldWithWhiteSpaceChanged(text, state)`** (public, as `TswapCli` needs it): true when the text without CR, LF, space and tab holds a gate entry's (length, hash), or when the scanner has free entries but no gate (an unknown kind); false without free entries. It is asked for the text that `Scan` had last with that
  state; for any other text, or after a throw or `Clear`, it strips and searches the whole text. When it was asked for the window before this one too, it carries the stripped window and searches only windows that end in new text, and a match found earlier counts while it lies inside the shared text (`Start >= origin`, `End <= held`). When it was **not** asked for the window before, nothing is carried. It stops at the first match, but then the next window may not carry
  "no match" for the part it didn't search: record how far the search came, for every length, or search the whole text next time.
- The bitset, the dictionary check, the powers and the zeroing are as in item 1.

**Tests.** The gate's answer against a reference that strips the text and looks for every free value's stripped text with `IndexOf`, over the seeded cases of `RandomGateCases`, streamed, with the question asked for every window, for random ones, and for none before the last. The answer must be true whenever the reference says so; a false "true" is allowed only for a rolling-hash collision (none expected in the seeds).
**Break-it-once:** (a) carried state used although the window before wasn't asked about; (b) after an early stop the unsearched part counts as searched; (c) old matches not carried; (d) `counts[0]` taken as 0; (e) "no" with an unknown kind.

### Item 3R: the gate in `RunOutputMatcher`

Item 3 as written, with these changes:

- **Asked only when a folded or block reading is about to be built**: in `FindFolded` after its present early return, and in `FindInBlocks` after its own. Ask once per window and keep the answer for the window. A log without indented breaks never asks and costs what it costs today.
- The raw matcher is asked for the **raw window**. A block reading is of `head + window`, but a hit that begins in the head isn't reported, so the window alone decides. White space of a value may stand in the head only if the hit begins there.
- The answer "no" skips the readings of `FindFolded` and `FindInBlocks` for that window, and nothing else.
- Two scanners (`:discarded`): either one's "yes" opens. Everything on short and long forms, on values of white space only and on doubled quotes is as in item 3.

**Goal**, `RunOutputGateThroughputTests`, gate on against gate off, 200 values and 10 of several lines: YAML 3 deep at least 2.5 times, 8 and 32 deep at least 3 times; no row of any vault below 0.97. With 40 values of several lines no YAML row below 1.5. If YAML 3 deep stays below 1.5, stop and report the profile. Measure when nothing else runs in your sandbox, and give the load average.

## Item 1: the gate in `FingerprintScanner`

**The gate's entries.** At `Build`: for each free entry with a partner (`StrippedOf` found one and `whitespace > 0`), the partner's (length, hash). NFC and
NFD spellings each have their own. **If any free shape has a whitespace count of -1** (an unknown kind, or a partner that isn't shorter), the scanner has no gate and takes the present
path always. Keep the gate's distinct lengths and a bitset of its own, sized as `_filter` is; confirm a bitset match against the dictionary of (length, hash), no further. A scanner without free entries has no readings to gate: it allocates no
bitset and no stripped window. The powers of the base for the gate's lengths are computed in each scan, on the stack or in a pooled array cleared in `finally`, as `ScanFree`'s are (T79's rule 2).

**The stripped window.** The state keeps it beside the text, with its prefix hashes. The stripped index of raw index `i` is `i - (counts[i] - counts[0])`: after `Carry`
with `origin > 0`, `counts[0]` isn't 0. No other map is needed in that direction. The other way, the raw index of the stripped character `q` is the **last** `i` below the text's length with that index equal to `q` (the first one is
where the white space before it begins; with that, `ab c d` would lose its last character). For a match of `len` characters at `s`: `a` is the raw index of `s`, `z` that of `s + len - 1`, plus 1. It is carried
from window to window as the text is (the same `origin` and `carried`), and everything T79 says of the state's buffers holds for it: reused, zeroed when it shrinks, grows or is cleared, and cleared
when a scan throws.

**The search.** `TryStarts`' vector and scalar loop over the stripped window for each gate length, only windows whose last character's raw index is at or after `carried`. Matches found in earlier
windows are kept in the state as positions, and carried when they lie inside the shared text (`Start >= origin` and `End <= held`; not the views' `End < held`: a match is of the raw text).

**What runs on a match.** The match covers raw `[a, z)`. Widen it to its *region* `[rs, re)`: first `rs = max(from, a)`, then over all white space directly before `rs`, not before `from`, and after `z`. A
value may begin or end in white space, and a region that ends at the edge of a white-space run never splits a CR LF, so a view of the region is that part of the view
of the whole text. Merge overlapping or touching regions. Then for each region run `ScanFree` and the views as today, limited to the region:
- the conditions for each view (`HasCrLf`, `HasBareLf`, `HasLoneCr`, contains LF) are those of the whole `viewed` text, as today, so the same views run;
- the bounds for what was tried before are today's, in the region's coordinates: for the views `found.Offset = rs`, and `done` becomes `carried - rs` (plus 1 for view 1, as today). With the unshifted `done`, hits are skipped whenever `rs > from`;
- a region that ends **before** `carried` is skipped. One that ends exactly at `carried` is scanned: today's `done` makes views 2 to 5 try windows that end there, because a hit of theirs that ended at the previous window's end
  isn't carried. (Checked on the present code: value `ab cd\r\n` printed as `ab cd\n` at the very end of a window; drop that second look and `StreamRedactor` prints the value.) **A region whose match is old but whose white space goes on into new text is not**: a value that ends
  in a line break is complete only when that break arrives, after its stripped form was.

**Tests.** `ScannerEquivalenceTests` as it is must pass. Add to its generator: values that begin or end in one to four white-space characters of every kind; values printed with white space
put in or left out between characters (a gate match with no hit: the counter below must be at least 1 for it, so that nobody confirms the gate with an HMAC); two values whose stripped forms are the same but whose white space differs; a value with white space inside another's stripped form.
Fixed rows, each for chunk sizes 1, 2, 3 and whole, with a state. The short values below stand for the shape: use values of at least 8 characters, or `ShortValueMatching.Anywhere`, so that the expected hits are plain:
- value `ab cd\n`: `ab cd` at the end of one window, the LF first in the next;
- the same with `\r` | `\n` split, and with ONLCR's `\r\r\n` split at each place;
- a value beginning with `\n  `, its white space at the end of one window;
- for each of views 2 to 5, a hit that ends exactly at the end of one window, the next beginning with a letter (`ab\r\ncd` printed with LF; with CR; `ab\ncd` printed with CR; `ab\rcd` printed with LF; and `ab cd\r\n` printed with a bare LF); the same through `StreamRedactor` with 4,096-character chunks and enough text before it that it isn't all held;
- 300 spaces and then the value, so that `origin > 0` and `counts[0] > 0` in the next window;
- a value that itself begins and ends in white space (`\n  ab cd\n  `), inside a run of 5,000 spaces before and after;
- a view's hit with other text before it in the window, so that `rs > from`;
- a set whose unknown-kind entry is of a value **with white space**, printed so that only a view finds it, alone and beside an ordinary value of several lines: gate off, same hits.
An internal test seam says how often the readings ran (a counter in the state): 0 for 1 MB of log text without a value; at least once for each planted value with white space that isn't printed in base64 or without its white space.

**Break-it-once:** (a) regions not widened; (b) old matches not carried; (c) gate left on with an unknown kind; (d) region end not at the end of the white space; (e) a region that ends at `carried` skipped; (f) the first raw index for a stripped one instead of the last; (g) `counts[0]` taken as 0; (h) `done` not shifted. The tests must fail for each.

## Item 2: measure

Extend `ScannerThroughputTests` with a row of 200 and 40 values of several lines. Add an opt-in test of the same kind over `RunOutputMatcher` (through `StreamRedactor`, 4,096-character chunks), built as T79's item 2 says (`--no-incremental -p:Optimize=true`; the Release configuration leaves these tests out), taking turns between gate
off (an internal seam, as T79's `vectors`) and on, for the table's vaults and: log CR LF, log without breaks, JSON, a YAML text nested 3, 8 and 32 deep, and the same YAML with CR LF. One more row, for information: a value `pass word\n` and a log with `password` in every line, where the gate matches all the time (accepted; say how slow it is).
**Goal** for the scanner alone, 200 and 10 of several lines, log CR LF: at least 1.8 times gate-off. If it is below 1.3, stop and report the profile.

## Item 3: the gate in `RunOutputMatcher`

`FindFolded` and `FindInBlocks` need nothing but white space changed to differ from the raw text, but for a doubled quote. After `_raw.FindMatches(window, …)`:

- **Ask the raw matcher** whether the window holds a gate match (new or carried, from either of its two scanners), or has no gate. Combined per scanner: one without free entries says "no"; one with free entries but no gate (an unknown kind) says "it may"; else its gate's answer; either "it may" or a match opens it. So does a window that wasn't scanned to the end (cleared, or the scan threw). `FingerprintStreamMatcher` offers that for the window it scanned last on this
  thread; for another text the answer is "it may".
  It also offers that window's stripped text, for the next two points, also when neither scanner has a free entry but there are forms with white space (then it strips the window itself, into the same kind of buffer) and when a scanner has free entries but no gate. What `TswapCli` needs of `TswapCore` for this is `public`: internals are shown to the tests only.
- **Values of white space only: decided.** A fold or block reading can make such a value where the raw text has none (`" "` from `a\n\tb`; today's matcher reports it). Those hits go: such a value is masked where the raw matcher, or a view decoded from escapes, finds
  it, and in these readings only when something else opens the gate. (No rule on fingerprints can do better: such an entry looks like that of any value on one line.) It is the one difference from today; no vault of the equivalence tests holds such a value (it changes hits in any window with a break, and T79's generator makes one value in twelve so), and one fixed row states the new behaviour. Say so in the class documentation, and in one sentence at "A value made only of whitespace" in `docs/security-model.md`.
- **Short forms and long forms.** `_copy` matches its short forms (`_shortForms`) in these views too, and `_forms` the long ones. One with white space in it opens the gate when its text without the four characters occurs (`IndexOf`, ordinal) in the stripped window; one without any
  can't come out of these views unless it is in the raw text (again but for a doubled quote). Strip them once, at construction: the short ones in `FingerprintStreamMatcher`, the long ones in `PlaintextFormsMatcher`. A form of white space only is treated as a value of white space only. They are immutable strings, as the forms are today; nothing to clear.
- **A doubled quote** (`''`) in the window: the views that pair quotes hold another text. Gate them on the stripped form of the window with its quotes paired (one pass from the left, as `FoldView` pairs), or, simpler, don't gate a window that holds one. Take
  the simple way unless item 2 shows that it matters.
- `FindFoldedEscapes` and the decoded views stay as they are: escapes change other characters. (The scanner's own gate already makes each cheaper.)
- `FoldedPendingFrom` and `BlocksPendingFrom` stay exact and ungated. They may read less: `_copy.PendingFrom` looks back over a bounded number of view characters, so only that much of the end of a view need be built. Do this only if the profile says it is
  worth it, and show that the results are equal.

**Tests.** `RunOutputMatcherEquivalenceTests`: gate off and on, side by side, over at least 3,000 seeded cases: values as in T79's generator, **and values with `'` and `''` in them, with and without white space (T79's alphabet has none)**, printed raw, folded, in `|`, `>`, `|2-` and quoted scalars at depth 0 to 12, with LF, CR LF and CR CR LF ends, inside JSON strings once and twice,
own long forms too, short forms with white space that aren't in the vault, and `:discarded` values (T79's generator has none), also as the vault's only value of several lines; streamed at chunk sizes 1, 2 to 9, 60 to 400 and 4,096 through what `StreamRedactor` does, releases included. Compared: the matcher's own matches in order, its `PendingFrom` and its exceptions, and the redactor's output. All of `FoldedOutputTests`, `RunEscapedOutputTests`, `RunOutputMatcherTests` and `RealWritersTests` (if it is on develop) pass.

**Break-it-once:** (a) the gate ignores the `:discarded` scanner; (b) it ignores the long forms, and separately the short ones; (c) it ignores `''`; (d) `FingerprintStreamMatcher` answers "no" for a text it didn't scan.

## Item 4: many blank lines after a header

`a: |2-` followed by thousands of blank lines takes about 3.5 s per 4 KB chunk: `BlockView.Head` keeps the blank lines, so up to 256 heads differ only in how many there were, and `CandidateHeads`
goes through all of them for every continuation. The blank lines stand before the window, and a hit that begins there isn't reported, so their text doesn't matter. Their **number** does, twice: whether the header is still within `RunLimit`, and, in `BlocksPendingFrom`, whether `FoldView.TrailingRun(head + window)` is a run within
`RunLimit` or none at all. Two heads that differ only in that number can give different holds for the same window, and a hold given up too early prints a block value that begins with blank lines. So heads may be merged only while every count merged gives the same two decisions; keep the counts (or their range) of a merged head and
split it where a decision would differ. **`BlockView.Head` keeps returning what it returns today** (`Head_IsTheSameHoweverTheTextWasCut` pins it, and fails if blank lines are simply dropped there); merge the heads in `RunOutputMatcher`, with the counts beside the text, and
without `heads.Contains` over a growing list; call `Head` once per distinct head and continuation, not once per blank line. What must hold:
**the same matches and the same `PendingFrom` as with today's heads**, also when the run of blank lines passes `RunLimit` over several windows (a head that forgets the count would keep a header that today is dropped). Test it with an internal seam that keeps today's heads unmerged, side by side, over random blocks with 0 to 600 blank lines cut into random windows, among them windows of blank lines and then an indented line where the run passes `RunLimit`, and values that begin with blank lines. The case above takes less than 20 ms per chunk
in an optimised build.

## Item 5: no allocation in `RunOutputMatcher` for text without escapes

After T79 the scanner allocates nothing, but a chunk still costs 8 to 19 KB, among it strings of **unmasked output** (`EscapeContext.Text`) left for the garbage collector. For a window without escapes and without a hit, `FindMatches` and `PendingFrom` allocate nothing after warm-up: buffers of the thread's context, reused, zeroed as T79's item 4 says; lists reused, those of `BlockView` too (overloads that fill a caller's list or buffer; the present methods may stay for the tests). `BlockView.Head` returns a string, so work heads out only for a window that has an indented break to read; that a head is the same however the text was cut is pinned by a test. For JSON,
do what is simple and report what is left and where it comes from. Tests as T79's item 4 (0 bytes for log text and for indented YAML text; nothing of the old text in the buffers after a shorter window, a throw, and `Dispose`; two threads at once). The throw needs an internal seam that throws **after** the window is in the context's buffers: disposed keys throw before that, and the test would pass without any zeroing.

**Break-it-once:** (a) leave out the zeroing; (b) bring back one `ToString`.

## Notes from the reviews

- The state's lists of gate matches and regions are reused, as `Hits` and `Spare` are (T79's zero allocation holds).
- The stripped buffers can shrink while the window's length stays the same (letters, then as many spaces): zero what the stripped text no longer uses.
- A form of white space only strips to `""`, and `IndexOf("")` always matches: leave such forms out when stripping, or the gate never closes.
- Item 4: a head with no blank line and one with some aren't the same to `BlocksPendingFrom`. Today's `FindInBlocks` can report one match several times when several heads give it; there, compare the distinct matches and the redactor's output.

## At the end

`./runtests.sh` once after the last commit, the opt-in long comparisons once, item 2's tables before item 1 and after each item. Report as for T79: every break-it-once with the test that failed, and anything you noticed and left alone.

## Out of scope

- Reading a block with every possible indentation (a header on a line of its own stays a stated limit), single lines of a value, new encodings (#690).
- Gating what is decoded from escapes. `redact`'s matching. RedactingPty. One scanner instead of two (#468).
- Any hash of a part of a value.
