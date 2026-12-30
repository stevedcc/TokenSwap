# Brief T80 (#686): values with white space cost next to nothing until one is printed

Detail: full

Read AGENTS.md and CLAUDE.md first, then brief T79 (`docs/briefs/t79-scanner-speed.md`), whose rules 1 to 5 and 8 hold here too. Base
`origin/develop`; branch `brief/t80`. One commit per item, TDD, break-it-once as stated, British spelling. No push to GitHub, no
PR. Your two-model final review is run by the orchestrator, not by you.

## Why

One stored value of several lines makes `tswap run` three to four times slower for all output. Measured after T79 on one core of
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
`BlockView`) adds, drops or changes only those four characters. So:

> If any of these readings of a text holds a free entry's value, the text without CR, LF, space and tab holds that entry's
> stripped partner.

So: keep the window without those four characters (the *stripped window*), look in it for the stripped partners' (length, rolling hash) only,
and build the readings only where one occurs. What the readings then do, and so every hit, stays as it is. A match of the gate is a hint: it is
never a hit, never logged, and needs no HMAC.

**A mistake here leaks a secret.** Same hits first, speed second.

## Rules

1. T79's rules 1 (same results), 2 (nothing derived from the key is kept in the scanner or in a static), 3 (`PendingFrom` reads the text and per-class
   aggregates only: **the gate is never consulted there**), 4, 5 and 8.
2. **Files you may change:** `TswapCore/Fingerprints/FingerprintScanner.cs`, `TswapCli/FingerprintStreamMatcher.cs`, `TswapCli/RunOutputMatcher.cs`,
   `TswapCore/Fingerprints/BlockView.cs` (item 4 only), `TswapCli/PlaintextFormsMatcher` (wherever it lives; item 3 only), the T79 test files except
   `ReferenceFingerprintScanner.cs`, and new files under `TswapTests/`. If you need a change elsewhere, stop and report it.
3. No existing test is changed, weakened or removed.
4. The gate is off when it can't be exact (below). When in doubt, the present path.

## Item 1: the gate in `FingerprintScanner`

**The gate's entries.** At `Build`: for each free entry with a partner (`StrippedOf` found one and `whitespace > 0`), the partner's (length, hash). NFC and
NFD spellings each have their own. **If any free shape has a whitespace count of -1** (an unknown kind, or a partner that isn't shorter), the scanner has no gate and takes the present
path always. Keep the gate's distinct lengths and a bitset of its own, sized as `_filter` is; confirm a bitset match against the dictionary of (length, hash), no further.

**The stripped window.** The state keeps it beside the text, with its prefix hashes. The stripped index of raw index `i` is `i - counts[i]`, so
no other map is needed in that direction; for a gate match, find the raw index of its first and last character (a binary search in `counts` will do). It is carried
from window to window as the text is (the same `origin` and `carried`), and everything T79 says of the state's buffers holds for it: reused, zeroed when it shrinks, grows or is cleared, and cleared
when a scan throws.

**The search.** `TryStarts`' vector and scalar loop over the stripped window for each gate length, windows ending after the carried part only. Matches found in earlier
windows are kept in the state and carried like hits, as positions, while they lie inside the shared text.

**What runs on a match.** The match covers raw `[a, z)`. Widen it to its *region*: over all white space directly before `a` and after `z`, but not before `from`. A
value may begin or end in white space, and a region that ends at the edge of a white-space run never splits a CR LF, so a view of the region is that part of the view
of the whole text. Merge overlapping or touching regions. Then for each region run `ScanFree` and the views as today, limited to the region:
- the conditions for each view (`HasCrLf`, `HasBareLf`, `HasLoneCr`, contains LF) are those of the whole `viewed` text, as today, so the same views run;
- the bounds for what was tried before (`carried`, `done`) are today's;
- a region that ends by `carried` is skipped, **a region whose match is old but whose white space goes on into new text is not**: a value that ends
  in a line break is complete only when that break arrives, after its stripped form was.

**Tests.** `ScannerEquivalenceTests` as it is must pass. Add to its generator: values that begin or end in one to four white-space characters of every kind; values printed with white space
put in or left out between characters (a gate match with no hit); two values whose stripped forms are the same but whose white space differs; a value with white space inside another's stripped form.
Fixed rows, each for chunk sizes 1, 2, 3 and whole, with a state:
- value `ab cd\n`: `ab cd` at the end of one window, the LF first in the next;
- the same with `\r` | `\n` split, and with ONLCR's `\r\r\n` split at each place;
- a value beginning with `\n  `, its white space at the end of one window;
- a gate match inside a run of 5,000 spaces before and after;
- a set with an unknown kind: gate off, same hits.
An internal test seam says how often the readings ran (a counter in the state): 0 for 1 MB of log text without a value; at least once for each planted value.

**Break-it-once:** (a) regions not widened; (b) old matches not carried; (c) gate left on with an unknown kind; (d) region end not at the end of the white space. The tests must fail for each.

## Item 2: measure

Extend `ScannerThroughputTests` with a row of 200 and 40 values of several lines. Add an opt-in test of the same kind over `RunOutputMatcher` (through `StreamRedactor`, 4,096-character chunks), taking turns between gate
off (an internal seam, as T79's `vectors`) and on, for the table's vaults and: log CR LF, log without breaks, JSON, a YAML text nested 3, 8 and 32 deep, and the same YAML with CR LF.
**Goal** for the scanner alone, 200 and 10 of several lines, log CR LF: at least 1.8 times gate-off. If it is below 1.3, stop and report the profile.

## Item 3: the gate in `RunOutputMatcher`

`FindFolded` and `FindInBlocks` need nothing but white space changed to differ from the raw text, but for a doubled quote. After `_raw.FindMatches(window, …)`:

- **Ask the raw matcher** whether the window holds a gate match (new or carried, from either of its two scanners), or has no gate. `FingerprintStreamMatcher` offers that for the window it scanned last on this
  thread; for another text the answer is "it may".
- **Whitespace-only values** (`Classes.WhitespaceOnly` entries that are white space can't be told from others by their fingerprints: they are plain entries without a partner). A reading can create such a value where the raw text has none (an indented line break read as one space). First find
  out, with a test on the present code, whether today's matcher reports one from a fold or block view that the raw matcher doesn't. If it does, those hits must stay: say how in your report, and choose the simplest exact rule (for
  instance: no gate here while a vault holds a plain entry without a partner shorter than the longest run a view can make). If that rule would switch the gate off for ordinary vaults with single-line values, **stop and report** before going on with this item.
- **The plaintext forms** (`_forms`) are looked for in the same views. A form with white space in it passes the gate when its text without the four characters is in the stripped window; a form without any can't come out of
  these views (again but for a doubled quote). Strip the forms once, at construction; clear them with the matcher as the forms themselves are.
- **A doubled quote** (`''`) in the window: the views that pair quotes hold another text. Gate them on the stripped form of the window with its quotes paired (one pass from the left, as `FoldView` pairs), or, simpler, don't gate a window that holds one. Take
  the simple way unless item 2 shows that it matters.
- `FindFoldedEscapes` and the decoded views stay as they are: escapes change other characters. (The scanner's own gate already makes each cheaper.)
- `FoldedPendingFrom` and `BlocksPendingFrom` stay exact and ungated. They may read less: `_copy.PendingFrom` looks back over a bounded number of view characters, so only that much of the end of a view need be built. Do this only if the profile says it is
  worth it, and show that the results are equal.

**Tests.** `RunOutputMatcherEquivalenceTests`: gate off and on, side by side, over at least 3,000 seeded cases: values as in T79's generator, printed raw, folded, in `|`, `>`, `|2-` and quoted scalars at depth 0 to 12, with LF, CR LF and CR CR LF ends, inside JSON strings once and twice,
own forms too; streamed at chunk sizes 1, 2 to 9, 60 to 400 and 4,096 through what `StreamRedactor` does, releases included. The same matches in the same order, the same `PendingFrom`, the same exceptions. All of `FoldedOutputTests`, `RunEscapedOutputTests`, `RunOutputMatcherTests` and `RealWritersTests` (if it is on develop) pass.

**Break-it-once:** (a) the gate ignores the `:discarded` scanner; (b) it ignores the forms; (c) it ignores `''`; (d) `FingerprintStreamMatcher` answers "no" for a text it didn't scan.

## Item 4: many blank lines after a header

`a: |2-` followed by thousands of blank lines takes about 3.5 s per 4 KB chunk: `BlockView.Head` keeps the blank lines, so up to 256 heads differ only in how many there were, and `CandidateHeads`
goes through all of them for every continuation. Make the number of distinct heads small. The blank lines stand before the window, and a hit that begins there isn't reported, so their number matters only for `RunLimit`. Results stay the same up to that limit (a random comparison with the present `Head`, kept in the tests), and the case above takes less than 20 ms per chunk
in an optimised build.

## Item 5: no allocation in `RunOutputMatcher` for text without escapes

After T79 the scanner allocates nothing, but a chunk still costs 8 to 19 KB, among it strings of **unmasked output** (`EscapeContext.Text`) left for the garbage collector. For a window without escapes and without a hit, `FindMatches` and `PendingFrom` allocate nothing after warm-up: buffers of the thread's context, reused, zeroed as T79's item 4 says; lists reused. For JSON,
do what is simple and report what is left and where it comes from. Tests as T79's item 4 (0 bytes for log text and for indented YAML text; nothing of the old text in the buffers after a shorter window, a throw, and `Dispose`; two threads at once).

**Break-it-once:** (a) leave out the zeroing; (b) bring back one `ToString`.

## At the end

`./runtests.sh` once after the last commit, the opt-in long comparisons once, item 2's tables before item 1 and after each item. Report as for T79: every break-it-once with the test that failed, and anything you noticed and left alone.

## Out of scope

- Reading a block with every possible indentation (a header on a line of its own stays a stated limit), single lines of a value, new encodings (#690).
- Gating what is decoded from escapes. `redact`'s matching. RedactingPty. One scanner instead of two (#468).
- Any hash of a part of a value.
