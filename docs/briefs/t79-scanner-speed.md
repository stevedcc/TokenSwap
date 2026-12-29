# Brief T79 (#686): run's own matching costs less per character

Detail: full

Read AGENTS.md and CLAUDE.md first. Base `origin/develop`; branch `brief/t79`. One commit per item, TDD, break-it-once as
stated, British spelling. No push to GitHub, no PR. Your two-model final review is run by the orchestrator, not by you.

## Why

`tswap run` hides every stored value in a child's output. RedactingPty does hundreds of millions of characters per second;
tswap's `FingerprintScanner` does 2 to 27 million. Measured on a quiet machine (one core of an i3-1215U, .NET 11,
optimised build, 4,096-character chunks), million characters per second:

| Stored values | Log, CRLF | Log, no line breaks | JSON, CRLF |
|---|---|---|---|
| 200 on one line | 26.6 | 26.8 | 3.8 |
| 200, and 1 of several lines | 12.1 | 15.8 | 2.4 |
| 200, and 10 of several lines | 11.2 | 15.2 | 2.0 |

Sampled profile (200 and 10 of several lines), log / JSON: `ScanRuns` 47 % / 64 %, `ScanView` 27 % / 16 %, `Scan` itself
8 % / 4 %. The matcher allocates 18-54 KB per chunk.

**A mistake here leaks a secret.** A missed hit prints a password. So the old scanner stays in the tests as the reference,
and "the same hits" is the acceptance test, before any speed.

## Rules that hold for every item

1. **Same results.** For the same sets, keys, mode and text: `Scan` adds the same hits in the same order, `PendingFrom`
   returns the same number, `MaxRawLength` and `HasValuesWithWhitespace` are the same, with and without a `ScanState`, and
   `ScanState.WalkedFrom` is the same. No hit is ever reported without its HMAC confirmed.
2. **The class documentation's promises stay true**, among them: the scanner is immutable after `Build` (concurrent scans
   are safe), and it holds no copy of the key **or of anything derived from it**. So powers of the rolling base may not be
   kept in the scanner or in a static. Compute them per `Scan` call, on the stack or in a pooled array that is cleared
   before it goes back.
3. `PendingFrom` reads only the text and the per-class aggregates it reads today (what is held back is visible in timing).
4. Nothing new is stored in the vault, and no fingerprint format changes. In particular: no hash of a value's first
   characters.
5. No new package, no `unsafe` block, no native code. `Math.BigMul`, `Vector<T>`, `Vector256`/`Vector512`, `SearchValues` and
   `MemoryMarshal`/`Unsafe` reads are allowed; an `Unsafe` read needs a comment that proves its bounds. The build is
   NativeAOT for linux-x64, osx-arm64 and win-x64: check instruction sets with `IsSupported`/`IsHardwareAccelerated`, never assume
   AVX2, and keep a scalar path that gives the same hits.
6. **Files you may change:** `TswapCore/Fingerprints/FingerprintScanner.cs`, `TswapCli/FingerprintStreamMatcher.cs`,
   `TswapTests/FingerprintScannerTests.cs`, and new files under `TswapTests/`. Not `RunOutputMatcher.cs`, `FoldView.cs`,
   `BlockView.cs`, `LineEndingViews.cs`, `RollingHash.cs`, `RunRedactionThroughputTests.cs` or `docs/security-model.md`: open PRs or
   `redact` own them. If you need a change there, stop and report it.
7. No existing test is changed, weakened or removed. An existing test that fails is a finding, not an obstacle.
8. Random texts and values only, made in the tests. Nothing here opens a vault, a key or the network. Tests need
   `TSWAP_TEST_KEY=$(openssl rand -hex 32)`; use temporary folders of your own under /tmp for anything else.

## Item 1: the reference and the comparison (tests only)

**What to do.** `TswapTests/ReferenceFingerprintScanner.cs`: the present `FingerprintScanner`, copied as it is and renamed
(class, constructor, nested types), with a header comment: "The scanner before T79, unchanged: the oracle of
`ScannerEquivalenceTests`. Don't improve it." Every later item leaves it alone.

`TswapTests/ScannerEquivalenceTests.cs`: for seeded random cases, both scanners give the same hits (order included), the same
`PendingFrom`, `MaxRawLength`, `HasValuesWithWhitespace`, and the same `WalkedFrom` with a state. Print the seed in the failure message.

Each case is: a vault of 1 to 40 value versions, and a text cut into windows.
- **Values**, mixed: single line of 1 to 70 characters; with spaces and tabs; several lines with LF, CRLF or lone CR; like a PEM
  key of 1,500 to 3,500 characters; white space only; shorter than 8 characters; non-ASCII in NFC and NFD; holding
  surrogate pairs; two names with one value; a value that is a prefix, a suffix or the middle of another; current and
  previous versions. Also a set with an entry of an unknown kind, made as `MaxRawLength_UnknownKind_AllowsFoldSlack` does.
- **Both modes** (`Anywhere`, `WholeToken`).
- **Text**: filler in four styles (log words; long runs without white space, up to 6,000 characters; white space heavy;
  a two-letter alphabet, which gives near misses) with values planted plain, in base64, in base64url, without white space, with every line
  break style, cut one character short, doubled, and overlapping one another.
- **Windows**: the whole text without a state; then as a stream with one `ScanState` per scanner, chunk sizes 1, 2 to 9, 60 to
  400, and 4,096, each next window starting where `PendingFrom` said, or (one case in four) further back, with `ExpectFrom`.
  Repeat one case in eight with a state left over from a different text.

At least 6,000 cases in the unit suite, in at most 60 s on this machine (a chunk size of 1 only on texts up to 300
characters). An opt-in test (`OptInPerfFact`) runs ten times as many with a random starting seed, which it prints.

**Also** two fixed rows that must hold on every path: a value that ends at the last character of the window, and a run whose
length is exactly a stored length, minus one and plus one.

**Break-it-once** (scratch changes, not committed; in the production scanner): (a) in `ScanRuns` make `length > whitespaceFreeRun`
into `>=`; (b) in `Scan` start at `carried` instead of `carried - MaxRawLength`; (c) leave out view 5. The equivalence tests must fail each
time. Report the seed each one failed at.

## Item 2: a speed measurement that a busy machine can't spoil (tests only)

**What to do.** `TswapTests/ScannerThroughputTests.cs`, `OptInPerfFact`, `[Trait("Category", "Perf")]`: old and new scanner in the same process, on the
same texts, taking turns in rounds of about 200 ms, at least 7 rounds each. For the three vaults and three texts of the
table above it prints both medians (million characters per second), their ratio, and the bytes allocated per 4,096-character chunk on the
measuring thread. Streams with a `ScanState`, warmed up first. The texts are made as `RunRedactionThroughputTests.LogText` and
`JsonText` make theirs (copy them; don't change that file).

It asserts nothing about time. Run it with `TSWAP_PERF=1 dotnet test TswapTests -p:Optimize=true --filter "FullyQualifiedName~ScannerThroughputTests"`,
after `dotnet build TswapTests --no-incremental -p:Optimize=true`: **without `--no-incremental` the earlier Debug assemblies are measured**, three to four times too slow.
The numbers with both sides equal (the ratio must be 0.95 to 1.05) go into this item's commit message.

## Item 3: `ScanRuns`

**What is wrong now.** For every start it walks all stored lengths, and for each it tests the class flags, whether the window was carried,
multiplies two 61-bit numbers through `UInt128`, reduces, slices the text, and looks a hash up in a 128 KiB bit set (`FilterBits = 1 << 20`),
which doesn't fit a 32 KiB first-level cache. JSON is worst because its runs without white space are long.

**What to do.**
1. **Walk runs, then lengths, then starts.** Find each maximal run without white space (`IndexOfAny`/`IndexOfAnyExcept` with `SearchValues`, not
   a delegate per character). Inside it, for each stored length L that fits:
   - a length some whitespace-free entry has: try every start of the run;
   - otherwise only starts inside its base64 or base64url runs that are at least L long; a start that is in both kinds of
     run is tried once.
   Leave out windows with `start + L <= carried`, as today, and start no earlier than `from`.
2. **A tight loop per (length, range of starts)**: hash = H[s+L] − H[s]·b^L mod 2^61−1, with `Math.BigMul` for the product, then the
   bit set; everything else (dictionary, surrogate check, HMAC) only after the bit set said yes, in a method that isn't inlined.
3. **Size the bit set by the number of entries**: the smallest power of two that is at least 64 bits per entry, at least 2^15 bits (4 KiB),
   at most 2^20. The arithmetic: 200 values with about 5 entries each are 1,000 entries, 64,000 bits, so 2^16 bits = 8 KiB,
   and at most 1 try in 64 goes on to the dictionary by chance. `FilterIndex` must take its bits from the top of the product, as now.
4. **Vectorise only if it pays.** After 1 to 3 are committed and measured, try a vector version of the loop. Keep it only if
   the JSON row gets at least 20 % faster than the scalar loop on this machine; then an internal test seam turns it off, and the
   equivalence tests run both ways. Otherwise leave it out and say what you measured.
5. Runs of white space (`WhitespaceOnly`, `TryFoldedWhitespaceRun`) keep today's logic.

`ScanFree` and `ScanView` use the same `Try`, so give them the cheaper hash and bit set too, and nothing else.

**Goal:** JSON with 200 single-line values at least 2 times the reference; no row of the table slower than 0.95 times. If JSON stays below 1.3 times after steps 1
to 3, stop, keep the branch as it is and report the profile and your numbers instead of going on.

**Break-it-once:** (a) drop the last start of each range (`<` for `<=`); (b) skip base64url runs; (c) take the bit set's index
from the low bits of the product in `SetFilter` only. The equivalence tests must fail for each.

## Item 4: no allocation per window

**What is wrong now.** Each `Scan` with a state copies the window into a new `string` (`state.Text = text.ToString()`), and each call makes
new lists, delegates and LINQ iterators. Those strings hold the child's **unmasked** output until the garbage collector reuses the
memory.

**What to do.**
- `ScanState` keeps the window in a buffer of its own that it reuses, with a length; the part no longer used is zeroed when the text shrinks, the whole old
  buffer when it grows, and everything in `Clear`. The same for the hash and count arrays (they are derived from the output and
  the key). Rented arrays that held text, hashes or powers are cleared before they go back, on every path, exceptions included.
- `FoundHits`, the lists of `Scan` and of `FingerprintStreamMatcher.FindMatches`, and the set of named spans are reused: kept in the state (per thread and view
  there already), never in the scanner. No LINQ on these paths. A scan without a state may allocate.
- If `Scan` throws, the state must not be left half written: the next `Scan` with it gives what a fresh one gives.

**Tests.**
- `GC.GetAllocatedBytesForCurrentThread` over 1,000 chunks after a warm-up of 200, through `FingerprintStreamMatcher.FindMatches` and
  `PendingFrom`: 0 bytes for log and JSON text without a hit, with 200 single-line values, and with 200 and 10 of several lines. A chunk with a hit may allocate for its label and HMAC only.
- After `Clear`, and after a window that is shorter than the one before, nothing of the old text is left in the state's buffers (read them through an internal
  accessor).
- A scan that throws (keys disposed) and then a scan with the same state and live keys: the same hits as a fresh one.
- Two threads scanning different texts with one matcher at once, 200 rounds: the same hits as alone.

**Break-it-once:** (a) leave out the zeroing of the unused part; (b) bring back one `ToString`; (c) keep the hit list in the scanner instead of the state (the
two-thread test must fail).

## At the end

`./runtests.sh` twice (the second time after the last commit), the opt-in long comparison once, and item 2's measurement. Report: what each item
did, every break-it-once with the test that failed, the table of item 2 before and after each item, what the vector attempt gave, and
anything you noticed and left alone.

## Out of scope

- Merging the line-break views into one pass (#686's idea 2): those passes exist because of real leaks. Don't touch which views are scanned, or when.
- One scanner instead of two (#468), `RunOutputMatcher`, the escape and fold views, `redact`'s `FingerprintIndex`.
- RedactingPty.
