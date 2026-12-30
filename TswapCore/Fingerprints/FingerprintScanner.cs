using System.Buffers;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
using System.Security.Cryptography;

namespace TswapCore.Fingerprints;

/// <summary>
/// Brief T16-S3: finds indexed values in streamed output from their fingerprints alone, fast enough for
/// <c>run</c>'s relay, and says how much of a chunk's end must be held back for a later chunk.
/// <para>
/// It finds what <see cref="FingerprintIndex.Scan"/> finds (the same (length, rolling hash) candidates,
/// confirmed on the HMAC; a rolling-hash match alone is never a hit; a window that cuts a surrogate pair,
/// <see cref="FingerprintIndex.SplitsASurrogatePair"/>, is never confirmed), but tries far fewer windows. Each
/// stored entry gets a class from data the set already holds: <em>whitespace-free</em> (a
/// whitespace-stripped entry, or the plain entry of a set without one), <em>base64</em>,
/// <em>base64url</em>, or <em>free</em> (the plain entry of a set that has a whitespace-stripped one: it may
/// hold line breaks, and exactly <c>W = L − S</c> of CR, LF, space and tab). A window is tried for an
/// entry length only while the class allows it: a run of allowed characters at least that long, or for
/// free entries exactly <c>W</c> of those four characters in the window. Window hashes come from prefix
/// hashes of the text, and a bitset over (length, hash) skips most dictionary lookups.
/// </para>
/// <para>
/// A PTY turns a value's <c>\n</c> into <c>\r\n</c> (and <c>\r\n</c> into <c>\r\r\n</c>), so free entries are
/// also tried on a view of the text with each <c>\r\n</c> folded to <c>\n</c>; such a hit is reported as the
/// raw span, folded <c>\r</c>s included. <see cref="MaxRawLength"/> allows for them. Brief T50a (#398): free
/// entries are also tried on the view with each <c>\n</c> not preceded by <c>\r</c> unfolded to <c>\r\n</c>
/// (a <c>\r\n</c> value printed with <c>\n</c> only); such a hit's raw span leaves the inserted <c>\r</c>s out,
/// so it is never longer than its entry and <see cref="MaxRawLength"/>, the caps and <see cref="PendingFrom(ReadOnlySpan{char})"/>
/// need nothing more. Both views are built by <see cref="LineEndingViews"/>, as <c>redact</c>'s are. Brief T65 (#434):
/// free entries are also tried on the views with every line break written as <c>\n</c>, <c>\r\n</c> or <c>\r</c>
/// (<see cref="LineEndingViews.WriteBreaks"/>); each such hit's raw span is at most <c>L + W</c> long and holds at most
/// <c>W</c> counted whitespace, so the caps and <c>PendingFrom</c> need nothing more. A window's trailing <c>\r</c> is
/// never carried: the next window decides it.
/// </para>
/// <para>
/// <see cref="PendingFrom"/> reads the text's characters and per-class aggregates only (each class's
/// longest raw length and the largest whitespace count of a free entry), both rounded up to a multiple
/// of 256, never a hash, bitset or HMAC: what it holds back is observable through timing, so it must not
/// tell a guess that shares a secret's prefix from any other word of its class. In whole-token mode
/// (brief T30) it then moves back to the start of a word it would split, by the text and a constant only
/// (<see cref="TokenBoundary.HoldOutsideWord"/>).
/// </para>
/// <para>
/// Like <see cref="FingerprintIndex"/>, the scanner keeps a reference to the <see cref="FingerprintKeys"/>
/// (no copy of the key or of anything derived from it) and works only while they stay undisposed. It is
/// immutable after <see cref="Build"/>, so concurrent scans are safe.
/// </para>
/// </summary>
public sealed class FingerprintScanner
{
    private const int Quantum = 256;
    // Brief T79 (#686): the bitset has at least 64 bits per (length, hash) entry, between 2^15 bits (4 KiB) and 2^20.
    private const int MinFilterBits = 1 << 15, MaxFilterBits = 1 << 20, FilterBitsPerEntry = 64;

    private readonly FingerprintKeys _keys;
    private readonly Dictionary<(int Length, ulong Hash), Candidate[]> _candidates;
    private readonly ulong[] _filter;
    // FilterIndex takes the top log2(bits) bits of a 64-bit product.
    private readonly int _filterShift;
    // Pruned classes: distinct lengths ascending, each with the classes that have an entry that long.
    private readonly (int Length, Classes Classes)[] _runLengths;
    // Free entries: distinct (length, whitespace count); a count of -1 means any (an unknown kind).
    private readonly (int Length, int Whitespace)[] _freeShapes;
    private readonly int _capWhitespaceFree, _capBase64, _capBase64Url, _capFree, _maxFreeWhitespace;
    // Brief T30: null in Anywhere mode; in WholeToken mode, whether each value version (name, previous) is short.
    private readonly Dictionary<(string Name, bool IsPrevious), bool>? _short;
    // Brief T79, step 4: whether TryStarts may take four starts at a time (where AVX2 is there); false only in tests.
    private readonly bool _vectors;
    // Whether some entry is whitespace-only (TryFoldedWhitespaceRun has work).
    private readonly bool _hasWhitespaceOnly;
    // Brief T79, for tests only (null otherwise): called in Confirm before each HMAC, so that a test can make a scan throw
    // after it has written part of its state.
    private readonly Action? _beforeHmac;
    // Brief T80 (#686): the white-space gate, null when there are no free entries or one has no partner (an unknown kind).
    private readonly Gate? _gate;

    /// <summary>
    /// Brief T80 (#686): the (length, rolling hash) of every free entry's whitespace-stripped partner, their distinct lengths
    /// ascending, and a bitset of their own, sized as <see cref="_filter"/> is. A match is a hint, never a hit: it is confirmed
    /// against <see cref="Entries"/> only, never with an HMAC.
    /// </summary>
    private sealed class Gate
    {
        public required HashSet<(int Length, ulong Hash)> Entries { get; init; }
        public required int[] Lengths { get; init; }
        public required ulong[] Filter { get; init; }
        public required int Shift { get; init; }
    }

    [Flags]
    private enum Classes : byte
    {
        None = 0,
        WhitespaceFree = 1,
        Base64 = 2,
        Base64Url = 4,
        // A plain entry of a set without a whitespace-stripped one is whitespace-free, or whitespace
        // only (its stripped form would be empty): also tried inside runs of whitespace.
        WhitespaceOnly = 8,
    }

    internal sealed record Candidate(string Name, bool IsPrevious, VariantKind Kind, byte[] Hmac);

    private FingerprintScanner(
        FingerprintKeys keys,
        Dictionary<(int, ulong), Candidate[]> candidates,
        (int, Classes)[] runLengths,
        (int, int)[] freeShapes,
        Dictionary<(string, bool), bool>? isShort,
        bool vectors,
        Action? beforeHmac,
        HashSet<(int, ulong)>? gate)
    {
        _keys = keys;
        _vectors = vectors;
        _beforeHmac = beforeHmac;
        _short = isShort;
        _candidates = candidates;
        _runLengths = runLengths;
        _freeShapes = freeShapes;
        _hasWhitespaceOnly = runLengths.Any(r => (r.Item2 & Classes.WhitespaceOnly) != 0);
        (_filter, _filterShift) = NewFilter(candidates.Count);
        foreach (var (length, hash) in candidates.Keys)
            SetFilter(_filter, _filterShift, length, hash);
        // Brief T80: a gate only where every free shape has a partner; none without free entries.
        if (gate is { Count: > 0 } && freeShapes.Length > 0 && freeShapes.All(f => f.Item2 > 0))
        {
            var (filter, shift) = NewFilter(gate.Count);
            foreach (var (length, hash) in gate)
                SetFilter(filter, shift, length, hash);
            _gate = new Gate { Entries = gate, Lengths = [.. gate.Select(e => e.Item1).Distinct().Order()], Filter = filter, Shift = shift };
        }

        int Longest(Classes c) => runLengths.Where(r => (r.Item2 & c) != 0).Select(r => r.Item1).DefaultIfEmpty(0).Max();
        _capWhitespaceFree = RoundUp(Longest(Classes.WhitespaceFree));
        _capBase64 = RoundUp(Longest(Classes.Base64));
        _capBase64Url = RoundUp(Longest(Classes.Base64Url));
        _capFree = RoundUp(freeShapes.Select(f => RawLength(f.Item1, f.Item2)).DefaultIfEmpty(0).Max());
        _maxFreeWhitespace = freeShapes.Any(f => f.Item2 < 0)
            ? int.MaxValue
            : RoundUp(freeShapes.Select(f => f.Item2).DefaultIfEmpty(0).Max());

        // A whitespace-only entry (WhitespaceOnly) can be found folded, as a free entry can: up to one
        // raw '\r' per character.
        MaxRawLength = Math.Max(
            runLengths.Select(r => (r.Item2 & Classes.WhitespaceOnly) != 0 ? 2 * r.Item1 : r.Item1).DefaultIfEmpty(0).Max(),
            freeShapes.Select(f => RawLength(f.Item1, f.Item2)).DefaultIfEmpty(0).Max());
    }

    /// <summary>
    /// The longest raw span of a free shape: each folded line break adds one raw <c>\r</c>, so at most
    /// <paramref name="whitespace"/> more; for a kind this build doesn't know (-1), at most L more.
    /// </summary>
    private static int RawLength(int length, int whitespace) => length + (whitespace < 0 ? length : whitespace);

    /// <summary>
    /// The longest span <see cref="Scan"/> can report, in UTF-16 code units: the longest entry, or for a
    /// free entry its length plus its whitespace count (each folded line break adds at most one raw
    /// <c>\r</c>). 0 for an empty index.
    /// </summary>
    public int MaxRawLength { get; }

    /// <summary>Brief T80, for tests: whether the scanner has a gate.</summary>
    internal bool HasGate => _gate is not null;

    /// <summary>Brief T79, for tests: the bits of the (length, hash) bitset.</summary>
    internal int FilterBitCount => _filter.Length * 64;

    /// <summary>#543: whether some indexed value holds white space, so it may be printed folded over lines.</summary>
    public bool HasValuesWithWhitespace => _capFree > 0;

    /// <summary>
    /// Indexes every entry of every set; sets computed under other keys simply never match. With
    /// <see cref="ShortValueMatching.WholeToken"/> (brief T30, <c>run</c>) a short value version
    /// (<see cref="TokenBoundary.IsShort"/>) is reported, in every form, only where it is delimited in the
    /// scanned window (whose edges count as boundaries), and <see cref="PendingFrom(ReadOnlySpan{char})"/>
    /// never splits a word it can hold (<see cref="TokenBoundary.HoldOutsideWord"/>).
    /// </summary>
    public static FingerprintScanner Build(
        IEnumerable<(string Name, bool IsPrevious, FingerprintSet Set)> sets, FingerprintKeys keys,
        ShortValueMatching shortValues = ShortValueMatching.Anywhere) => Build(sets, keys, shortValues, vectors: true);

    /// <summary>
    /// Brief T80 (#686): <see cref="Build(IEnumerable{ValueTuple{string, bool, FingerprintSet}}, FingerprintKeys, ShortValueMatching)"/>
    /// with the white-space gate on or off. Off only for measurements (<c>run</c>'s matcher offers it to its tests): the hits are
    /// the same either way.
    /// </summary>
    public static FingerprintScanner Build(
        IEnumerable<(string Name, bool IsPrevious, FingerprintSet Set)> sets, FingerprintKeys keys,
        ShortValueMatching shortValues, bool whiteSpaceGate) => Build(sets, keys, shortValues, vectors: true, gate: whiteSpaceGate);

    /// <summary>
    /// Brief T79, for tests: <paramref name="vectors"/> false keeps the scanner to its scalar loop (step 4);
    /// <paramref name="beforeHmac"/> is called before each HMAC a scan computes (a test's way to make a scan throw part-way).
    /// </summary>
    internal static FingerprintScanner Build(
        IEnumerable<(string Name, bool IsPrevious, FingerprintSet Set)> sets, FingerprintKeys keys,
        ShortValueMatching shortValues, bool vectors, Action? beforeHmac = null, bool gate = true)
    {
        ArgumentNullException.ThrowIfNull(sets);
        ArgumentNullException.ThrowIfNull(keys);

        Dictionary<(int, ulong), List<Candidate>> candidates = [];
        Dictionary<int, Classes> runLengths = [];
        HashSet<(int, int)> freeShapes = [];
        HashSet<(int, ulong)> gateEntries = [];
        Dictionary<(string, bool), bool>? isShort = shortValues == ShortValueMatching.WholeToken ? [] : null;
        foreach (var (name, isPrevious, set) in sets)
        {
            // As FingerprintIndex: two sets under one key are short only if both are (the masking side).
            if (isShort is not null)
                isShort[(name, isPrevious)] = TokenBoundary.IsShort(set) && isShort.GetValueOrDefault((name, isPrevious), true);
            foreach (var entry in set.Entries)
            {
                if (entry.Length <= 0) continue;
                var key = (entry.Length, entry.RollingHash);
                if (!candidates.TryGetValue(key, out var list))
                    candidates[key] = list = [];
                list.Add(new Candidate(name, isPrevious, entry.Kind, entry.Hmac));

                // Brief T54: a form kind is classed as its base kind, and a plain entry pairs with the
                // whitespace-stripped entry of its own spelling (Plain with WhitespaceStripped, NfcPlain with
                // NfcWhitespaceStripped, NfdPlain with NfdWhitespaceStripped), whose length differs by that
                // spelling's whitespace only. Kinds above 11 come back unchanged and reach default.
                var baseKind = entry.Kind.BaseKind();
                var stripped = baseKind == VariantKind.Plain ? StrippedOf(set, entry.Kind) : null;
                switch (baseKind)
                {
                    case VariantKind.Plain when stripped is null:
                        AddRun(runLengths, entry.Length, Classes.WhitespaceFree | Classes.WhitespaceOnly);
                        break;
                    case VariantKind.WhitespaceStripped:
                        AddRun(runLengths, entry.Length, Classes.WhitespaceFree);
                        break;
                    case VariantKind.Base64:
                        AddRun(runLengths, entry.Length, Classes.Base64);
                        break;
                    case VariantKind.Base64Url:
                        AddRun(runLengths, entry.Length, Classes.Base64Url);
                        break;
                    case VariantKind.Plain:
                        var whitespace = entry.Length - stripped!.Length;
                        freeShapes.Add((entry.Length, whitespace > 0 ? whitespace : -1));
                        // Brief T80: every reading of a free entry's value holds its partner in the stripped window.
                        if (whitespace > 0)
                            gateEntries.Add((stripped.Length, stripped.RollingHash));
                        break;
                    default:
                        // A kind this build doesn't know: tried at every start, nothing pruned.
                        freeShapes.Add((entry.Length, -1));
                        break;
                }
            }
        }

        return new FingerprintScanner(
            keys,
            candidates.ToDictionary(kv => kv.Key, kv => kv.Value.ToArray()),
            [.. runLengths.OrderBy(kv => kv.Key).Select(kv => (kv.Key, kv.Value))],
            [.. freeShapes.OrderBy(f => f.Item1).ThenBy(f => f.Item2)],
            isShort,
            vectors,
            beforeHmac,
            gate ? gateEntries : null);

        static void AddRun(Dictionary<int, Classes> runs, int length, Classes c) =>
            runs[length] = runs.GetValueOrDefault(length) | c;

        static FingerprintEntry? StrippedOf(FingerprintSet set, VariantKind plainKind) =>
            set.Entries.FirstOrDefault(e => e.Kind == plainKind + 1 && e.Length > 0);
    }

    /// <summary>
    /// What one scan of a stream leaves for the next: the window, its prefix hashes and whitespace
    /// counts, its hits (every view's, before the per-start deduplication and the whole-token filter, each with its view and entry length), and the pending
    /// point <see cref="PendingFrom(ReadOnlySpan{char}, ScanState?)"/> returned for it. A streaming redactor's next
    /// window usually starts with a part of it (its held end); what the two have in common (compared as text; without a
    /// trailing <c>\r</c>) is neither hashed nor scanned again, but for its last <see cref="MaxRawLength"/> characters (#547). Not thread-safe: one per stream (the stream matcher keeps one per thread).
    /// It holds the last window's text, i.e. output, until the next scan replaces it. Brief T79 (#686): in buffers of its own,
    /// reused from window to window, with the lists of the scan, so that a scan with a state allocates nothing; what a
    /// shorter window leaves unused is zeroed, and <see cref="Clear"/> zeroes everything (as does a scan that throws).
    /// </summary>
    public sealed class ScanState
    {
        // Brief T79 (#686): the last window's text, prefix hashes and whitespace counts live in buffers of the state's own,
        // reused from window to window: what a shorter window leaves unused is zeroed, a buffer that grows is zeroed before
        // it is let go, and Clear zeroes them all. Each holds output, or values derived from it and the key.
        private char[] _text = [];
        private int _length;
        internal ulong[] Prefix = [];
        internal int PrefixUsed;
        internal int[] Counts = [];
        internal int CountsUsed;
        // The last scan's hits, and the list the next one fills (they swap), with the scan's other lists: reused, so a scan
        // with a state allocates nothing for them.
        internal List<ScanHit> Hits = [];
        internal List<ScanHit> Spare = [];
        internal readonly FoundHits Found = new();
        internal readonly Dictionary<(int Start, string Name, bool IsPrevious, VariantKind Kind, int EntryLength), int> First = [];
        internal readonly List<ScanHit> Unique = [];
        internal int Pending = -1;

        /// <summary>#547, for tests: the first start the last scan walked.</summary>
        internal int WalkedFrom;

        /// <summary>Brief T80, for tests: how often the readings of free entries ran, one per region (never reset).</summary>
        internal long ReadingsRan;

        // Brief T80 (#686): the stripped window (the window without CR, LF, space and tab) and its prefix hashes, carried as
        // the text is, in buffers reused as the others are; valid only after a scan of a scanner with a gate.
        internal char[] Stripped = [];
        internal int StrippedUsed;
        internal ulong[] StrippedPrefix = [];
        internal int StrippedPrefixUsed;
        internal bool StrippedValid;
        // The gate's matches in the last window, as raw spans [Start, End) (the next scan's list to fill, and the regions of
        // this one): reused, as the hit lists are.
        internal List<(int Start, int End)> GateMatches = [];
        internal List<(int Start, int End)> GateSpare = [];
        internal readonly List<(int Start, int End)> Regions = [];

        /// <summary>Brief T80, for tests: the stripped window's buffers, whole, and the number of gate matches kept.</summary>
        internal ReadOnlySpan<char> StrippedTextBuffer => Stripped;

        internal ReadOnlySpan<ulong> StrippedPrefixBuffer => StrippedPrefix;

        internal int GateMatchCount => GateMatches.Count + GateSpare.Count + Regions.Count;

        /// <summary>The last window's text.</summary>
        internal ReadOnlySpan<char> Text => _text.AsSpan(0, _length);

        /// <summary>Brief T79, for tests: the whole of each buffer, and the number of hits kept.</summary>
        internal ReadOnlySpan<char> TextBuffer => _text;

        internal ReadOnlySpan<ulong> PrefixBuffer => Prefix;

        internal ReadOnlySpan<int> CountsBuffer => Counts;

        internal int HitCount => Hits.Count + Spare.Count + Found.Items.Count + Unique.Count + First.Count;

        /// <summary>Keeps <paramref name="text"/> as the last window: copied into the buffer, the rest of it zeroed.</summary>
        internal void SetText(ReadOnlySpan<char> text)
        {
            if (_text.Length < text.Length)
            {
                _text.AsSpan().Clear();
                _text = new char[Grown(_text.Length, text.Length)];
            }
            text.CopyTo(_text);
            if (_length > text.Length)
                _text.AsSpan(text.Length, _length - text.Length).Clear();
            _length = text.Length;
        }

        /// <summary>A new buffer's size: at least <paramref name="needed"/>, and at least twice the old one, so that it grows rarely.</summary>
        internal static int Grown(int old, int needed) => Math.Max(needed, (int)Math.Min(Array.MaxLength, 2L * old));

        /// <summary>
        /// #547: where the next window is expected to start in the last one, when another matcher holds more than the
        /// scanner's own <see cref="PendingFrom(ReadOnlySpan{char}, ScanState?)"/>. A guess: the text is compared.
        /// </summary>
        public void ExpectFrom(int start) => Pending = start;

        /// <summary>Forgets the last window (its text and arrays, all zeroed), so nothing of the output stays behind.</summary>
        public void Clear()
        {
            _text.AsSpan().Clear();
            _length = 0;
            Prefix.AsSpan().Clear();
            PrefixUsed = 0;
            Counts.AsSpan().Clear();
            CountsUsed = 0;
            Hits.Clear();
            Spare.Clear();
            Found.Items.Clear();
            Found.View = 0;
            Found.Offset = 0;
            First.Clear();
            Unique.Clear();
            Pending = -1;
            Stripped.AsSpan().Clear();
            StrippedUsed = 0;
            StrippedPrefix.AsSpan().Clear();
            StrippedPrefixUsed = 0;
            StrippedValid = false;
            GateMatches.Clear();
            GateSpare.Clear();
            Regions.Clear();
        }
    }

    /// <summary>
    /// Adds the confirmed hits in <paramref name="text"/> to <paramref name="hits"/>, in text coordinates, ordered by
    /// start, then length descending. First, of hits with the same start, name, previous flag, kind and entry length,
    /// only the earliest view's is kept (brief T65, #434). Then, in whole-token mode, a short version's hit that isn't
    /// delimited in <paramref name="text"/> is dropped, so it never hides an equal span of another value. Last, hits
    /// with an equal span are reported once: the first in tie order (name ordinal, current before previous, then kind).
    /// </summary>
    public void Scan(ReadOnlySpan<char> text, List<FingerprintHit> hits) => Scan(text, hits, state: null);

    /// <summary>
    /// <see cref="Scan(ReadOnlySpan{char}, List{FingerprintHit})"/>, reusing what <paramref name="state"/>
    /// carries from the previous window of the same stream when this window starts with a part of it
    /// (compared as text); the hits are the same either way. Updates <paramref name="state"/> for the next window.
    /// </summary>
    public void Scan(ReadOnlySpan<char> text, List<FingerprintHit> hits, ScanState? state)
    {
        ArgumentNullException.ThrowIfNull(hits);
        // Brief T79 (#686): a scan without a state works in a state of its own, cleared at the end.
        ScanState? own = null;
        try
        {
            var b = _keys.RollingBase;
            if (text.Length == 0 || _candidates.Count == 0)
                return;

            // The carried part: what this window has in common with the previous one, read from where this one starts in it.
            // #547: that is the pending point, or the previous window's start when another matcher held all of it; the text
            // is compared, so a wrong guess costs a scan and never a hit. Brief T65 (#434): a \r at the end of it is never
            // carried: what follows it decides it (it may be the \r of a \r\n, which a view hit ending at it took for a
            // whole line break).
            int origin = 0, carried = 0;
            if (state is not null && state.Text.Length > 0)
            {
                var previous = state.Text;
                carried = Common(text, previous);
                // Never from right after a \r, which this window doesn't have: a view hit there may have begun with the \n that
                // the \r\n view writes after a lone \r, and a \n that followed it was half of one break.
                if (state.Pending > 0 && state.Pending < previous.Length && previous[state.Pending - 1] != '\r'
                    && Common(text, previous[state.Pending..]) is var other && other > carried)
                    (origin, carried) = (state.Pending, other);
            }
            var held = origin + carried;

            // #547: a hit that isn't carried ends at or after carried and is at most MaxRawLength long, so no start before this
            // can give one; the starts before it are not walked again. A \r just before it is walked too: the views read
            // what follows a \r by it.
            var from = Math.Max(0, carried - MaxRawLength);
            if (from > 0 && text[from - 1] == '\r')
                from--;
            if (state is not null)
                state.WalkedFrom = from;

            ScanCore(text, hits, state ?? (own = new ScanState()), b, origin, carried, held, from);
        }
        catch
        {
            // Never half written: whatever threw (the keys disposed, before or in the middle of the scan), the next scan
            // with this state starts as a fresh one would.
            state?.Clear();
            own?.Clear();
            throw;
        }
        own?.Clear();

        static int Common(ReadOnlySpan<char> text, ReadOnlySpan<char> previous)
        {
            var common = text.CommonPrefixLength(previous);
            return common > 0 && previous[common - 1] == '\r' ? common - 1 : common;
        }
    }

    private void ScanCore(ReadOnlySpan<char> text, List<FingerprintHit> hits, ScanState work, ulong b, int origin, int carried, int held, int from)
    {
        var n = text.Length;
        var found = work.Found;
        found.View = 0;
        found.Offset = 0;
        var items = work.Spare;
        items.Clear();
        found.Items = items;

        // Brief T80: where the carried part's stripped text lies in the last stripped window, read off the last window's
        // counts before they move. Without a valid stripped window (none kept, or another scanner's), it is built anew and
        // searched whole.
        var gate = _gate;
        var keep = gate is not null && carried > 0 && work.StrippedValid;
        int strippedOrigin = 0, strippedCarried = 0;
        if (keep)
        {
            var old = work.Counts;
            strippedOrigin = origin - (old[origin] - old[0]);
            strippedCarried = held - (old[held] - old[0]) - strippedOrigin;
        }
        work.StrippedValid = false;
        if (gate is null && (work.StrippedUsed > 0 || work.StrippedPrefixUsed > 0 || work.GateMatches.Count > 0))
            ClearStripped(work);

        // Hashes and counts keep the previous window's origin: a window's hash and count are differences, so any common
        // origin gives the same values. The carried part moves to the front of the state's own arrays.
        var prefix = Carry(ref work.Prefix, ref work.PrefixUsed, origin, carried, n + 1);
        var counts = _freeShapes.Length > 0 ? Carry(ref work.Counts, ref work.CountsUsed, origin, carried, n + 1) : null;
        if (counts is null && work.CountsUsed > 0)
        {
            work.Counts.AsSpan(0, work.CountsUsed).Clear();
            work.CountsUsed = 0;
        }
        if (carried > 0)
        {
            // A hit of a view that writes line breaks anew (2 and up) may end with a \r it wrote before the \n that
            // comes next, so one that ends at held is not carried: the view is scanned again there and finds it if it
            // still holds.
            foreach (var hit in work.Hits)
                if (hit.Start >= origin && hit.Start + hit.Length is var end && (hit.View >= 2 ? end < held : end <= held))
                    items.Add(hit with { Start = hit.Start - origin });
        }
        else
        {
            prefix[0] = 0;
            if (counts is not null) counts[0] = 0;
        }
        for (var i = carried; i < n; i++)
            prefix[i + 1] = MultiplyAdd(prefix[i], b, text[i]);
        if (counts is not null)
            for (var i = carried; i < n; i++)
                counts[i + 1] = counts[i] + (IsWhitespace(text[i]) ? 1 : 0);

        // Each hit carries its view's index: 0 raw, 1 folded (the whitespace-run hits of TryFoldedWhitespaceRun
        // too), 2 unfolded, 3 every break as \n, 4 as \r\n, 5 as \r (brief T65, #434), the order they are scanned.
        if (_runLengths.Length > 0)
            ScanRuns(text, prefix, b, from, carried, found);
        if (_freeShapes.Length > 0)
        {
            found.View = 0;
            // The powers of the base are derived from the key: on the stack or in a pooled array, cleared before it goes back.
            var count = _freeShapes.Length;
            ulong[]? rentedPowers = count <= StackPowers ? null : ArrayPool<ulong>.Shared.Rent(count);
            var powers = (rentedPowers is null ? stackalloc ulong[StackPowers] : rentedPowers).Slice(0, count);
            try
            {
                for (var k = 0; k < count; k++)
                    powers[k] = RollingHash.Power(b, _freeShapes[k].Length);
                if (gate is null)
                {
                    work.ReadingsRan++;
                    ScanFree(text, prefix, counts!, powers, from, text.Length, carried, found);
                    var viewed = text[from..];
                    found.Offset = from;
                    // #450: what the views don't try again. A hit that ends before this was found in the previous window and is
                    // carried (above); one in the folded view, which writes no break of its own, also when it ends there.
                    var done = carried - from;
                    if (LineEndingViews.HasCrLf(viewed))
                        ScanView(viewed, view: 1, b, powers, done + 1, found);
                    if (LineEndingViews.HasBareLf(viewed))
                        ScanView(viewed, view: 2, b, powers, done, found);
                    // Brief T65 (#434): each new view only when it can differ from the views already scanned.
                    if (LineEndingViews.HasLoneCr(viewed))
                    {
                        ScanView(viewed, view: 3, b, powers, done, found);
                        ScanView(viewed, view: 4, b, powers, done, found);
                    }
                    if (viewed.Contains('\n'))
                        ScanView(viewed, view: 5, b, powers, done, found);
                    found.Offset = 0;
                }
                else
                {
                    var regions = GateRegions(gate, text, counts!, work, b, origin, carried, held, from, keep, strippedOrigin, strippedCarried);
                    if (regions.Count > 0)
                        GatedReadings(text, prefix, counts!, powers, b, from, carried, regions, work, found);
                }
            }
            finally
            {
                powers.Clear();
                if (rentedPowers is not null)
                    ArrayPool<ulong>.Shared.Return(rentedPowers);
            }
        }

        // The window and its hits are the state's now; the last window's hit list is the next scan's to fill.
        work.SetText(text);
        work.StrippedValid = gate is not null && _freeShapes.Length > 0;
        work.Pending = -1;
        work.Spare = work.Hits;
        work.Spare.Clear();
        work.Hits = items;

        if (items.Count == 0)
            return;

        // Brief T65 (#434): one hit per raw start and candidate (start, name, previous, kind and entry length), the
        // earliest view's (the first found on a tie), as redact's Entries keeps the first span per raw start. Two such
        // hits are the same entry over the same value text and differ only in which break characters the span takes.
        // The view order is load-bearing: for abc def-gh\r in x: abc def-gh\n the unfolded view gives (3, 10) and the
        // \r view (3, 11); the unfolded one is kept, so run keeps the line feed as redact does
        // (FingerprintScannerTests.Scan_LineEndings_ExactlyOneHit).
        var unique = work.Unique;
        unique.Clear();
        if (items.Count == 1)
            unique.Add(items[0]);
        else
            EarliestViews(items, work.First, unique);
        CollectionsMarshal.AsSpan(unique).Sort(ScanOrder);
        // Brief T30: the state keeps the hits before this filter (a carried one is filtered again against the next window,
        // where its right neighbour may be known); the filter runs before the equal-span dedupe. Of hits with an equal span,
        // the first kept is reported.
        int lastStart = -1, lastLength = -1;
        foreach (var hit in unique)
        {
            if (_short is not null && _short.TryGetValue((hit.Candidate.Name, hit.Candidate.IsPrevious), out var isShort) && isShort
                && !TokenBoundary.IsDelimited(text, hit.Start, hit.Length))
                continue;
            if (hit.Start == lastStart && hit.Length == lastLength)
                continue;
            (lastStart, lastLength) = (hit.Start, hit.Length);
            hits.Add(new FingerprintHit(hit.Candidate.Name, hit.Candidate.IsPrevious, hit.Candidate.Kind, hit.Start, hit.Length));
        }
        unique.Clear();
    }

    /// <summary>
    /// The state's array of prefix hashes or counts, at least <paramref name="needed"/> long, with the carried
    /// <paramref name="carried"/> + 1 values from <paramref name="origin"/> moved to its front. A buffer that grows is
    /// zeroed before it is let go; of one that doesn't, what the new window won't use is zeroed.
    /// </summary>
    private static T[] Carry<T>(ref T[] buffer, ref int used, int origin, int carried, int needed) where T : struct =>
        CarryExact(ref buffer, ref used, origin, carried > 0 ? carried + 1 : 0, needed);

    /// <summary>
    /// <see cref="Carry"/> with the number of values to move given exactly: <paramref name="count"/> from <paramref name="origin"/>
    /// to the front (brief T80: the stripped window's text moves one value fewer than its prefix hashes).
    /// </summary>
    private static T[] CarryExact<T>(ref T[] buffer, ref int used, int origin, int count, int needed) where T : struct
    {
        var old = buffer;
        if (old.Length < needed)
        {
            var bigger = new T[ScanState.Grown(old.Length, needed)];
            if (count > 0)
                old.AsSpan(origin, count).CopyTo(bigger);
            old.AsSpan().Clear();
            buffer = bigger;
        }
        else
        {
            if (count > 0 && origin > 0)
                old.AsSpan(origin, count).CopyTo(old);
            if (used > needed)
                old.AsSpan(needed, used - needed).Clear();
        }
        used = needed;
        return buffer;
    }

    /// <summary>The order hits are reported in, <see cref="FingerprintHit.ScanOrder"/>'s on a found hit's fields.</summary>
    private static readonly Comparison<ScanHit> ScanOrder = static (x, y) =>
    {
        var cmp = x.Start.CompareTo(y.Start);
        if (cmp != 0) return cmp;
        cmp = y.Length.CompareTo(x.Length);
        if (cmp != 0) return cmp;
        cmp = string.CompareOrdinal(x.Candidate.Name, y.Candidate.Name);
        if (cmp != 0) return cmp;
        cmp = x.Candidate.IsPrevious.CompareTo(y.Candidate.IsPrevious);
        return cmp != 0 ? cmp : x.Candidate.Kind.CompareTo(y.Candidate.Kind);
    };

    /// <summary>
    /// The smallest index from which an occurrence could still start in <paramref name="text"/> and end
    /// past it, <c>text.Length</c> when none can. Per class, a start must lie in the trailing run of the
    /// class's characters (whitespace-free, base64, base64url) or, for free entries, see at most the
    /// largest whitespace count (CR, LF, space, tab, counted with <c>\r\n</c> folded), and no earlier than
    /// <c>text.Length − (cap − 1)</c>; caps and the whitespace count are rounded up to a multiple of 256.
    /// With free entries at least the last character is always held, so a <c>\r</c> waiting for its
    /// <c>\n</c> is never emitted early. In whole-token mode (brief T30) a point inside a run of word
    /// characters moves back to the run's start when that is at most <see cref="TokenBoundary.WordHoldLimit"/>
    /// characters back.
    /// </summary>
    public int PendingFrom(ReadOnlySpan<char> text) => PendingFrom(text, state: null);

    /// <summary>
    /// <see cref="PendingFrom(ReadOnlySpan{char})"/>, remembered in <paramref name="state"/> when
    /// <paramref name="text"/> is the window the state's last scan saw (the value does not depend on it).
    /// </summary>
    public int PendingFrom(ReadOnlySpan<char> text, ScanState? state)
    {
        var pendingFrom = PendingFromCore(text);
        if (state is not null && text.SequenceEqual(state.Text))
            state.Pending = pendingFrom;
        return pendingFrom;
    }

    private int PendingFromCore(ReadOnlySpan<char> text)
    {
        var n = text.Length;
        var pending = n;
        if (_capWhitespaceFree > 0)
            pending = Math.Min(pending, Math.Max(TrailingRun(text, IsWhitespaceFree), n - (_capWhitespaceFree - 1)));
        if (_capBase64 > 0)
            pending = Math.Min(pending, Math.Max(TrailingRun(text, IsBase64), n - (_capBase64 - 1)));
        if (_capBase64Url > 0)
            pending = Math.Min(pending, Math.Max(TrailingRun(text, IsBase64Url), n - (_capBase64Url - 1)));
        if (_capFree > 0)
        {
            var lower = Math.Max(0, n - (_capFree - 1));
            var start = lower;
            var whitespace = 0;
            for (var i = n - 1; i >= lower; i--)
            {
                var c = text[i];
                if (IsWhitespace(c) && !(c == '\r' && i + 1 < n && text[i + 1] == '\n') && ++whitespace > _maxFreeWhitespace)
                {
                    start = i + 1;
                    break;
                }
            }
            pending = Math.Min(pending, start);
        }
        pending = Math.Max(0, pending);
        // Brief T30: the next window starts on a word's first character, where "the window's start is a
        // boundary" is true. Reads the text and a constant only, like everything above.
        if (_short is not null && _candidates.Count > 0)
            pending = TokenBoundary.HoldOutsideWord(text, pending);
        return pending;
    }

    // ── scanning ─────────────────────────────────────────────────────────────────────

    /// <summary>
    /// The run classes over the raw text (view 0). Brief T79 (#686): it walks runs, then lengths, then starts. Each run of
    /// whitespace is tried as before (its whitespace-only entries at every start, and folded on its own). In each maximal
    /// run without whitespace, each stored length that fits is tried at every start when some whitespace-free entry has it,
    /// and otherwise only at the starts inside the run's base64 or base64url runs that are at least that long (a start in
    /// both kinds of run once). A window that ends by <paramref name="carried"/> was tried in the previous one, and no start
    /// is before <paramref name="from"/>.
    /// </summary>
    private void ScanRuns(ReadOnlySpan<char> text, ulong[] prefix, ulong b, int from, int carried, FoundHits found)
    {
        found.View = 0;
        var count = _runLengths.Length;
        // The powers of the base are derived from the key: they live for this call only, on the stack or in a pooled array
        // that is cleared before it goes back.
        ulong[]? rentedPowers = count <= StackPowers ? null : ArrayPool<ulong>.Shared.Rent(count);
        var powers = (rentedPowers is null ? stackalloc ulong[StackPowers] : rentedPowers).Slice(0, count);
        int[]? runs = null;
        try
        {
            for (var k = 0; k < count; k++)
                powers[k] = RollingHash.Power(b, _runLengths[k].Length);
            var n = text.Length;
            for (var s = from; s < n;)
            {
                if (IsWhitespace(text[s]))
                {
                    var other = text[s..].IndexOfAnyExcept(Whitespace);
                    var end = other < 0 ? n : s + other;
                    TryFoldedWhitespaceRun(text, s, end, b, carried, found);
                    for (; s < end; s++)
                    {
                        for (var k = 0; k < count && _runLengths[k].Length <= end - s; k++)
                        {
                            if ((_runLengths[k].Classes & Classes.WhitespaceOnly) != 0 && s + _runLengths[k].Length > carried)
                                TryStarts(text, prefix, powers[k], _runLengths[k].Length, s, s, found);
                        }
                    }
                    continue;
                }
                var space = text[s..].IndexOfAny(Whitespace);
                var runEnd = space < 0 ? n : s + space;
                ScanWhitespaceFreeRun(text, prefix, powers, s, runEnd, carried, ref runs, found);
                s = runEnd;
            }
        }
        finally
        {
            powers.Clear();
            if (rentedPowers is not null)
                ArrayPool<ulong>.Shared.Return(rentedPowers);
            if (runs is not null)
            {
                runs.AsSpan().Clear();
                ArrayPool<int>.Shared.Return(runs);
            }
        }
    }

    private const int StackPowers = 256;

    /// <summary>
    /// One run without whitespace, <c>[start, end)</c>, for every stored length that fits. <paramref name="runs"/> holds the
    /// bounds of its base64 and base64url runs once a length needs them (rented once per scan, sized for the whole text).
    /// </summary>
    private void ScanWhitespaceFreeRun(ReadOnlySpan<char> text, ulong[] prefix, ReadOnlySpan<ulong> powers, int start, int end, int carried,
        ref int[]? runs, FoundHits found)
    {
        var length = end - start;
        // Each kind's runs as (start, end) pairs: at most one run per two characters, so length + 1 ints are enough.
        var half = length + 1;
        int base64Runs = -1, base64UrlRuns = 0;
        for (var k = 0; k < _runLengths.Length; k++)
        {
            var (l, classes) = _runLengths[k];
            if (l > length)
                break;
            var first = Math.Max(start, carried - l + 1);
            if ((classes & Classes.WhitespaceFree) != 0)
            {
                TryStarts(text, prefix, powers[k], l, first, end - l, found);
                continue;
            }
            var base64 = (classes & Classes.Base64) != 0;
            var base64Url = (classes & Classes.Base64Url) != 0;
            if (!base64 && !base64Url)
                continue;
            if (base64Runs < 0)
            {
                runs ??= ArrayPool<int>.Shared.Rent(2 * (text.Length + 1));
                base64Runs = FindRuns(text, start, end, Base64Chars, runs.AsSpan(0, half));
                base64UrlRuns = FindRuns(text, start, end, Base64UrlChars, runs.AsSpan(half, half));
            }
            // The starts of both kinds' runs at least l long, merged by start; a start in both is tried once.
            var a = base64 ? runs.AsSpan(0, 2 * base64Runs) : [];
            var u = base64Url ? runs.AsSpan(half, 2 * base64UrlRuns) : [];
            var next = first;
            int i = 0, j = 0;
            while (true)
            {
                while (i < a.Length && a[i + 1] - a[i] < l) i += 2;
                while (j < u.Length && u[j + 1] - u[j] < l) j += 2;
                ReadOnlySpan<int> pick;
                if (i < a.Length && (j >= u.Length || a[i] <= u[j]))
                {
                    pick = a.Slice(i, 2);
                    i += 2;
                }
                else if (j < u.Length)
                {
                    pick = u.Slice(j, 2);
                    j += 2;
                }
                else
                    break;
                var last = pick[1] - l;
                var from = Math.Max(next, pick[0]);
                if (from <= last)
                {
                    TryStarts(text, prefix, powers[k], l, from, last, found);
                    next = last + 1;
                }
            }
        }
    }

    /// <summary>
    /// The maximal runs of <paramref name="allowed"/> characters in <c>[start, end)</c> of <paramref name="text"/>, written
    /// to <paramref name="bounds"/> as (start, end) pairs; returns how many.
    /// </summary>
    private static int FindRuns(ReadOnlySpan<char> text, int start, int end, SearchValues<char> allowed, Span<int> bounds)
    {
        var runs = 0;
        for (var p = start; p < end;)
        {
            var at = text[p..end].IndexOfAny(allowed);
            if (at < 0)
                break;
            var runStart = p + at;
            var stop = text[runStart..end].IndexOfAnyExcept(allowed);
            var runEnd = stop < 0 ? end : runStart + stop;
            bounds[2 * runs] = runStart;
            bounds[2 * runs + 1] = runEnd;
            runs++;
            p = runEnd;
        }
        return runs;
    }

    /// <summary>
    /// Brief T79 (#686): the windows of <paramref name="length"/> at every start from <paramref name="first"/> to
    /// <paramref name="last"/> (both included) of the raw text, hashed from prefix hashes and checked in the bitset; the rest
    /// (<see cref="Confirm"/>) only on a bitset hit. Step 4: where AVX2 is there (<see cref="Avx2.IsSupported"/>), four
    /// starts at a time, the product from 32-bit halves; elsewhere, and for the starts left over, the scalar loop, which
    /// gives the same hashes (ScannerEquivalenceTests runs both).
    /// </summary>
    private void TryStarts(ReadOnlySpan<char> text, ulong[] prefix, ulong power, int length, int first, int last, FoundHits found)
    {
        var sink = new ConfirmSink(this, text, found);
        TryStarts(prefix, _filter, _filterShift, power, length, first, last, ref sink);
    }

    /// <summary>What <see cref="TryStarts{TSink}"/> does with a window the bitset has (brief T80: the scan's hits, or the gate's matches).</summary>
    private interface IStartSink
    {
        void Hit(int start, int length, ulong hash);
    }

    /// <summary>A bitset hit of the raw text goes on to <see cref="Confirm"/>.</summary>
    private readonly ref struct ConfirmSink : IStartSink
    {
        private readonly FingerprintScanner _scanner;
        private readonly ReadOnlySpan<char> _text;
        private readonly FoundHits _found;

        public ConfirmSink(FingerprintScanner scanner, ReadOnlySpan<char> text, FoundHits found)
        {
            _scanner = scanner;
            _text = text;
            _found = found;
        }

        public void Hit(int start, int length, ulong hash) => _scanner.Confirm(_text.Slice(start, length), hash, start, length, _found);
    }

    /// <summary>
    /// The loop of <see cref="TryStarts(ReadOnlySpan{char}, ulong[], ulong, int, int, int, FoundHits)"/> over any prefix hashes
    /// and bitset (brief T80: also the stripped window's, with the gate's bitset); <paramref name="sink"/> gets each window
    /// the bitset has.
    /// </summary>
    private void TryStarts<TSink>(ulong[] prefix, ulong[] filter, int shift, ulong power, int length, int first, int last, ref TSink sink)
        where TSink : IStartSink, allows ref struct
    {
        if (first > last)
            return;
        var mixed = (ulong)length * LengthMix;
        var ends = prefix.AsSpan(length, last + 1);
        var starts = prefix.AsSpan(0, last + 1);
        var s = first;
        if (_vectors && Avx2.IsSupported && last - first + 1 >= Vector256<ulong>.Count)
        {
            // Four starts at a time: a·b^L mod p from 32-bit halves (vpmuludq), then the bitset per lane.
            var modulus = Vector256.Create(RollingHash.Modulus);
            var low32 = Vector256.Create(0xFFFF_FFFFUL);
            var low29 = Vector256.Create((1UL << 29) - 1);
            var p0 = Vector256.Create(power & 0xFFFF_FFFFUL);
            var p1 = Vector256.Create(power >> 32);
            Span<ulong> hashes = stackalloc ulong[4];
            try
            {
                for (; s + 3 <= last; s += 4)
                {
                    var a = Vector256.Create(starts.Slice(s, 4));
                    var e = Vector256.Create(ends.Slice(s, 4));
                    var a0 = a & low32;
                    var a1 = Vector256.ShiftRightLogical(a, 32);
                    var ll = Avx2.Multiply(a0.AsUInt32(), p0.AsUInt32());
                    var mid = Avx2.Multiply(a0.AsUInt32(), p1.AsUInt32()) + Avx2.Multiply(a1.AsUInt32(), p0.AsUInt32());
                    var hh = Avx2.Multiply(a1.AsUInt32(), p1.AsUInt32());
                    // a·b = hh·2^64 + mid·2^32 + ll, and 2^61 ≡ 1: 2^64 ≡ 8, mid·2^32 ≡ (mid >> 29) + (mid mod 2^29)·2^32.
                    var sum = Vector256.ShiftLeft(hh, 3) + Vector256.ShiftRightLogical(mid, 29) + Vector256.ShiftLeft(mid & low29, 32)
                              + (ll & modulus) + Vector256.ShiftRightLogical(ll, 61);
                    var product = (sum & modulus) + Vector256.ShiftRightLogical(sum, 61);
                    product -= Vector256.GreaterThanOrEqual(product, modulus) & modulus;
                    var hash = e + modulus - product;
                    hash -= Vector256.GreaterThanOrEqual(hash, modulus) & modulus;
                    hash.CopyTo(hashes);
                    for (var lane = 0; lane < 4; lane++)
                    {
                        var h = hashes[lane];
                        var i = (int)(((h ^ mixed) * IndexMix) >> shift);
                        if ((filter[i >> 6] & (1UL << (i & 63))) != 0)
                            sink.Hit(s + lane, length, h);
                    }
                }
            }
            finally
            {
                // The window hashes are derived from the output and the key: never left on the stack (also when Confirm throws).
                hashes.Clear();
            }
        }
        for (; s <= last; s++)
        {
            var hash = ends[s] + RollingHash.Modulus - Multiply(starts[s], power);
            if (hash >= RollingHash.Modulus) hash -= RollingHash.Modulus;
            var i = (int)(((hash ^ mixed) * IndexMix) >> shift);
            if ((filter[i >> 6] & (1UL << (i & 63))) != 0)
                sink.Hit(s, length, hash);
        }
    }

    /// <summary>
    /// Whitespace-only entries on a raw whitespace run printed through a PTY (each <c>\n</c> as
    /// <c>\r\n</c>): the run is folded on its own (runs are short, so this costs next to nothing) and its
    /// windows tried with their raw spans. Runs without a <c>\r\n</c> are covered by the raw tries.
    /// </summary>
    private void TryFoldedWhitespaceRun(ReadOnlySpan<char> text, int start, int end, ulong b, int carried, FoundHits found)
    {
        var run = text[start..end];
        if (!_hasWhitespaceOnly || !run.Contains("\r\n", StringComparison.Ordinal))
            return;
        // Long runs in pooled arrays, cleared before they go back (the folded one holds output).
        char[]? rentedFolded = null;
        int[]? rentedStart = null, rentedEnd = null;
        Span<char> folded = run.Length <= 512 ? stackalloc char[run.Length] : (rentedFolded = ArrayPool<char>.Shared.Rent(run.Length)).AsSpan(0, run.Length);
        Span<int> rawStart = run.Length <= 512 ? stackalloc int[run.Length] : (rentedStart = ArrayPool<int>.Shared.Rent(run.Length)).AsSpan(0, run.Length);
        Span<int> rawEnd = run.Length <= 512 ? stackalloc int[run.Length] : (rentedEnd = ArrayPool<int>.Shared.Rent(run.Length)).AsSpan(0, run.Length);
        try
        {
            TryFolded(run, start, folded, rawStart, rawEnd, b, carried, found);
        }
        finally
        {
            folded.Clear();
            rawStart.Clear();
            rawEnd.Clear();
            if (rentedFolded is not null) ArrayPool<char>.Shared.Return(rentedFolded);
            if (rentedStart is not null) ArrayPool<int>.Shared.Return(rentedStart);
            if (rentedEnd is not null) ArrayPool<int>.Shared.Return(rentedEnd);
        }
    }

    private void TryFolded(ReadOnlySpan<char> run, int start, Span<char> folded, Span<int> rawStart, Span<int> rawEnd, ulong b, int carried, FoundHits found)
    {
        var m = 0;
        for (var i = 0; i < run.Length; i++)
        {
            var pair = run[i] == '\r' && i + 1 < run.Length && run[i + 1] == '\n';
            folded[m] = pair ? '\n' : run[i];
            rawStart[m] = start + i;
            if (pair) i++;
            rawEnd[m] = start + i + 1;
            m++;
        }
        for (var fs = 0; fs < m; fs++)
        {
            foreach (var (length, classes) in _runLengths)
            {
                if (fs + length > m)
                    break;
                if ((classes & Classes.WhitespaceOnly) == 0 || rawEnd[fs + length - 1] <= carried)
                    continue;
                var window = folded.Slice(fs, length);
                var view = found.View;
                found.View = 1;
                TryHash(window, RollingHash.Of(window, b), rawStart[fs], rawEnd[fs + length - 1] - rawStart[fs], found);
                found.View = view;
            }
        }
    }

    /// <summary>
    /// Free entries over the raw text, in windows that start at <paramref name="from"/> or later and end by
    /// <paramref name="end"/> (brief T80: a region's); a window that ends by <paramref name="carried"/> was tried in the previous one.
    /// </summary>
    private void ScanFree(ReadOnlySpan<char> text, ulong[] prefix, int[] counts, ReadOnlySpan<ulong> powers, int from, int end, int carried, FoundHits found)
    {
        for (var k = 0; k < _freeShapes.Length; k++)
        {
            var (length, whitespace) = _freeShapes[k];
            for (var s = Math.Max(from, carried - length + 1); (s = NextWithCount(counts, end, s, length, whitespace)) >= 0; s++)
                Try(text, prefix, powers[k], s, length, s, length, found);
        }
    }

    // ── brief T80 (#686): the white-space gate ───────────────────────────────────────

    /// <summary>
    /// Brief T80: builds the stripped window (the text without CR, LF, space and tab) and its prefix hashes, carrying what the
    /// last window had in common with this one, finds the gate's matches in it (the new ones, whose last character is at or
    /// after <paramref name="carried"/>, and the last window's that lie in the common text), and returns their regions: each
    /// match's raw span, from no earlier than <paramref name="from"/>, widened over the white space before and after it,
    /// those that end before <paramref name="carried"/> left out, overlapping and touching ones merged, by start.
    /// </summary>
    /// <remarks>
    /// Every reading of the free entries (the raw free scan and the line-break views) adds, drops or changes only those four
    /// characters, so a text in which one of them holds a free entry's value holds that entry's stripped partner without
    /// them: no reading can hit outside a region. The stripped index of raw index <c>i</c> is <c>i − (counts[i] − counts[0])</c>.
    /// </remarks>
    private List<(int Start, int End)> GateRegions(Gate gate, ReadOnlySpan<char> text, int[] counts, ScanState work, ulong b,
        int origin, int carried, int held, int from, bool keep, int strippedOrigin, int strippedCarried)
    {
        var n = text.Length;
        var m = n - (counts[n] - counts[0]);
        var stripped = CarryExact(ref work.Stripped, ref work.StrippedUsed, strippedOrigin, keep ? strippedCarried : 0, m);
        var prefix = CarryExact(ref work.StrippedPrefix, ref work.StrippedPrefixUsed, strippedOrigin, keep && strippedCarried > 0 ? strippedCarried + 1 : 0, m + 1);
        var q = keep ? strippedCarried : 0;
        if (q == 0)
            prefix[0] = 0;
        for (var i = keep ? carried : 0; i < n; i++)
        {
            var c = text[i];
            if (IsWhitespace(c))
                continue;
            stripped[q] = c;
            prefix[q + 1] = MultiplyAdd(prefix[q], b, c);
            q++;
        }

        // The last window's matches that lie in the common text, then the new ones.
        var matches = work.GateSpare;
        matches.Clear();
        if (keep)
        {
            foreach (var (start, end) in work.GateMatches)
                if (start >= origin && end <= held)
                    matches.Add((start - origin, end - origin));
        }
        var lengths = gate.Lengths;
        ulong[]? rentedPowers = lengths.Length <= StackPowers ? null : ArrayPool<ulong>.Shared.Rent(lengths.Length);
        var powers = (rentedPowers is null ? stackalloc ulong[StackPowers] : rentedPowers).Slice(0, lengths.Length);
        try
        {
            var sink = new GateSink(gate.Entries, counts, n, matches);
            // A new match's last character is at or after carried: its stripped index at least that of carried's.
            var firstNew = keep ? strippedCarried : 0;
            for (var k = 0; k < lengths.Length; k++)
            {
                var length = lengths[k];
                if (length > m)
                    break;
                powers[k] = RollingHash.Power(b, length);
                TryStarts(prefix, gate.Filter, gate.Shift, powers[k], length, Math.Max(0, firstNew - length + 1), m - length, ref sink);
            }
        }
        finally
        {
            powers.Clear();
            if (rentedPowers is not null)
                ArrayPool<ulong>.Shared.Return(rentedPowers);
        }
        work.GateSpare = work.GateMatches;
        work.GateSpare.Clear();
        work.GateMatches = matches;

        var regions = work.Regions;
        regions.Clear();
        foreach (var (a, z) in matches)
        {
            var start = Math.Max(from, a);
            while (start > from && IsWhitespace(text[start - 1]))
                start--;
            var end = z;
            while (end < n && IsWhitespace(text[end]))
                end++;
            // A region that ends before carried holds no window the previous scan didn't try; one that ends at it does
            // (views 2 to 5 try again the windows that end there).
            if (end < carried || end <= start)
                continue;
            regions.Add((start, end));
        }
        if (regions.Count > 1)
        {
            CollectionsMarshal.AsSpan(regions).Sort(static (x, y) => x.Start.CompareTo(y.Start));
            var kept = 0;
            for (var i = 1; i < regions.Count; i++)
            {
                if (regions[i].Start <= regions[kept].End)
                    regions[kept] = (regions[kept].Start, Math.Max(regions[kept].End, regions[i].End));
                else
                    regions[++kept] = regions[i];
            }
            regions.RemoveRange(kept + 1, regions.Count - kept - 1);
        }
        return regions;
    }

    /// <summary>
    /// Brief T80: the readings of the free entries, as without the gate, in each region only. The views run on the same
    /// conditions (those of the whole text from <paramref name="from"/>), and their bounds are today's in the region's
    /// coordinates. A region begins at <paramref name="from"/> or after a character that isn't white space, and ends before one
    /// or at the text's end, so it never splits a CR LF and each view of it is that part of the view of the whole text.
    /// </summary>
    private void GatedReadings(ReadOnlySpan<char> text, ulong[] prefix, int[] counts, ReadOnlySpan<ulong> powers, ulong b, int from, int carried,
        List<(int Start, int End)> regions, ScanState work, FoundHits found)
    {
        work.ReadingsRan += regions.Count;
        found.View = 0;
        found.Offset = 0;
        foreach (var (start, end) in regions)
            ScanFree(text, prefix, counts, powers, start, end, carried, found);
        var viewed = text[from..];
        var crLf = LineEndingViews.HasCrLf(viewed);
        var bareLf = LineEndingViews.HasBareLf(viewed);
        var loneCr = LineEndingViews.HasLoneCr(viewed);
        var lf = viewed.Contains('\n');
        for (var view = 1; view <= 5; view++)
        {
            if (!(view switch { 1 => crLf, 2 => bareLf, 3 or 4 => loneCr, _ => lf }))
                continue;
            foreach (var (start, end) in regions)
            {
                found.Offset = start;
                ScanView(text[start..end], view, b, powers, carried - start + (view == 1 ? 1 : 0), found);
            }
        }
        found.Offset = 0;
    }

    /// <summary>A bitset hit of the stripped window: a match when the gate has its (length, hash), kept as its raw span.</summary>
    private readonly struct GateSink(HashSet<(int, ulong)> entries, int[] counts, int n, List<(int Start, int End)> matches) : IStartSink
    {
        [MethodImpl(MethodImplOptions.NoInlining)]
        public void Hit(int start, int length, ulong hash)
        {
            if (entries.Contains((length, hash)))
                matches.Add((RawIndex(counts, n, start), RawIndex(counts, n, start + length - 1) + 1));
        }
    }

    /// <summary>
    /// Brief T80: the raw index of stripped character <paramref name="q"/>: the last <c>i</c> below <paramref name="n"/> whose
    /// stripped index <c>i − (counts[i] − counts[0])</c> is <paramref name="q"/> (the first is where the white space before it begins).
    /// </summary>
    private static int RawIndex(int[] counts, int n, int q)
    {
        int low = 0, high = n - 1;
        var c0 = counts[0];
        while (low < high)
        {
            var middle = (low + high + 1) >>> 1;
            if (middle - (counts[middle] - c0) <= q)
                low = middle;
            else
                high = middle - 1;
        }
        return low;
    }

    private static void ClearStripped(ScanState work)
    {
        work.Stripped.AsSpan().Clear();
        work.StrippedUsed = 0;
        work.StrippedPrefix.AsSpan().Clear();
        work.StrippedPrefixUsed = 0;
        work.StrippedValid = false;
        work.GateMatches.Clear();
        work.GateSpare.Clear();
        work.Regions.Clear();
    }

    /// <summary>
    /// Free entries over one line-ending view of <paramref name="text"/>: 1 folded (<see cref="LineEndingViews.Fold"/>), 2
    /// unfolded (brief T50a, #398, <see cref="LineEndingViews.Unfold"/>), or every line break written as <c>\n</c> (3),
    /// <c>\r\n</c> (4) or <c>\r</c> (5) (brief T65, #434, <see cref="LineEndingViews.WriteBreaks"/>). Only windows whose raw
    /// end is at least <paramref name="end"/> are tried; the previous window's scan tried the others (#450), and no hit of
    /// theirs is lost, because the scan state keeps every view's.
    /// <para>
    /// A character a view inserts maps to an empty raw position, so an unfolded hit's raw span is never longer than its
    /// entry, and one of views 3 to 5 is at most <c>L + W</c> long and holds at most <c>W</c> counted whitespace:
    /// <see cref="MaxRawLength"/>, the caps and <see cref="PendingFrom(ReadOnlySpan{char})"/> need nothing more. A window
    /// whose raw span would be empty isn't tried. The view is hashed only once a window has an entry's whitespace count.
    /// </para>
    /// </summary>
    private void ScanView(ReadOnlySpan<char> text, int view, ulong b, ReadOnlySpan<ulong> powers, int end, FoundHits found)
    {
        found.View = view;
        var capacity = view == 1 ? text.Length : 2 * text.Length;
        var written = ArrayPool<char>.Shared.Rent(capacity);
        var rawStart = ArrayPool<int>.Shared.Rent(capacity);
        var rawEnd = ArrayPool<int>.Shared.Rent(capacity);
        var counts = ArrayPool<int>.Shared.Rent(capacity + 1);
        ulong[]? prefix = null;
        try
        {
            var n = view switch
            {
                1 => LineEndingViews.Fold(text, written, rawStart, rawEnd),
                2 => LineEndingViews.Unfold(text, written, rawStart, rawEnd),
                _ => LineEndingViews.WriteBreaks(text, view switch { 3 => "\n", 4 => "\r\n", _ => "\r" }, written, rawStart, rawEnd),
            };
            var chars = written.AsSpan(0, n);
            counts[0] = 0;
            for (var i = 0; i < n; i++)
                counts[i + 1] = counts[i] + (IsWhitespace(chars[i]) ? 1 : 0);

            // The raw ends never fall, so the windows to try are those whose last character is at or after this one.
            var last = FirstAtLeast(rawEnd.AsSpan(0, n), end);
            for (var k = 0; k < _freeShapes.Length; k++)
            {
                var (length, whitespace) = _freeShapes[k];
                for (var s = Math.Max(0, last - length + 1); (s = NextWithCount(counts, n, s, length, whitespace)) >= 0; s++)
                {
                    var (hitStart, hitEnd) = (rawStart[s], rawEnd[s + length - 1]);
                    if (hitEnd <= hitStart)
                        continue;
                    if (prefix is null)
                    {
                        prefix = ArrayPool<ulong>.Shared.Rent(capacity + 1);
                        PrefixHashes(chars, b, prefix);
                    }
                    Try(chars, prefix, powers[k], s, length, hitStart, hitEnd - hitStart, found);
                }
            }
        }
        finally
        {
            // Brief T79: every rented array is cleared before it goes back: the view's text, its hashes, and what was read
            // off the output (positions and counts).
            written.AsSpan(0, capacity).Clear();
            rawStart.AsSpan(0, capacity).Clear();
            rawEnd.AsSpan(0, capacity).Clear();
            counts.AsSpan(0, capacity + 1).Clear();
            ArrayPool<char>.Shared.Return(written);
            ArrayPool<int>.Shared.Return(rawStart);
            ArrayPool<int>.Shared.Return(rawEnd);
            ArrayPool<int>.Shared.Return(counts);
            if (prefix is not null)
            {
                prefix.AsSpan(0, capacity + 1).Clear();
                ArrayPool<ulong>.Shared.Return(prefix);
            }
        }
    }

    /// <summary>The index of the first of <paramref name="ascending"/>'s values that is at least <paramref name="value"/>, or its length.</summary>
    private static int FirstAtLeast(ReadOnlySpan<int> ascending, int value)
    {
        int low = 0, high = ascending.Length;
        while (low < high)
        {
            var middle = (low + high) >>> 1;
            if (ascending[middle] < value) low = middle + 1;
            else high = middle;
        }
        return low;
    }

    /// <summary>
    /// The first start from <paramref name="s"/> on of a window of <paramref name="length"/> characters that holds
    /// <paramref name="whitespace"/> counted whitespace (any number when that is negative), or -1. <paramref name="counts"/>
    /// are the running counts of a text of <paramref name="n"/> characters. This is the scan's innermost loop: nearly every
    /// window fails here, so it compares a vector of windows at a time (#450).
    /// </summary>
    private static int NextWithCount(int[] counts, int n, int s, int length, int whitespace)
    {
        var starts = n - length + 1;
        if (s >= starts)
            return -1;
        if (whitespace < 0)
            return s;
        var before = counts.AsSpan(0, starts);
        var after = counts.AsSpan(length, starts);
        var wanted = new Vector<int>(whitespace);
        for (; s <= starts - Vector<int>.Count; s += Vector<int>.Count)
            if (Vector.EqualsAny(new Vector<int>(after[s..]) - new Vector<int>(before[s..]), wanted))
                break;
        for (; s < starts; s++)
            if (after[s] - before[s] == whitespace)
                return s;
        return -1;
    }

    /// <summary>One hit per raw start and candidate, the earliest view's (the first found on a tie), into <paramref name="unique"/>.</summary>
    private static void EarliestViews(List<ScanHit> hits, Dictionary<(int, string, bool, VariantKind, int), int> first, List<ScanHit> unique)
    {
        first.Clear();
        foreach (var hit in hits)
        {
            var key = (hit.Start, hit.Candidate.Name, hit.Candidate.IsPrevious, hit.Candidate.Kind, hit.EntryLength);
            if (!first.TryGetValue(key, out var at))
            {
                first[key] = unique.Count;
                unique.Add(hit);
            }
            else if (hit.View < unique[at].View)
                unique[at] = hit;
        }
        first.Clear();
    }

    /// <summary>
    /// A found hit: its candidate, raw span, the index of the view it was found in and its entry's length (brief T65, #434).
    /// Brief T79: a struct, so that carrying it to the next window allocates nothing.
    /// </summary>
    internal readonly record struct ScanHit(Candidate Candidate, int Start, int Length, int View, int EntryLength);

    /// <summary>
    /// The hits of one scan, and the view now being scanned (one per state, never in the scanner, so concurrent scans
    /// stay safe).
    /// </summary>
    internal sealed class FoundHits
    {
        public List<ScanHit> Items { get; set; } = [];

        public int View { get; set; }

        /// <summary>#547: where the text now being scanned starts in the window (the views may be built of its end only).</summary>
        public int Offset { get; set; }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void Try(ReadOnlySpan<char> view, ulong[] prefix, ulong power, int start, int length, int hitStart, int hitLength, FoundHits found)
    {
        // The window's hash from prefix hashes: H[s+L] − H[s]·b^L, the same value as RollingHash.Of.
        var hash = prefix[start + length] + RollingHash.Modulus - Multiply(prefix[start], power);
        if (hash >= RollingHash.Modulus) hash -= RollingHash.Modulus;
        if (FilterHas(length, hash))
            Confirm(view.Slice(start, length), hash, hitStart, hitLength, found);
    }

    private void TryHash(ReadOnlySpan<char> window, ulong hash, int hitStart, int hitLength, FoundHits found)
    {
        if (FilterHas(window.Length, hash))
            Confirm(window, hash, hitStart, hitLength, found);
    }

    /// <summary>Brief T79 (#686): what follows a bitset hit (the dictionary, the surrogate check, the HMAC), kept out of the loops.</summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private void Confirm(ReadOnlySpan<char> window, ulong hash, int hitStart, int hitLength, FoundHits found)
    {
        var length = window.Length;
        if (!_candidates.TryGetValue((length, hash), out var candidates))
            return;
        // A window that cuts a surrogate pair is never confirmed: UTF-8 is not injective on it.
        if (FingerprintIndex.SplitsASurrogatePair(window))
            return;

        _beforeHmac?.Invoke();
        var mac = Fingerprinter.Hmac(window, _keys);
        try
        {
            foreach (var c in candidates)
            {
                if (CryptographicOperations.FixedTimeEquals(mac, c.Hmac))
                    found.Items.Add(new ScanHit(c, found.Offset + hitStart, hitLength, found.View, length));
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(mac);
        }
    }

    private static void PrefixHashes(ReadOnlySpan<char> view, ulong b, ulong[] prefix)
    {
        prefix[0] = 0;
        for (var i = 0; i < view.Length; i++)
            prefix[i + 1] = MultiplyAdd(prefix[i], b, view[i]);
    }

    /// <summary><c>a·b mod p</c> for <c>p = 2^61 − 1</c> and residues <c>a</c>, <c>b</c>, through <see cref="Math.BigMul(ulong, ulong, out ulong)"/>.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong Multiply(ulong a, ulong b)
    {
        var high = Math.BigMul(a, b, out var low);
        return Reduce(high, low);
    }

    /// <summary><c>(a·b + c) mod p</c>: one step of a prefix hash (<paramref name="c"/> a UTF-16 code unit).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong MultiplyAdd(ulong a, ulong b, char c)
    {
        var high = Math.BigMul(a, b, out var low);
        var sum = low + c;
        if (sum < low) high++;
        return Reduce(high, sum);
    }

    /// <summary>
    /// <c>x mod p</c> for <c>x = high·2^64 + low</c>, reduced as <see cref="RollingHash"/> does (inputs below 2^123):
    /// <c>x &amp; p</c> is <c>low &amp; p</c>, and <c>x &gt;&gt; 61</c> is <c>high &lt;&lt; 3 | low &gt;&gt; 61</c>.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong Reduce(ulong high, ulong low)
    {
        var folded = (low & RollingHash.Modulus) + ((high << 3) | (low >> 61));
        folded = (folded & RollingHash.Modulus) + (folded >> 61);
        return folded >= RollingHash.Modulus ? folded - RollingHash.Modulus : folded;
    }

    private const ulong LengthMix = 0x9E3779B97F4A7C15UL, IndexMix = 0xBF58476D1CE4E5B9UL;

    /// <summary>The bitset's index of (length, hash): the top bits of the product, as many as the bitset needs.</summary>
    private int FilterIndex(int length, ulong hash) => FilterIndex(length, hash, _filterShift);

    private static int FilterIndex(int length, ulong hash, int shift) =>
        (int)(((hash ^ ((ulong)length * LengthMix)) * IndexMix) >> shift);

    /// <summary>A bitset of at least 64 bits per entry, between 2^15 and 2^20 bits, and the shift that takes its index from the top of a product.</summary>
    private static (ulong[] Filter, int Shift) NewFilter(int entries)
    {
        var bits = (int)Math.Clamp(BitOperations.RoundUpToPowerOf2((ulong)Math.Max(1, entries) * FilterBitsPerEntry), MinFilterBits, MaxFilterBits);
        return (new ulong[bits / 64], 64 - BitOperations.Log2((uint)bits));
    }

    private static void SetFilter(ulong[] filter, int shift, int length, ulong hash)
    {
        var i = FilterIndex(length, hash, shift);
        filter[i >> 6] |= 1UL << (i & 63);
    }

    private bool FilterHas(int length, ulong hash)
    {
        var i = FilterIndex(length, hash);
        return (_filter[i >> 6] & (1UL << (i & 63))) != 0;
    }

    // ── character classes ────────────────────────────────────────────────────────────

    /// <summary>The whitespace <see cref="SecretVariants"/> strips: CR, LF, space, tab.</summary>
    private static bool IsWhitespace(char c) => SecretVariants.IsStrippedWhitespace(c);

    private static bool IsWhitespaceFree(char c) => !IsWhitespace(c);

    private static bool IsBase64(char c) => char.IsAsciiLetterOrDigit(c) || c is '+' or '/' or '=';

    private static bool IsBase64Url(char c) => char.IsAsciiLetterOrDigit(c) || c is '-' or '_';

    private static readonly SearchValues<char> Whitespace = SearchValues.Create("\r\n \t");
    private static readonly SearchValues<char> Base64Chars =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=");
    private static readonly SearchValues<char> Base64UrlChars =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_");

    private static int TrailingRun(ReadOnlySpan<char> text, Func<char, bool> allowed)
    {
        var start = text.Length;
        while (start > 0 && allowed(text[start - 1])) start--;
        return start;
    }

    private static int RoundUp(int value) => value <= 0 ? 0 : (value + Quantum - 1) / Quantum * Quantum;
}
